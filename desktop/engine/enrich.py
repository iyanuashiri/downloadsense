"""Local-only enrichment: hash, Zone.Identifier, signer, PDF/ZIP markers, risk score.

Never executes the file. Reads bytes only.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

EXEC_EXTS = {".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse",
             ".wsf", ".wsh", ".hta", ".scr", ".com", ".pif", ".lnk", ".jar",
             ".dll", ".cpl", ".apk"}
# Stricter set for ZIP inner flag - avoids flagging every extension with .js
ZIP_EXEC_EXTS = {".exe", ".msi", ".bat", ".cmd", ".ps1", ".scr", ".com", ".lnk", ".hta"}
ARCHIVE_EXTS = {".zip", ".7z", ".rar"}

PDF_HIGH = [b"/Launch", b"/EmbeddedFile", b"/JavaScript", b"/XFA", b"/SubmitForm"]
PDF_INFO = [b"/JS", b"/OpenAction", b"/AA", b"/URI", b"/Encrypt", b"/ObjStm", b"/Filespec"]

# NOTE: this set is evidence only, never a verdict. Attackers buy real domains
# ($10, valid TLS), age them for years, or compromise legit hosts
# (googleusercontent, github, CDNs) — so "not from an ad" proves nothing and
# "official-looking host" proves nothing. The engine records the redirect;
# the cloud reasoner combines it with reputation (domain age, prevalence).
# There is intentionally no OFFICIAL_HINTS allowlist: trusted hosts serve
# attacker content too (see SPEC.md).
SEARCH_ENGINES = {"google.com", "www.google.com", "bing.com", "www.bing.com",
                  "yahoo.com", "facebook.com", "t.co", "ads.google.com"}


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_zone_identifier(path: Path) -> dict:
    """Read NTFS ADS Zone.Identifier. Returns zone_id, host_url, referrer_url."""
    out = {"zone_id": None, "host_url": None, "referrer_url": None}
    try:
        # NTFS alternate data stream - Windows only
        ads = Path(str(path) + ":Zone.Identifier")
        text = ads.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            line = line.strip().strip("\x00")
            if line.lower().startswith("zoneid"):
                out["zone_id"] = int(line.split("=", 1)[1])
            elif line.lower().startswith("hosturl"):
                out["host_url"] = line.split("=", 1)[1].strip().strip("\x00")
            elif line.lower().startswith("referrerurl"):
                out["referrer_url"] = line.split("=", 1)[1].strip().strip("\x00")
    except Exception:
        pass
    return out


def domain_of(url: str | None) -> str | None:
    if not url:
        return None
    try:
        return urlparse(url).netloc.lower()
    except Exception:
        return None


def get_signer(path: Path) -> dict:
    """Authenticode check via PowerShell. Only for executables; else Unknown."""
    if path.suffix.lower() not in EXEC_EXTS | {".msi"}:
        return {"signer_status": "N/A", "signer_subject": None, "signer_issuer": None}
    try:
        ps = (
            "$s=(Get-AuthenticodeSignature -LiteralPath $env:DS_PATH);"
            "$s.Status; if($s.SignerCertificate){$s.SignerCertificate.Subject;"
            "$s.SignerCertificate.Issuer}"
        )
        import os
        env = dict(os.environ, DS_PATH=str(path))
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True, text=True, timeout=20, env=env,
        )
        lines = [l.strip() for l in r.stdout.splitlines() if l.strip()]
        status = lines[0] if lines else "Unknown"
        return {
            "signer_status": status,
            "signer_subject": lines[1] if len(lines) > 1 else None,
            "signer_issuer": lines[2] if len(lines) > 2 else None,
        }
    except Exception:
        return {"signer_status": "Unknown", "signer_subject": None, "signer_issuer": None}


def pdf_markers(path: Path) -> list[str]:
    if path.suffix.lower() != ".pdf":
        return []
    try:
        data = path.read_bytes()
    except Exception:
        return []
    hits: list[str] = []
    for pat in PDF_HIGH + PDF_INFO:
        c = len(re.findall(re.escape(pat), data))
        if c:
            name = pat.decode()
            # avoid double-counting /JS inside /JavaScript
            if name == "/JS" and b"/JavaScript" in data:
                c = max(0, c - data.count(b"/JavaScript"))
                if c == 0:
                    continue
            hits.append(f"{name}x{c}")
    return hits


def zip_flags(path: Path) -> tuple[bool, list[str]]:
    if path.suffix.lower() != ".zip":
        return False, []
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
    except Exception:
        return False, []
    inner = [n for n in names if Path(n).suffix.lower() in ZIP_EXEC_EXTS]
    return (len(inner) > 0, inner[:10])


def score_event(ev: dict) -> tuple[str, list[str]]:
    score = 0
    reasons: list[str] = []
    ext = ev.get("extension", "").lower()

    if ev.get("double_extension"):
        score += 3
        reasons.append("Double extension (e.g. invoice.pdf.exe) - classic masquerading")

    if ext in EXEC_EXTS and ev.get("zone_id") == 3:
        score += 2
        reasons.append(f"Executable {ext} from the internet (ZoneId=3)")

    if ext in EXEC_EXTS and ev.get("signer_status") not in ("Valid", "N/A"):
        if ev.get("zone_id") == 3:
            score += 2
            reasons.append(f"Executable not validly signed: {ev.get('signer_status')}")
        else:
            reasons.append(f"Local unsigned script {ext} - read before running (no internet zone)")
    if ext in EXEC_EXTS and ev.get("signer_status") == "Valid":
        score -= 1  # valid signature reduces but ZoneId=3 still noted
        reasons.append(f"Valid signature: {ev.get('signer_subject')}")

    if ev.get("is_likely_ad"):
        score += 1  # weak signal only: attackers also use real/aged domains
        reasons.append(f"Search redirect observed: {ev.get('referrer_domain')} -> {ev.get('host_domain')} (weak signal, verify the real site yourself)")

    if ev.get("zip_contains_exe"):
        score += 2
        reasons.append(f"ZIP contains executable: {ev.get('zip_inner')[:3]}")

    markers = " ".join(ev.get("file_markers", []))
    if "/Launch" in markers:
        score += 3
        reasons.append("PDF can Launch external program - high risk")
    if "/EmbeddedFile" in markers and ext == ".pdf":
        # C2PA manifests also use EmbeddedFile; only flag if not c2pa - checked separately
        reasons.append("PDF has embedded file - check what it is before opening")
        score += 1
    if "/JavaScript" in markers or re.search(r"/JSx\d+", markers):
        score += 1
        reasons.append("PDF contains JavaScript (often form/viewer code, but disable Acrobat JS)")

    if not reasons:
        reasons.append("No active-content markers found in read-only scan")

    score = max(0, score)

    level = "low" if score <= 1 else ("medium" if score <= 3 else "high")
    return level, reasons


def enrich(path: Path) -> dict:
    path = Path(path)
    zone = read_zone_identifier(path)
    host_domain = domain_of(zone["host_url"])
    referrer_domain = domain_of(zone["referrer_url"])
    # Fixed (was an operator-precedence bug: the final comparison used to sit
    # outside bool()). Deliberately no allowlist: unknown host = unknown.
    search_redirect = bool(
        referrer_domain in SEARCH_ENGINES
        and host_domain
        and referrer_domain != host_domain
    )

    signer = get_signer(path)
    markers = pdf_markers(path)
    zip_has_exe, zip_inner = zip_flags(path)

    name = path.name
    double_ext = bool(re.search(r"\.(pdf|jpg|png|docx|xlsx|txt|csv|mp4)\.(exe|msi|bat|cmd|ps1|js|scr|com|lnk)$",
                                name, re.IGNORECASE))

    try:
        size = path.stat().st_size
    except Exception:
        size = -1

    ev = {
        "timestamp": datetime.now(timezone.utc).astimezone().isoformat(),
        "filename": name,
        "filepath": str(path),
        "size_bytes": size,
        "sha256": sha256_of(path) if path.is_file() else None,
        "extension": path.suffix.lower(),
        "zone_id": zone["zone_id"],
        "host_url": zone["host_url"],
        "referrer_url": zone["referrer_url"],
        "host_domain": host_domain,
        "referrer_domain": referrer_domain,
        # Kept key name for schema stability (backend/extension emit it too);
        # meaning is now just "search redirect observed", weight +1, not a verdict.
        "is_likely_ad": search_redirect,
        # Stubs for the cloud reasoner. None = unknown = treat as risky.
        # Filled by backend later: RDAP domain age, first-seen, VT/SafeBrowsing.
        "domain_evidence": {
            "domain_age_days": None,
            "first_seen": None,
            "vt_hits": None,
        },
        "signer_status": signer["signer_status"],
        "signer_subject": signer["signer_subject"],
        "signer_issuer": signer["signer_issuer"],
        "file_markers": markers,
        "zip_contains_exe": zip_has_exe,
        "zip_inner": zip_inner,
        "double_extension": double_ext,
        "action_taken": "logged",
    }
    ev["risk"], ev["risk_reasons"] = score_event(ev)
    return ev
