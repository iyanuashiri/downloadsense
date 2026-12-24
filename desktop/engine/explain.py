"""Plain-English explainer. Template fallback now; LLM hook later.

Never says 'clean' for unknown - says 'unknown, treat as risky'.
"""
from __future__ import annotations


def explain(ev: dict) -> str:
    name = ev.get("filename")
    ext = ev.get("extension", "")
    risk = ev.get("risk", "unknown").upper()
    host = ev.get("host_domain") or "unknown site"
    ref = ev.get("referrer_domain") or "unknown"
    signer = ev.get("signer_status")
    markers = ", ".join(ev.get("file_markers", []) or ["none"])
    reasons = "; ".join(ev.get("risk_reasons", []))

    if ext in (".exe", ".msi", ".bat", ".cmd", ".ps1", ".js", ".lnk", ".scr"):
        what_next = ("Don't double-click yet. Right-click > scan, verify the official site, "
                     "or run in Windows Sandbox if it's an interview/test file.")
        if signer == "Valid":
            trust = f"signed ({ev.get('signer_subject')}) - publisher matches, but stubs still download more."
        elif signer == "N/A":
            trust = "signer check not applicable."
        else:
            trust = f"NOT validly signed ({signer}) - treat as risky."
    elif ext == ".pdf":
        what_next = "Open in Chrome/Edge first (not Adobe with JS on). Don't Enable Content / scan QR with wallet phone."
        trust = f"markers: {markers}."
    elif ext == ".zip":
        what_next = "List contents first (we did - no extract). If it has an exe, sandbox it."
        trust = f"contains exe: {ev.get('zip_contains_exe')}."
    else:
        what_next = "Low-action file type, but check sender before opening links inside."
        trust = f"markers: {markers}."

    ad = "Came via search redirect - verify the real site yourself (attackers also buy real-looking domains). " if ev.get("is_likely_ad") else ""

    return (
        f"[{risk}] {name}\n"
        f"1. Claims to be: {name} ({ext or 'no ext'}, {ev.get('size_bytes', '?')} bytes). {trust}\n"
        f"2. Really from: {host} (via {ref}). {ad}SHA256 {str(ev.get('sha256'))[:16]}...\n"
        f"3. Why flagged: {reasons}\n"
        f"4. Next: {what_next}"
    )
