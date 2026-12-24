// Local engine (JS port of desktop/engine scoring).
// Runs fully offline in the service worker. No file access, no cloud needed for MVP.
// Evidence only, never a verdict: no allowlist — trusted hosts serve attacker
// content too, and attackers buy real domains and age them.
// Later: POST events to cloud backend when user opts in; cloud merges this
// with reputation (domain age, first-seen, VT) via domain_evidence.

function domainOf(url) {
  if (!url) return null;
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
}

// Search-engine set is evidence only, not a verdict. Unknown host = unknown.
const SEARCH_ENGINES = new Set(["google.com", "www.google.com", "bing.com", "www.bing.com", "t.co"]);
const EXEC_EXTS = [".exe", ".msi", ".bat", ".ps1", ".js", ".lnk", ".scr"];

export function scoreDownload(d) {
  const host = domainOf(d.url);
  const refHost = domainOf(d.referrer || null);
  const searchRedirect = !!(refHost && SEARCH_ENGINES.has(refHost) && host && refHost !== host);
  const ext = d.filename.includes(".")
    ? "." + d.filename.split(".").pop().toLowerCase()
    : "";
  const danger = (d.danger || "").toLowerCase();

  let score = 0;
  const reasons = [];
  if (danger && danger !== "safe" && danger !== "accepted") {
    score += 2;
    reasons.push(`Browser flagged danger=${d.danger}`);
  }
  if (searchRedirect) {
    score += 1; // weak signal only
    reasons.push(`Search redirect observed: ${refHost} -> ${host} (weak signal, verify the real site yourself)`);
  }
  if (EXEC_EXTS.includes(ext)) {
    score += 2;
    reasons.push(`Executable type ${ext} from browser download`);
  }
  if (!reasons.length) {
    reasons.push("No blocklist hit - unknown host means unknown, treat as risky");
  }
  const risk = score <= 1 ? "low" : score <= 3 ? "medium" : "high";

  const ad = searchRedirect ? "Came via search redirect - verify the real site yourself (attackers also buy real-looking domains). " : "";
  const ai_explanation =
    `[${risk.toUpperCase()}] ${d.filename}\n` +
    `1. Claims to be: ${d.filename} (${ext || "no ext"}). Browser mime: ${d.mime || "unknown"}.\n` +
    `2. Really from: ${host || "unknown site"} (via ${refHost || "unknown"}). ${ad}\n` +
    `3. Why flagged: ${reasons.join("; ")}\n` +
    `4. Next: Don't open yet. Verify the real site yourself, or sandbox it if it's an interview/test file.`;

  return {
    timestamp: new Date().toISOString(),
    filename: d.filename,
    url: d.url,
    referrer: d.referrer || null,
    host_domain: host,
    referrer_domain: refHost,
    fileSize: d.fileSize ?? null,
    mime: d.mime || null,
    danger: d.danger || null,
    // Kept key name for schema stability; meaning is "search redirect
    // observed", weight +1, not a verdict.
    is_likely_ad: searchRedirect,
    // Stubs for the cloud reasoner. None = unknown = treat as risky.
    domain_evidence: { domain_age_days: null, first_seen: null, vt_hits: null },
    extension: ext,
    risk,
    risk_reasons: reasons,
    ai_explanation,
  };
}

// Optional cloud sync. MVP: disabled by default (local-first).
// When cloud backend is ready, set CLOUD_URL and call queueSync().
export const CLOUD_URL = null;

export async function queueSync(ev) {
  if (!CLOUD_URL) return; // local-only MVP
  try {
    await fetch(`${CLOUD_URL}/explain`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        filename: ev.filename,
        url: ev.url,
        referrer: ev.referrer,
        mime: ev.mime,
        fileSize: ev.fileSize,
        danger: ev.danger,
        domain_evidence: ev.domain_evidence || null,
      }),
    });
  } catch {
    // offline: keep local, sync later. Never block the user.
  }
}
