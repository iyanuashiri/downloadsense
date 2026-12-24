// Background service worker: log every download locally (offline-first).
// Mirrors chaperone's background pattern: listen -> score -> storage -> badge.
// No localhost needed. Cloud sync is opt-in later via queueSync().
import { scoreDownload, queueSync } from "./lib/risk.js";

async function handleItem(item) {
  const ev = scoreDownload({
    filename: item.filename || "",
    url: item.finalUrl || item.url || "",
    referrer: item.referrer || "",
    mime: item.mime || "",
    fileSize: item.fileSize ?? null,
    danger: item.danger || "",
  });

  const { events = [] } = await chrome.storage.local.get("events");
  events.unshift(ev);
  await chrome.storage.local.set({ events: events.slice(0, 100) });

  const color = ev.risk === "high" ? "#d00" : ev.risk === "medium" ? "#e80" : "#0a0";
  chrome.action.setBadgeBackgroundColor({ color });
  chrome.action.setBadgeText({ text: ev.risk.toUpperCase().slice(0, 3) });

  // fire-and-forget cloud sync (no-op until CLOUD_URL is set)
  queueSync(ev);
}

chrome.downloads.onCreated.addListener((item) => {
  handleItem(item);
});

chrome.downloads.onChanged.addListener(async (delta) => {
  if ((delta.state && delta.state.current === "complete") || delta.danger) {
    chrome.downloads.search({ id: delta.id }, (items) => {
      if (items && items[0]) handleItem(items[0]);
    });
  }
});
