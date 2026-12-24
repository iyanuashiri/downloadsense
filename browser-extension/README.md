# browser-extension (Vite + Vue, pure JS, like Chaperone)

Vue 3 + Vite + `vite-plugin-web-extension`. One source, `TARGET=chrome` build (Firefox later).
Fully local for MVP — no localhost, no cloud. Service worker scores with `src/lib/risk.js` (JS port of `desktop/engine/`).

## Dev (mirrors chaperone-project)

```powershell
cd browser-extension
npm install

# Chrome MV3 build
npm run build:chrome
# output -> dist/

# Load in Chrome:
# chrome://extensions -> Developer mode -> Load unpacked -> select dist/
```

## Files
* `src/manifest.json` — MV3 base
* `src/background.js` — `chrome.downloads.onCreated/onChanged` -> score -> `chrome.storage.local` -> badge. Cloud sync is a no-op until `CLOUD_URL` is set in `src/lib/risk.js`.
* `src/lib/risk.js` — local engine: ad detection + exe check + plain-English card
* `src/popup/` — Vue popup reading `chrome.storage.local.events`

See root README for the why (Binance case) — this folder is just the how.

## Later (cloud)
Set `CLOUD_URL` in `risk.js` to your deployed FastAPI, opt-in per user. Extension POSTs metadata only (filename, host, sha unknown in browser, risk) — never file bytes.
