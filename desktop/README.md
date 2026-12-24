# DownloadSense desktop (self-contained MVP)

The user downloads ONLY this folder. No `src/` to fight with.

## Run
```powershell
cd desktop
uv run python app.py
```

## Layout
* `app.py` — tkinter shell (throw away when moving to Rust/Tauri)
* `engine/` — detection logic you keep: `enrich.py` (hash + Zone.Identifier + signer + PDF/ZIP), `explain.py`, `watcher.py`, `cli.py`
* `sync.py` — cloud queue, no-op until `DOWNLOAD_SENSE_CLOUD_URL` is set (metadata only, never file bytes)

## What you get
* Table: risk | file | source (host via referrer)
* Click row -> plain-English card: 1. claims to be / 2. really from / 3. why flagged / 4. what next
* `Scan file...` — full local enrich, read-only, never executes
* `Watch Downloads (live)` — `engine/watcher.py` in background thread, press Refresh

## Ship it (fellowship demo / end users)
```powershell
cd desktop
uv run pyinstaller --onefile --windowed --name DownloadSense app.py
# -> dist/DownloadSense.exe (11.5 MB, double-click, no Python needed)
# Chrome side: load browser-extension/dist/ unpacked
```

Desktop covers what browsers can't see (hash, signer, PDF markers).
Extension covers what desktop can't see (referrer/ad at click time).
Why this split: see root README.
