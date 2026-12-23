# DownloadSense

**Know where every download really came from before you run it.**

DownloadSense logs each download with its true source (ad or official site?), checks the file without opening it, and explains the risk in plain English. Built for non-technical users, useful for technical ones.

## Why

In Oct 2026, Binance lost $6.3B after two downloads:

1. **June** — an engineer searched for an AI coding tool, clicked a Google **ad**, and installed a tampered installer. Recon done.
2. **September** — another engineer got a fake **job interview** and ran a coding "assignment" that replaced his `pyenv.exe` with malware. Antivirus saw nothing (0-day).
3. **October** — attackers pivoted through an internal AI tool and drained wallets in ~20 minutes.

Antivirus checks signatures. DownloadSense checks **provenance**: *"this claims to be Homebrew but came from an ad domain, not brew.sh"* / *"an interview assignment should never replace pyenv."* That's what would have stopped both steps.

## What it looks like

```
[MEDIUM] coding-assignment.zip
1. Claims to be: coding-assignment.zip (211 KB)
2. Really from: fake-recruiter.com (via linkedin.com)
3. Why flagged: ZIP contains setup.py + pyenv.exe — assignments don't ship Python managers
4. Next: don't run it. Open in Sandbox or ask for a GitHub Codespace link instead.
```

No jargon, no "Trojan:Win32/X". Just: what it is, where it's really from, what to do next.

## Try it in 2 minutes (no code)

1. **Desktop** — download `DownloadSense.exe` from Releases, double-click. No Python needed.
   Click `Scan file...`, pick anything in Downloads. Or press `Watch Downloads (live)`.
2. **Extension** — `chrome://extensions` → Developer mode → Load unpacked → select `browser-extension/dist/`.
   Download anything. Click the DownloadSense icon for the same plain-English card.

Both write to the same local log. No account, no cloud, works offline.

## How it works

* **Desktop** sees what browsers can't: file hash, Windows `Zone.Identifier` (true download URL), Authenticode signer, PDF/ZIP markers — read-only, never executes.
* **Extension** sees what desktop can't: the click itself — referrer vs final URL (ad detection), browser danger flag — at download time.
* Both score locally: `low / medium / high` + reasons. Only **metadata** ever leaves the machine (filename, host, hash, risk) — never file contents, never secrets. Cloud sync is opt-in and off by default.

## Repo map

| Folder | What it is | Who downloads it |
|---|---|---|
| `desktop/` | Self-contained Tkinter app. `app.py` shell + `engine/` detection + `sync.py` queue | End users (`DownloadSense.exe`), fellowship reviewers |
| `browser-extension/` | Vite + pure JS + Vue extension. Scores in `src/lib/risk.js` | End users (`dist/`), Chrome Web Store later |
| `data/events.jsonl` | Local shared log (git-ignored) | Created automatically |
| `SPEC.md` | Event schema + risk rules (technical) | Contributors |

## For developers

```powershell
# desktop (self-contained, needs uv)
cd desktop
uv run python app.py

# extension (needs node)
cd browser-extension
npm install
npm run build:chrome   # -> dist/, load unpacked in Chrome

# backend (later, needs uv)
cd backend
uv run uvicorn app:app --port 8765
```

Details live in each folder's README. `SPEC.md` has the event schema and scoring rules.