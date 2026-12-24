"""DownloadSense desktop MVP (tkinter, self-contained).

Run from desktop/: uv run python app.py  (or: python app.py)
"""
from __future__ import annotations

import json
import queue
import shutil
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from tkinter import Tk, Frame, Button, Text, END, filedialog, messagebox, Toplevel, Label
from tkinter import ttk

from engine.enrich import enrich
from engine.explain import explain
from sync import queue_sync

# desktop/app.py -> parents[1] = repo root (downloadsense/)
ROOT = Path(__file__).resolve().parents[1]

DATA_LOG = ROOT / "data" / "events.jsonl"
QUARANTINE = ROOT / "data" / "quarantine"
DOWNLOADS = Path.home() / "Downloads"  # machine-agnostic: resolves per user/OS

# Only interrupt the user for these — low-risk files just log silently.
GUARD_RISKS = {"medium", "high"}
GUARD_EXTS = {".exe", ".msi", ".bat", ".cmd", ".ps1", ".scr", ".com", ".lnk", ".hta", ".zip"}


def load_events(limit=200):
    if not DATA_LOG.exists():
        return []
    out = []
    for line in DATA_LOG.read_text(encoding="utf-8").splitlines()[-limit:]:
        try:
            out.append(json.loads(line))
        except Exception:
            pass
    return out


def log_decision(ev: dict, decision: str, latency_ms: int, note: str | None = None):
    """Append-only decision record linked to the original event by sha + filename."""
    rec = {
        "event_type": "decision",
        "timestamp": datetime.now(timezone.utc).astimezone().isoformat(),
        "target_sha256": ev.get("sha256"),
        "filename": ev.get("filename"),
        "filepath": ev.get("filepath"),
        "risk": ev.get("risk"),
        "decision": decision,  # sandboxed | quarantined | trusted | dismissed
        "decision_latency_ms": latency_ms,
        "note": note,
    }
    DATA_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(DATA_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    try:
        queue_sync(rec)  # no-op until DOWNLOAD_SENSE_CLOUD_URL is set
    except Exception:
        pass


def quarantine_file(ev: dict) -> str:
    """Move the file out of Downloads into data/quarantine/. Returns note."""
    src = Path(ev.get("filepath") or "")
    if not src.exists():
        return "file already gone (maybe moved or deleted)"
    QUARANTINE.mkdir(parents=True, exist_ok=True)
    dest = QUARANTINE / src.name
    i = 1
    while dest.exists():
        dest = QUARANTINE / f"{src.stem}_{i}{src.suffix}"
        i += 1
    shutil.move(str(src), str(dest))
    return f"moved to {dest}"


def sandbox_file(ev: dict) -> str:
    """Open the file's folder in Windows Sandbox (read-only mapping).

    Best-effort: requires the Windows Sandbox feature. Falls back to
    instructions when unavailable.
    """
    src = Path(ev.get("filepath") or "")
    folder = src.parent if src.parent.exists() else DOWNLOADS
    wsb = Path(tempfile.gettempdir()) / "downloadsense_sandbox.wsb"
    wsb.write_text(
        f"""<Configuration>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{folder}</HostFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>explorer.exe C:\\Users\\WDAGUtilityAccount\\Desktop</Command>
  </LogonCommand>
</Configuration>
""",
        encoding="utf-8",
    )
    try:
        subprocess.Popen(["WindowsSandbox.exe", str(wsb)])
        return f"opened {folder} read-only in Windows Sandbox - open the file there, not on your machine"
    except FileNotFoundError:
        return ("Windows Sandbox not found - enable it in 'Turn Windows features on or off', "
                f"then open {src} inside the sandbox, never double-click it here")
    except Exception as e:
        return f"could not launch Sandbox ({e}) - do not double-click {src} here"


class App:
    def __init__(self, root: Tk):
        self.root = root
        root.title("DownloadSense - desktop MVP")
        root.geometry("820x560")
        top = Frame(root)
        top.pack(fill="x", padx=8, pady=8)
        Button(top, text="Refresh", command=self.refresh).pack(side="left")
        Button(top, text="Scan file...", command=self.scan_file).pack(side="left", padx=6)
        Button(top, text="Watch Downloads (live)", command=self.start_watch).pack(side="left", padx=6)

        self.tree = ttk.Treeview(root, columns=("risk", "file", "source"), show="headings", height=12)
        self.tree.heading("risk", text="risk")
        self.tree.heading("file", text="file")
        self.tree.heading("source", text="source")
        self.tree.column("risk", width=80)
        self.tree.column("file", width=320)
        self.tree.column("source", width=380)
        self.tree.pack(fill="both", expand=True, padx=8)
        self.tree.bind("<<TreeviewSelect>>", self.show_detail)

        self.detail = Text(root, height=12, wrap="word")
        self.detail.pack(fill="both", padx=8, pady=8)
        self.events = []
        self.pending: queue.Queue = queue.Queue()
        self.watching = False
        self.refresh()

    def refresh(self):
        self.events = load_events()
        for i in self.tree.get_children():
            self.tree.delete(i)
        for ev in reversed(self.events[-200:]):
            if ev.get("event_type") == "decision":
                continue
            src = f"{ev.get('host_domain') or ev.get('host_url') or '?'} via {ev.get('referrer_domain') or '?'}"
            self.tree.insert("", END, values=(ev.get("risk"), ev.get("filename"), src))
        self.detail.delete("1.0", END)
        self.detail.insert(END, f"{len(self.events)} events from data/events.jsonl (shared with chrome extension).\nSelect a row for plain-English explanation.")

    def show_detail(self, _evt=None):
        sel = self.tree.selection()
        if not sel:
            return
        idx = self.tree.index(sel[0])
        rows = [e for e in reversed(self.events[-200:]) if e.get("event_type") != "decision"]
        ev = rows[idx]
        self.detail.delete("1.0", END)
        self.detail.insert(END, ev.get("ai_explanation") or json.dumps(ev, indent=2))

    def scan_file(self):
        p = filedialog.askopenfilename(initialdir=str(DOWNLOADS))
        if not p:
            return
        try:
            ev = enrich(Path(p))
            ev["ai_explanation"] = explain(ev)
            DATA_LOG.parent.mkdir(parents=True, exist_ok=True)
            with open(DATA_LOG, "a", encoding="utf-8") as f:
                f.write(json.dumps(ev) + "\n")
            try:
                queue_sync(ev)  # no-op until DOWNLOAD_SENSE_CLOUD_URL is set
            except Exception:
                pass
            self.refresh()
            messagebox.showinfo("DownloadSense", ev["ai_explanation"])
        except Exception as e:
            messagebox.showerror("DownloadSense", str(e))

    # ---- run-guard ----

    def start_watch(self):
        if self.watching:
            messagebox.showinfo("DownloadSense", f"Already watching {DOWNLOADS}.")
            return

        def _run():
            from engine.watcher import watch
            watch(DOWNLOADS, DATA_LOG, on_event=self.pending.put)

        t = threading.Thread(target=_run, daemon=True)
        t.start()
        self.watching = True
        self.root.after(500, self._poll)
        messagebox.showinfo("DownloadSense", f"Watching {DOWNLOADS} live. Risky downloads will pop up before you run them.")

    def _poll(self):
        """Drain watcher events in the Tk thread; prompt only for guard-worthy ones."""
        try:
            while True:
                ev = self.pending.get_nowait()
                self.refresh()
                if self._needs_guard(ev):
                    self._guard_dialog(ev)
        except queue.Empty:
            pass
        if self.watching:
            self.root.after(500, self._poll)

    @staticmethod
    def _needs_guard(ev: dict) -> bool:
        if ev.get("risk") not in GUARD_RISKS:
            return False
        ext = (ev.get("extension") or "").lower()
        if ext in GUARD_EXTS:
            return True
        # zip with inner exe, or pdf that can launch — ext alone isn't enough
        if ev.get("zip_contains_exe"):
            return True
        markers = " ".join(ev.get("file_markers", []))
        return "/Launch" in markers

    def _guard_dialog(self, ev: dict):
        shown_at = time.monotonic()
        dlg = Toplevel(self.root)
        dlg.title(f"DownloadSense - {ev.get('risk', '').upper()}: {ev.get('filename')}")
        dlg.transient(self.root)
        dlg.grab_set()
        Label(dlg, text=f"{ev.get('filename')}  [{ev.get('risk')}]", font=("Segoe UI", 11, "bold")).pack(padx=12, pady=(12, 4))
        body = Text(dlg, height=12, width=72, wrap="word")
        body.pack(padx=12, pady=4)
        body.insert(END, ev.get("ai_explanation") or json.dumps(ev, indent=2))
        body.config(state="disabled")

        btns = Frame(dlg)
        btns.pack(pady=12)

        def decide(action: str, fn=None):
            latency_ms = int((time.monotonic() - shown_at) * 1000)
            note = None
            if fn is not None:
                try:
                    note = fn(ev)
                except Exception as e:
                    note = f"action failed: {e}"
            log_decision(ev, action, latency_ms, note)
            self.refresh()
            msg = f"Recorded: {action} ({latency_ms}ms to decide)."
            if note:
                msg += f"\n{note}"
            messagebox.showinfo("DownloadSense", msg, parent=dlg)
            dlg.destroy()

        Button(btns, text="Run in Sandbox", command=lambda: decide("sandboxed", sandbox_file)).pack(side="left", padx=6)
        Button(btns, text="Quarantine (move it away)", command=lambda: decide("quarantined", quarantine_file)).pack(side="left", padx=6)
        Button(btns, text="I trust this", command=lambda: decide("trusted")).pack(side="left", padx=6)
        dlg.protocol("WM_DELETE_WINDOW", lambda: (log_decision(ev, "dismissed", int((time.monotonic() - shown_at) * 1000)), self.refresh(), dlg.destroy()))


if __name__ == "__main__":
    root = Tk()
    App(root)
    root.mainloop()
