"""Watcher: FileSystemWatcher for Downloads -> enrich -> log -> explain card."""
from __future__ import annotations

import json
import time
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .enrich import enrich
from .explain import explain


class DownloadHandler(FileSystemEventHandler):
    def __init__(self, log_path: Path, on_event=None):
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.on_event = on_event  # callback(ev) — GUI hook, optional

    def _handle(self, src: str):
        p = Path(src)
        if p.is_dir() or p.name.startswith("~"):
            return
        # wait briefly for download to finish writing
        for _ in range(5):
            try:
                size1 = p.stat().st_size
                time.sleep(0.5)
                if p.stat().st_size == size1:
                    break
            except Exception:
                return
        try:
            ev = enrich(p)
            ev["ai_explanation"] = explain(ev)
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(ev) + "\n")
            print("\n" + ev["ai_explanation"] + "\n" + "-" * 60)
            if self.on_event is not None:
                try:
                    self.on_event(ev)
                except Exception as e:
                    print(f"[warn] on_event failed: {e}")
        except Exception as e:
            print(f"[error] {p.name}: {e}")

    def on_created(self, event):
        if not event.is_directory:
            self._handle(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._handle(getattr(event, "dest_path", event.src_path))


def watch(folder: Path, log_path: Path, on_event=None):
    folder = Path(folder)
    print(f"Watching {folder} -> {log_path} (Ctrl+C to stop)")
    handler = DownloadHandler(log_path, on_event=on_event)
    obs = Observer()
    obs.schedule(handler, str(folder), recursive=False)
    obs.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        obs.stop()
    obs.join()
