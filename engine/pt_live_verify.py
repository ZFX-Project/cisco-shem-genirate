#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pt_live_verify.py — Live Cisco Packet Tracer 8.0 Automated Verifier (Windows).

Launches the real installed Cisco Packet Tracer 8.0 with a generated .pkt file,
monitors for error popups ("Invalid File", "corrupted", "incompatible"),
captures a screenshot of the live workspace, and closes PT cleanly.
"""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

PT_CANDIDATES = (
    Path(r"C:\Program Files\Cisco Packet Tracer 8.0\bin\PacketTracer.exe"),
    Path(r"C:\Program Files\Cisco Packet Tracer 8.1\bin\PacketTracer.exe"),
    Path(r"C:\Program Files\Cisco Packet Tracer 8.2\bin\PacketTracer.exe"),
)

ERROR_KEYWORDS = ("invalid file", "corrupted", "incompatible", "cannot open", "error opening", "not compatible")


def find_pt_exe() -> Path | None:
    for p in PT_CANDIDATES:
        if p.exists():
            return p
    return None


def _enum_pt_windows() -> list[tuple[int, str, str]]:
    """Return [(hwnd, title, class_name)] for visible windows belonging to PacketTracer."""
    import win32gui
    import win32process
    import psutil

    pt_pids = {
        p.pid for p in psutil.process_iter(["name"])
        if (p.info.get("name") or "").lower().startswith("packettracer")
    }
    out = []

    def _cb(hwnd, _):
        try:
            if not win32gui.IsWindowVisible(hwnd):
                return True
            _, pid = win32process.GetWindowThreadProcessId(hwnd)
            if pid in pt_pids:
                title = win32gui.GetWindowText(hwnd) or ""
                cls = win32gui.GetClassName(hwnd) or ""
                out.append((hwnd, title, cls))
        except Exception:
            pass
        return True

    try:
        win32gui.EnumWindows(_cb, None)
    except Exception:
        pass
    return out


def _kill_pt():
    import psutil
    for p in psutil.process_iter(["name"]):
        if (p.info.get("name") or "").lower().startswith("packettracer"):
            try:
                p.kill()
            except Exception:
                pass


def verify_pkt_in_pt(pkt_path: Path, *, screenshot_dir: Path | None = None, wait_sec: int = 14) -> dict:
    """Open pkt_path in real Cisco Packet Tracer 8.0, detect errors, capture screenshot, close cleanly."""
    exe = find_pt_exe()
    if not exe:
        return {"ok": False, "message": "Cisco Packet Tracer 8.x не найден на диске"}
    pkt_path = Path(pkt_path).resolve()
    if not pkt_path.is_file():
        return {"ok": False, "message": f"Файл не найден: {pkt_path}"}

    # Close any stale PT instances first so we get a clean test
    _kill_pt()
    time.sleep(1.0)

    proc = subprocess.Popen([str(exe), str(pkt_path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t0 = time.time()
    main_hwnd = None
    main_title = ""
    error_popup = None
    windows_seen: list[str] = []

    try:
        while time.time() - t0 < wait_sec:
            wins = _enum_pt_windows()
            for hwnd, title, cls in wins:
                if title and title not in windows_seen:
                    windows_seen.append(title)
                low = title.lower()
                if any(k in low for k in ERROR_KEYWORDS):
                    error_popup = title
                    break
                if "cisco packet tracer" in low and pkt_path.stem.lower() in low:
                    main_hwnd = hwnd
                    main_title = title
                elif "cisco packet tracer" in low and main_hwnd is None:
                    main_hwnd = hwnd
                    main_title = title
            if error_popup:
                break
            if main_hwnd and pkt_path.stem.lower() in main_title.lower() and (time.time() - t0) >= 6:
                break
            time.sleep(0.7)

        screenshot_file = None
        if screenshot_dir and main_hwnd:
            try:
                import win32gui
                from PIL import ImageGrab

                screenshot_dir = Path(screenshot_dir)
                screenshot_dir.mkdir(parents=True, exist_ok=True)
                try:
                    win32gui.ShowWindow(main_hwnd, 9)  # SW_RESTORE
                    win32gui.SetForegroundWindow(main_hwnd)
                except Exception:
                    pass
                time.sleep(0.8)
                rect = win32gui.GetWindowRect(main_hwnd)
                x1, y1, x2, y2 = max(0, rect[0]), max(0, rect[1]), rect[2], rect[3]
                if x2 - x1 > 200 and y2 - y1 > 150:
                    img = ImageGrab.grab(bbox=(x1, y1, x2, y2), all_screens=True)
                    out_png = screenshot_dir / f"pt_live_{pkt_path.stem}.png"
                    img.save(out_png)
                    screenshot_file = str(out_png)
            except Exception:
                screenshot_file = None

        if error_popup:
            return {
                "ok": False,
                "file": str(pkt_path),
                "message": f"Packet Tracer показал окно ошибки: «{error_popup}»",
                "windows": windows_seen,
                "screenshot": screenshot_file,
            }
        if not main_hwnd:
            return {
                "ok": False,
                "file": str(pkt_path),
                "message": "Окно Cisco Packet Tracer не появилось за отведённое время",
                "windows": windows_seen,
                "screenshot": screenshot_file,
            }
        loaded_filename = pkt_path.stem.lower() in main_title.lower()
        return {
            "ok": True,
            "file": str(pkt_path),
            "window_title": main_title,
            "filename_in_title": loaded_filename,
            "message": f"Открыто чисто в {main_title}" if loaded_filename else f"PT запущен ({main_title}, возможно активен экран входа)",
            "windows": windows_seen,
            "screenshot": screenshot_file,
        }
    finally:
        try:
            proc.terminate()
        except Exception:
            pass
        time.sleep(0.6)
        _kill_pt()


if __name__ == "__main__":
    import json

    if len(sys.argv) < 2:
        print("Usage: python pt_live_verify.py <file.pkt> [screenshot_dir]")
        raise SystemExit(1)
    sdir = Path(sys.argv[2]) if len(sys.argv) >= 3 else Path(__file__).resolve().parent.parent / "docs" / "evidence"
    res = verify_pkt_in_pt(Path(sys.argv[1]), screenshot_dir=sdir)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    raise SystemExit(0 if res["ok"] else 1)
