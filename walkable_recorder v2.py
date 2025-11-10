#!/usr/bin/env python3
"""
Walkable Tile Recorder — Enhanced v3

Why this version?
- Fixes "stuck on Discovering…" even when the console shows addresses.
- Uses a **Queue** to deliver Frida address messages to the Tkinter UI loop.
  The UI starts recording **as soon as the first message arrives**, no race with Events.
- Frida **detach happens in the worker thread** (never on the UI thread).
- Robust base resolution + arch‑aware this‑register; user can tweak X/Y offsets.
- Live coords, tile count, timer.
- Overwrite‑safe autosave and Save As… dialog.
- Prints and shows the **exact absolute save path**, plus Copy Path.
- Adds a small emergency panel to paste addresses manually and force-start.

Dependencies:
    pip install pymem frida

Run:
    python walkable_recorder_v3.py
"""

from __future__ import annotations
import json
import threading
import time
import queue
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional, Tuple

# GUI
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

# External deps
import pymem
import frida

# ------------------------------ Defaults ------------------------------
DEFAULT_PROCESS_NAME   = "Endless.exe"   # adjust if needed
DEFAULT_REL_OFFSET_HEX = "0xEEC88"      # relative to main module base
DEFAULT_X_OFFSET_HEX   = "0x08"         # offset from `this` to X short
DEFAULT_Y_OFFSET_HEX   = "0x0C"         # offset from `this` to Y short (try 0x04 if your build differs)
POLL_INTERVAL_SEC      = 0.20
DISCOVERY_TIMEOUT_SEC  = 15

# ------------------------------ State ------------------------------
@dataclass
class RecorderState:
    x_address: Optional[int] = None
    y_address: Optional[int] = None
    pm: Optional[pymem.Pymem] = None
    session: Optional[frida.core.Session] = None
    recording: bool = False
    tiles: set = None  # set[(x, y)]
    lock: threading.Lock = None
    start_ts: Optional[float] = None
    stop_ts: Optional[float] = None

    def __post_init__(self):
        self.tiles = set()
        self.lock = threading.Lock()

state = RecorderState()

# Messages from Frida → UI
addr_queue: "queue.Queue[Tuple[int, int]]" = queue.Queue()

# ------------------------------ Helpers ------------------------------
def safe_int_hex(s: str) -> int:
    s = s.strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s)

def human_ts_filename(prefix="walkable", ext=".json") -> str:
    return f"{prefix}-{datetime.now().strftime('%Y%m%d-%H%M%S')}{ext}"

def unique_path(base_dir: Path, filename: str) -> Path:
    base_dir.mkdir(parents=True, exist_ok=True)
    candidate = base_dir / filename
    if not candidate.exists():
        return candidate
    stem, suffix = candidate.stem, candidate.suffix
    i = 1
    while True:
        cand = base_dir / f"{stem} ({i}){suffix}"
        if not cand.exists():
            return cand
        i += 1

def write_json_exact(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)
    return path.resolve()

def format_elapsed(start_ts: Optional[float], end_ts: Optional[float] = None) -> str:
    if not start_ts:
        return "00:00"
    end = end_ts if end_ts is not None else time.time()
    secs = max(0, int(end - start_ts))
    return f"{secs // 60:02d}:{secs % 60:02d}"

# ------------------------------ Frida hooks ------------------------------

def on_message_xy(message, data):
    # Called on a Frida thread — keep it tiny & thread-safe
    if message.get("type") == "send":
        payload = message.get("payload") or {}
        try:
            x_ptr = int(payload["x_address"], 16)
            y_ptr = int(payload["y_address"], 16)
            # store once; ok if repeated
            state.x_address = x_ptr
            state.y_address = y_ptr
            print(f"Found addresses → X: {hex(x_ptr)}, Y: {hex(y_ptr)}")
            try:
                addr_queue.put_nowait((x_ptr, y_ptr))
            except queue.Full:
                pass
        except Exception as e:
            print("Failed parsing addresses from Frida message:", e)
    else:
        print("Frida message:", message)

def start_frida_session_xy(process_name: str, rel_offset: int, x_off: int, y_off: int):
    """Attach and hook target function to discover X/Y addresses.
    Uses main module base + rel_offset and an arch-aware this-register.
    """
    # Clean previous session
    if state.session:
        try:
            state.session.detach()
        except Exception:
            pass
        state.session = None

    print("Hooking movement function to get X/Y addresses…")
    session = frida.attach(process_name)
    state.session = session

    script_code = f'''
    var main = Process.enumerateModules()[0];
    var baseAddress = main.base.add(ptr("{rel_offset}"));

    function getThisReg(ctx) {{
      try {{ return (Process.pointerSize === 8) ? ctx.rcx : ctx.ecx; }}
      catch (e) {{ return ptr(0); }}
    }}

    Interceptor.attach(baseAddress, {{
      onEnter: function(args) {{
        var reg = getThisReg(this.context);
        var xAddress = reg.add({x_off});
        var yAddress = reg.add({y_off});
        send({{x_address: xAddress.toString(), y_address: yAddress.toString()}});
      }}
    }});
    '''
    script = session.create_script(script_code)
    script.on('message', on_message_xy)
    script.load()

# ------------------------------ Memory read ------------------------------

def get_player_coords() -> Tuple[Optional[int], Optional[int]]:
    if state.pm is None or state.x_address is None or state.y_address is None:
        return None, None
    try:
        x = state.pm.read_short(state.x_address)
        y = state.pm.read_short(state.y_address)
        return x, y
    except Exception as e:
        print(f"Error reading player coordinates: {e}")
        return None, None

# ------------------------------ GUI ------------------------------
class App(ttk.Frame):
    def __init__(self, master: tk.Tk):
        super().__init__(master, padding=12)
        master.title("Walkable Tile Recorder — Enhanced v3")
        master.geometry("700x520")
        master.minsize(680, 500)

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass

        # ---- Inputs ----
        gridr = 0
        ttk.Label(self, text="Process:").grid(row=gridr, column=0, sticky="w")
        self.proc_entry = ttk.Entry(self)
        self.proc_entry.insert(0, DEFAULT_PROCESS_NAME)
        self.proc_entry.grid(row=gridr, column=1, sticky="ew", padx=(8,0))

        gridr += 1
        ttk.Label(self, text="Rel. Offset (hex):").grid(row=gridr, column=0, sticky="w")
        self.rel_entry = ttk.Entry(self, width=16)
        self.rel_entry.insert(0, DEFAULT_REL_OFFSET_HEX)
        self.rel_entry.grid(row=gridr, column=1, sticky="w", padx=(8,0))

        gridr += 1
        ttk.Label(self, text="X Offset (hex):").grid(row=gridr, column=0, sticky="w")
        self.xoff_entry = ttk.Entry(self, width=16)
        self.xoff_entry.insert(0, DEFAULT_X_OFFSET_HEX)
        self.xoff_entry.grid(row=gridr, column=1, sticky="w", padx=(8,0))

        gridr += 1
        ttk.Label(self, text="Y Offset (hex):").grid(row=gridr, column=0, sticky="w")
        self.yoff_entry = ttk.Entry(self, width=16)
        self.yoff_entry.insert(0, DEFAULT_Y_OFFSET_HEX)
        self.yoff_entry.grid(row=gridr, column=1, sticky="w", padx=(8,0))

        # ---- Status ----
        gridr += 1
        self.coord_label = ttk.Label(self, text="Current Coordinates: (—, —)", font=("Segoe UI", 11))
        self.coord_label.grid(row=gridr, column=0, columnspan=3, sticky="w", pady=(8,0))

        gridr += 1
        self.status_label = ttk.Label(self, text="Idle. Press Start or F1.", foreground="blue")
        self.status_label.grid(row=gridr, column=0, columnspan=3, sticky="w", pady=(4,0))

        gridr += 1
        self.counter_label = ttk.Label(self, text="Tiles: 0    Elapsed: 00:00")
        self.counter_label.grid(row=gridr, column=0, columnspan=3, sticky="w", pady=(0,12))

        # ---- Buttons ----
        gridr += 1
        btns = ttk.Frame(self)
        btns.grid(row=gridr, column=0, columnspan=3, sticky="w", pady=(0,8))
        self.start_btn = ttk.Button(btns, text="▶ Start (F1)", command=self.start_recording)
        self.stop_btn  = ttk.Button(btns, text="⏹ Stop & Save (F2)", command=self.stop_and_save, state="disabled")
        self.clear_btn = ttk.Button(btns, text="🧹 Clear", command=self.clear_tiles, state="disabled")
        self.saveas_btn= ttk.Button(btns, text="💾 Save As…", command=self.save_as_dialog, state="disabled")
        self.start_btn.pack(side="left", padx=(0,10))
        self.stop_btn.pack(side="left", padx=(0,10))
        self.clear_btn.pack(side="left", padx=(0,10))
        self.saveas_btn.pack(side="left")

        # ---- Saved path & copy ----
        gridr += 1
        self.saved_to_label = ttk.Label(self, text="Saved to: —")
        self.saved_to_label.grid(row=gridr, column=0, columnspan=3, sticky="w", pady=(6,4))

        gridr += 1
        self.copy_path_btn = ttk.Button(self, text="Copy Path", command=self.copy_saved_path, state="disabled")
        self.copy_path_btn.grid(row=gridr, column=0, sticky="w")
        self._last_saved_path: Optional[Path] = None

        # ---- Emergency: manual addresses ----
        gridr += 1
        sep = ttk.Separator(self, orient="horizontal")
        sep.grid(row=gridr, column=0, columnspan=3, sticky="ew", pady=(10,6))
        gridr += 1
        ttk.Label(self, text="Manual addresses (optional):").grid(row=gridr, column=0, sticky="w")
        self.man_x = ttk.Entry(self, width=18)
        self.man_y = ttk.Entry(self, width=18)
        self.man_x.insert(0, "0x0")
        self.man_y.insert(0, "0x0")
        self.man_x.grid(row=gridr, column=1, sticky="w", padx=(8,0))
        self.man_y.grid(row=gridr, column=2, sticky="w", padx=(8,0))
        gridr += 1
        self.force_btn = ttk.Button(self, text="⚡ Force Start With Addresses", command=self.force_start_with_manual, state="normal")
        self.force_btn.grid(row=gridr, column=0, sticky="w", pady=(4,0))

        # Layout config
        self.grid(sticky="nsew")
        self.columnconfigure(1, weight=1)
        self.master.grid_columnconfigure(0, weight=1)

        # Key bindings
        self.master.bind("<F1>", lambda e: self.start_recording())
        self.master.bind("<F2>", lambda e: self.stop_and_save())

        # UI tick
        self._ui_update_loop()

    # -------------------- Actions --------------------
    def _parse_offsets(self) -> Tuple[int, int, int]:
        rel_raw = self.rel_entry.get().strip() or DEFAULT_REL_OFFSET_HEX
        xo_raw  = self.xoff_entry.get().strip() or DEFAULT_X_OFFSET_HEX
        yo_raw  = self.yoff_entry.get().strip() or DEFAULT_Y_OFFSET_HEX
        rel = safe_int_hex(rel_raw)
        xo  = safe_int_hex(xo_raw)
        yo  = safe_int_hex(yo_raw)
        return rel, xo, yo

    def _attach_and_discover_worker(self, process: str, rel: int, xo: int, yo: int):
        err: Optional[str] = None
        try:
            # Attach with pymem for later reads
            state.pm = pymem.Pymem(process)

            # Start Frida hook (will push a message into addr_queue)
            start_frida_session_xy(process, rel, xo, yo)

            # Wait until a message arrives or timeout; UI will also poll the queue.
            t0 = time.time()
            while time.time() - t0 < DISCOVERY_TIMEOUT_SEC:
                if not addr_queue.empty():
                    break
                time.sleep(0.05)
            else:
                err = (
                    "Timeout while discovering X/Y addresses. Move once in-game, or adjust offsets.\n"
                    "Tip: Try Y offset 0x04 vs 0x0C depending on build."
                )
        except Exception as e:
            err = str(e)
        finally:
            # Always detach Frida here (off UI thread)
            try:
                if state.session:
                    state.session.detach()
            except Exception:
                pass
            state.session = None

        def finish_ui():
            if err and addr_queue.empty():
                try:
                    if state.pm:
                        state.pm.close_process()
                except Exception:
                    pass
                state.pm = None
                messagebox.showwarning("Discovery Failed", err)
                self.status_label.config(text="Idle. Press Start or F1.", foreground="blue")
                self.start_btn.config(state="normal"); self.stop_btn.config(state="disabled")
                self.clear_btn.config(state="normal"); self.saveas_btn.config(state="normal")
                return
            # otherwise, the UI loop will pick up the addresses from the queue and start recording
        self.after(0, finish_ui)

    def _boot_recording_with_addrs(self, x_ptr: int, y_ptr: int):
        state.x_address = x_ptr
        state.y_address = y_ptr
        if state.recording:
            return
        state.recording = True
        state.start_ts = time.time()
        state.stop_ts = None
        self.status_label.config(text="Recording… Press Stop or F2 to save.", foreground="green")
        t = threading.Thread(target=self._poll_loop, daemon=True)
        t.start()

    def start_recording(self):
        if state.recording:
            return

        process = (self.proc_entry.get().strip() or DEFAULT_PROCESS_NAME)
        try:
            rel, xo, yo = self._parse_offsets()
        except Exception as e:
            messagebox.showerror("Invalid Offset", f"Could not parse offsets:\n{e}")
            return

        with state.lock:
            state.tiles.clear()
        state.start_ts = None
        state.stop_ts = None
        self.saved_to_label.config(text="Saved to: —")
        self._last_saved_path = None

        self.status_label.config(text="Discovering coordinate addresses… move once in-game.", foreground="orange")
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.clear_btn.config(state="disabled")
        self.saveas_btn.config(state="disabled")
        self.copy_path_btn.config(state="disabled")

        threading.Thread(
            target=self._attach_and_discover_worker,
            args=(process, rel, xo, yo),
            daemon=True
        ).start()

    def stop_and_save(self):
        if not state.recording:
            return
        state.recording = False
        state.stop_ts = time.time()
        self.status_label.config(text="Saving…", foreground="purple")

        with state.lock:
            tiles = list(state.tiles)
        output = {"safe_tiles": [{"X": x, "Y": y} for (x, y) in tiles]}

        default_dir = Path.cwd()
        default_name = human_ts_filename("walkable", ".json")
        save_path = unique_path(default_dir, default_name)

        try:
            saved = write_json_exact(save_path, output)
        except Exception as e:
            messagebox.showerror("Save Failed", f"Could not save file:\n{e}")
            self.status_label.config(text="Save failed.", foreground="red")
            self.start_btn.config(state="normal")
            self.stop_btn.config(state="disabled")
            self.clear_btn.config(state="normal")
            self.saveas_btn.config(state="normal")
            return

        exact = str(saved)
        self._last_saved_path = saved
        self.saved_to_label.config(text=f"Saved to: {exact}")
        self.copy_path_btn.config(state="normal")

        tiles_n = len(tiles)
        elapsed = format_elapsed(state.start_ts, state.stop_ts)
        msg = f"Saved {tiles_n} tiles to:\n{exact}\n\nRecording duration: {elapsed}"
        print(f"✅ {msg}")
        messagebox.showinfo("Success", msg)

        self.status_label.config(text="Saved.", foreground="purple")
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.clear_btn.config(state="normal")
        self.saveas_btn.config(state="normal")

        try:
            if state.pm:
                state.pm.close_process()
        except Exception:
            pass
        state.pm = None

    def clear_tiles(self):
        with state.lock:
            n = len(state.tiles)
            state.tiles.clear()
        self.counter_label.config(text="Tiles: 0    Elapsed: 00:00")
        self.status_label.config(text=f"Cleared {n} tiles.", foreground="blue")

    def save_as_dialog(self):
        default_name = human_ts_filename("walkable", ".json")
        target = filedialog.asksaveasfilename(
            initialdir=str(Path.cwd()),
            initialfile=default_name,
            defaultextension=".json",
            filetypes=[("JSON Files", "*.json"), ("All Files", "*.*")],
            title="Save As…",
        )
        if not target:
            return

        path = Path(target)
        if path.exists():
            if not messagebox.askyesno("Overwrite?", f"'{path.name}' exists. Overwrite?"):
                path = unique_path(path.parent, path.name)

        with state.lock:
            tiles = list(state.tiles)
        output = {"safe_tiles": [{"X": x, "Y": y} for (x, y) in tiles]}

        try:
            saved = write_json_exact(path, output)
        except Exception as e:
            messagebox.showerror("Save Failed", f"Could not save file:\n{e}")
            return

        exact = str(saved.resolve())
        self._last_saved_path = saved
        self.saved_to_label.config(text=f"Saved to: {exact}")
        self.copy_path_btn.config(state="normal")
        print(f"✅ Saved {len(tiles)} tiles to:\n{exact}")

    def copy_saved_path(self):
        if not hasattr(self, "_last_saved_path") or not self._last_saved_path:
            return
        path_str = str(self._last_saved_path)
        self.master.clipboard_clear()
        self.master.clipboard_append(path_str)
        self.status_label.config(text="Path copied to clipboard.", foreground="purple")

    def force_start_with_manual(self):
        try:
            x_ptr = safe_int_hex(self.man_x.get())
            y_ptr = safe_int_hex(self.man_y.get())
        except Exception as e:
            messagebox.showerror("Invalid manual addresses", f"Enter hex like 0x297d9c0.\n{e}")
            return
        self._boot_recording_with_addrs(x_ptr, y_ptr)

    # -------------------- Background loops --------------------
    def _poll_loop(self):
        while state.recording:
            x, y = get_player_coords()
            if x is not None and y is not None:
                self.after(0, self._update_coord_ui, x, y)
                with state.lock:
                    if state.recording:
                        state.tiles.add((x, y))
            time.sleep(POLL_INTERVAL_SEC)

    def _update_coord_ui(self, x: int, y: int):
        self.coord_label.config(text=f"Current Coordinates: ({x}, {y})")

    def _ui_update_loop(self):
        # Consume any queued address messages and start recording if needed
        try:
            while True:
                x_ptr, y_ptr = addr_queue.get_nowait()
                if not state.recording:
                    self._boot_recording_with_addrs(x_ptr, y_ptr)
        except queue.Empty:
            pass

        with state.lock:
            tiles_n = len(state.tiles)
        elapsed = format_elapsed(state.start_ts, state.stop_ts if not state.recording else None)
        self.counter_label.config(text=f"Tiles: {tiles_n}    Elapsed: {elapsed}")
        self.after(200, self._ui_update_loop)

# ------------------------------ Entrypoint ------------------------------

def main():
    root = tk.Tk()
    App(root)
    root.mainloop()

if __name__ == "__main__":
    main()
