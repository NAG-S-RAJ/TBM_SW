"""Live log window, SGW traffic capture and save-on-exit for the TBM scripts (Linux: tcpdump, Windows: Wireshark)."""

"""TBM log UI, WebSocket instrumentation, traffic capture, and capture upload."""

import datetime
import getpass
import json
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections import deque
from urllib.parse import urlsplit, urlunsplit

import requests

try:
    # websocket-client (pip install websocket-client)
    from websocket import WebSocketApp as _ClientWebSocketApp
except ImportError:
    _ClientWebSocketApp = None

if os.name == "nt":
    from .proxy_auth import enable_windows_proxy_auth
else:
    def enable_windows_proxy_auth(report=None):
        return None
from .sgw_decoder import decode_frame, parse_hex_lines, parse_tshark_hex_lines
from .output_paths import LOG_DIR, ensure_output_dir, set_file_owner

IS_WINDOWS = os.name == "nt"
SGW_MAC = os.getenv("SGW_MAC", "ec:fa:03:00:cb:11")
CAPTURE_INTERFACE = os.getenv("CAPTURE_INTERFACE", "Ethernet" if IS_WINDOWS else "eth0")
WIRESHARK_DIR = os.getenv("WIRESHARK_DIR", r"C:\Program Files\Wireshark")
TSHARK_HEX_LINE = re.compile(r"^[0-9a-fA-F]{4,}  [0-9a-fA-F]{2}")
# Same capture as: tcpdump -i eth0 -nn -e -s 0 'ether host <SGW_MAC> and not ether proto 0x88f7'
CAPTURE_FILTER = f"ether host {SGW_MAC} and not ether proto 0x88f7"
SGW_UPLOAD_INTERVAL_SECONDS = 2
SGW_UPLOAD_MAX_LINES = 20
TBM_UPLOAD_MAX_LINES = 50
# TX/RX are not forwarded: the server already logs every message it exchanges with the TBM.
FORWARDED_SOURCES = ("TBM", "CAPTURE")
WINDOW_MAX_LINES = 5000


class _SyncWebSocketApp:
    """websocket-client style app built on the 'websockets' package, used when websocket-client is missing."""

    def __init__(self, url, on_open=None, on_message=None, on_error=None, on_close=None):
        self.url = url
        self.on_open, self.on_message, self.on_error, self.on_close = on_open, on_message, on_error, on_close
        self._connection = None
        self._send_lock = threading.Lock()

    def _callback(self, callback, *args):
        if callback is None:
            return
        try:
            callback(self, *args)
        except Exception as error:
            if callback is not self.on_error and self.on_error is not None:
                self.on_error(self, error)

    def send(self, data):
        connection = self._connection
        if connection is None:
            raise ConnectionError("WebSocket is not connected")
        with self._send_lock:
            connection.send(data)

    def close(self):
        connection = self._connection
        if connection is not None:
            connection.close()

    def run_forever(self, ping_interval=20, ping_timeout=10, **_):
        from websockets.sync.client import connect

        connection = None
        try:
            connection = connect(self.url, ping_interval=ping_interval, ping_timeout=ping_timeout, open_timeout=15)
            self._connection = connection
            self._callback(self.on_open)
            for message in connection:
                self._callback(self.on_message, message)
        except Exception as error:
            self._callback(self.on_error, error)
        finally:
            self._connection = None
            if connection is not None:
                connection.close()
            self._callback(self.on_close, getattr(connection, "close_code", None),
                           getattr(connection, "close_reason", None))


WebSocketApp = _ClientWebSocketApp or _SyncWebSocketApp


class _LogStream:
    """Mirror complete print() lines into the monitor while preserving terminal output."""

    def __init__(self, monitor, original):
        self.monitor = monitor
        self.original = original
        self.buffer = threading.local()

    def write(self, text):
        self.original.write(text)
        pending = getattr(self.buffer, "text", "") + text
        *lines, self.buffer.text = pending.split("\n")
        for line in lines:
            if line.strip():
                self.monitor.log("TBM", line, echo=False)
        return len(text)

    def flush(self):
        self.original.flush()

    def __getattr__(self, name):
        return getattr(self.original, name)


class TbmMonitor:
    def __init__(self, name):
        self.name = name
        self.vin = ""
        self.lines = []
        self.view_queue = queue.Queue()
        self.lock = threading.Lock()
        self.sgw_pending = []
        self.sgw_dropped = 0
        self.sgw_packets = 0
        self.tbm_pending = []
        self.tbm_dropped = 0
        self.ws = None
        self.server_http_url = None
        self.server_connected = False
        self.approved = False
        self.stop_event = threading.Event()
        self.shutdown_callbacks = []
        self.capture_file = None
        self.capture_processes = []
        self.started_at = datetime.datetime.now()
        self._terminal = sys.stdout
        # Redirect prints from legacy TBM handlers into the same UI/log pipeline.
        sys.stdout = _LogStream(self, sys.stdout)
        try:
            enable_windows_proxy_auth(report=lambda message: self.log("TBM", message))
        except Exception as error:
            self.log("TBM", f"ERROR Windows proxy sign-on unavailable: {error}")

    # ------------------------------------------------------------------ logging

    def log(self, source, text, echo=True):
        text = text if isinstance(text, str) else repr(text)
        line = f"{datetime.datetime.now().strftime('%H:%M:%S.%f')[:-3]} [{source}] {text.rstrip()}"
        with self.lock:
            self.lines.append(line)
            # Keep relevant logs until approval; the server drops log batches from unapproved VINs.
            if source in FORWARDED_SOURCES:
                if len(self.tbm_pending) < 1000:
                    self.tbm_pending.append(line[:400])
                else:
                    self.tbm_dropped += 1
        self.view_queue.put((source, line))
        if echo:
            self._terminal.write(line + "\n")

    # ---------------------------------------------------------------- websocket

    def create_websocket(self, url, on_open, on_message, on_error, on_close):
        """Wrap the selected WebSocket client to log traffic and track approval state."""
        monitor = self
        parsed_url = urlsplit(url)
        http_scheme = {"ws": "http", "wss": "https"}.get(parsed_url.scheme)
        if http_scheme:
            base_path = parsed_url.path.rsplit("/", 1)[0]
            self.server_http_url = urlunsplit((http_scheme, parsed_url.netloc, base_path, "", "")).rstrip("/")

        class MonitoredWebSocketApp(WebSocketApp):
            def send(self, data, *args, **kwargs):
                monitor.log("TX -> SERVER", data)
                return super().send(data, *args, **kwargs)

            def send_quiet(self, data):
                return super().send(data)

        def opened(ws):
            monitor.ws = ws
            monitor.server_connected = True
            on_open(ws)

        def received(ws, message):
            monitor.log("RX <- SERVER", message)
            try:
                message_type = json.loads(message).get("type")
            except (ValueError, AttributeError):
                message_type = None
            if message_type == "approved":
                monitor.approved = True
            elif message_type in ("rejected", "auth_failed", "already_connected"):
                monitor.approved = False
            on_message(ws, message)

        def closed(ws, code, message):
            if monitor.ws is ws:
                monitor.ws = None
            monitor.server_connected = False
            monitor.approved = False
            on_close(ws, code, message)

        return MonitoredWebSocketApp(url, on_open=opened, on_message=received,
                                     on_error=on_error, on_close=closed)

    def _send_capture_status(self, status, detail):
        ws = self.ws
        if ws is None:
            return
        try:
            ws.send_quiet(json.dumps({"type": "sgw_capture", "vin": self.vin, "status": status, "detail": detail}))
        except Exception:
            pass

    def _take_batch(self, pending_name, dropped_name, limit):
        pending = getattr(self, pending_name)
        batch = pending[:limit]
        dropped = getattr(self, dropped_name)
        setattr(self, pending_name, pending[limit:])
        setattr(self, dropped_name, 0)
        return batch, dropped

    def _upload_logs(self):
        while not self.stop_event.wait(SGW_UPLOAD_INTERVAL_SECONDS):
            ws = self.ws
            if ws is None or not self.approved:
                continue
            with self.lock:
                tbm_batch, tbm_dropped = self._take_batch("tbm_pending", "tbm_dropped", TBM_UPLOAD_MAX_LINES)
                sgw_batch = self.sgw_pending[:SGW_UPLOAD_MAX_LINES]
                sgw_dropped = self.sgw_dropped + len(self.sgw_pending) - len(sgw_batch)
                self.sgw_pending = []
                self.sgw_dropped = 0
            messages = []
            if tbm_batch or tbm_dropped:
                messages.append({"type": "tbm_log", "vin": self.vin, "lines": tbm_batch, "dropped": tbm_dropped})
            if sgw_batch or sgw_dropped:
                messages.append({"type": "sgw_traffic", "vin": self.vin, "lines": sgw_batch, "dropped": sgw_dropped})
            for message in messages:
                try:
                    ws.send_quiet(json.dumps(message))
                except Exception as error:
                    if message["type"] == "tbm_log":
                        with self.lock:
                            self.tbm_pending[:0] = tbm_batch
                    self._terminal.write(f"Unable to forward logs to server: {error}\n")
                    break

    # ------------------------------------------------------------------ capture

    def start_capture(self):
        if IS_WINDOWS:
            self._start_wireshark_capture()
        else:
            self._start_tcpdump_capture()

    def _start_capture_threads(self, reader, decoder):
        packet_lines = queue.Queue()
        threading.Thread(target=self._pump_lines, args=(reader.stdout, packet_lines), daemon=True).start()
        threading.Thread(target=decoder, args=(packet_lines,), daemon=True).start()
        for process in self.capture_processes:
            threading.Thread(target=self._read_capture_errors, args=(process,), daemon=True).start()
        self.log("CAPTURE", f"Started on {CAPTURE_INTERFACE} filter='{CAPTURE_FILTER}' file={self.capture_file}")
        self._send_capture_status("started", f"interface={CAPTURE_INTERFACE} sgw_mac={SGW_MAC}")

    @staticmethod
    def _wireshark_tool(name):
        found = shutil.which(name)
        if found:
            return found
        candidate = os.path.join(WIRESHARK_DIR, name + ".exe")
        return candidate if os.path.exists(candidate) else None

    def _start_wireshark_capture(self):
        dumpcap, tshark = self._wireshark_tool("dumpcap"), self._wireshark_tool("tshark")
        if not dumpcap or not tshark:
            self.log("CAPTURE", "ERROR Wireshark (dumpcap/tshark) not found. Install Wireshark with Npcap, "
                                "or set WIRESHARK_DIR to its folder")
            return
        self.capture_file = os.path.join(
            tempfile.gettempdir(), f"tbm_capture_{self.started_at.strftime('%Y%m%d_%H%M%S')}.pcapng")
        # A separate process group lets stop_capture send Ctrl+Break so the capture file is closed cleanly.
        group = subprocess.CREATE_NEW_PROCESS_GROUP
        writer = subprocess.Popen([dumpcap, "-i", CAPTURE_INTERFACE, "-f", CAPTURE_FILTER, "-q", "-w", self.capture_file],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, creationflags=group)
        reader = subprocess.Popen([tshark, "-i", CAPTURE_INTERFACE, "-f", CAPTURE_FILTER, "-l", "-n", "-x"],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
                                  creationflags=group)
        self.capture_processes = [writer, reader]
        self._start_capture_threads(reader, self._decode_tshark_packets)

    def _start_tcpdump_capture(self):
        if not shutil.which("tcpdump"):
            self.log("CAPTURE", "ERROR tcpdump not installed. Install with: sudo apt install tcpdump")
            return
        prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
        user = [] if os.geteuid() == 0 else ["-Z", getpass.getuser()]
        base = prefix + ["tcpdump", "-i", CAPTURE_INTERFACE, "-nn", "-e", "-s", "0"] + user
        self.capture_file = os.path.join(
            tempfile.gettempdir(), f"tbm_capture_{self.started_at.strftime('%Y%m%d_%H%M%S')}.pcap")
        writer = subprocess.Popen(base + ["-U", "-w", self.capture_file, CAPTURE_FILTER],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        reader = subprocess.Popen(base + ["-l", "-xx", CAPTURE_FILTER],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        self.capture_processes = [writer, reader]
        self._start_capture_threads(reader, self._decode_packets)

    @staticmethod
    def _pump_lines(stream, target_queue):
        for line in stream:
            target_queue.put(line.rstrip("\n"))

    def _decode_packets(self, packet_lines):
        """Groups tcpdump -xx output (header line + hex lines) into packets and decodes each one."""
        header, hex_lines = None, []
        while True:
            try:
                line = packet_lines.get(timeout=0.3)
            except queue.Empty:
                line = None
            is_hex = line is not None and line.startswith(("\t", " ")) and "0x" in line[:12]
            if header is not None and not is_hex:
                self._record_packet(header, hex_lines)
                header, hex_lines = None, []
            if line is None:
                continue
            if is_hex:
                hex_lines.append(line)
            elif line.strip():
                header = line.strip()

    def _decode_tshark_packets(self, packet_lines):
        """Groups tshark -x output (summary line, hex dump lines, blank line) into packets and decodes each one."""
        hex_lines = []
        while True:
            try:
                line = packet_lines.get(timeout=0.3)
            except queue.Empty:
                line = None
            if line is not None and TSHARK_HEX_LINE.match(line):
                hex_lines.append(line)
                continue
            if hex_lines:
                timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")
                self._record_frame(timestamp, lambda: parse_tshark_hex_lines(hex_lines), "")
                hex_lines = []

    def _record_packet(self, header, hex_lines):
        timestamp = header.split(" ", 1)[0]
        self._record_frame(timestamp, lambda: parse_hex_lines(hex_lines) if hex_lines else None, header)

    def _record_frame(self, timestamp, frame_bytes, fallback):
        try:
            frame = frame_bytes()
            decoded = decode_frame(frame, SGW_MAC) if frame else fallback
        except Exception as error:
            decoded = f"(decode error {error}) {fallback}"
        text = f"{timestamp} {decoded}"
        self.sgw_packets += 1
        self.log("SGW", text, echo=False)
        with self.lock:
            if len(self.sgw_pending) < 500:
                self.sgw_pending.append(text[:400])
            else:
                self.sgw_dropped += 1

    def _read_capture_errors(self, process):
        for message in process.stderr:
            message = message.strip()
            if not message:
                continue
            if "password is required" in message:
                message += " -> run 'sudo visudo' and allow tcpdump without password, or start the TBM script with sudo"
            self.log("CAPTURE", message)
        if process.wait() not in (0, -signal.SIGINT) and not self.stop_event.is_set():
            self.log("CAPTURE", f"ERROR tcpdump exited with code {process.returncode}")
            self._send_capture_status("failed", f"tcpdump exit code {process.returncode}")

    def stop_capture(self):
        for process in self.capture_processes:
            if process.poll() is None:
                try:
                    process.send_signal(signal.CTRL_BREAK_EVENT if IS_WINDOWS else signal.SIGINT)
                except PermissionError:
                    subprocess.run(["sudo", "-n", "kill", "-INT", str(process.pid)], check=False)
                except OSError:
                    process.terminate()
        for process in self.capture_processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
        if self.capture_processes:
            self.log("CAPTURE", f"Stopped. SGW packets seen: {self.sgw_packets}")
            self._send_capture_status("stopped", f"packets={self.sgw_packets}")

    # --------------------------------------------------------------------- save

    def default_file_name(self):
        return f"TBM_{self.vin or self.name}_{self.started_at.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex}.pcapng"

    def save(self, target):
        target = os.path.abspath(os.path.expanduser(target))
        if not target.lower().endswith((".pcapng", ".pcap")):
            target += ".pcapng"
        os.makedirs(os.path.dirname(target), exist_ok=True)
        saved = []
        if self.capture_file and os.path.exists(self.capture_file):
            editcap = shutil.which("editcap") or (self._wireshark_tool("editcap") if IS_WINDOWS else None)
            source_format = os.path.splitext(self.capture_file)[1].lower()
            target_format = os.path.splitext(target)[1].lower()
            if source_format != target_format and not editcap:
                target = os.path.splitext(target)[0] + source_format
                self.log("CAPTURE", f"editcap not found; capture saved in {source_format.lstrip('.')} format")
            if source_format != target_format and editcap:
                with open(target, "xb") as capture:
                    set_file_owner(capture)
                subprocess.run([editcap, "-F", target_format.lstrip("."), self.capture_file, target], check=True)
            else:
                with open(self.capture_file, "rb") as source, open(target, "xb") as capture:
                    set_file_owner(capture)
                    shutil.copyfileobj(source, capture)
            saved.append(target)
            if target.lower().endswith(".pcapng") and self.server_http_url:
                try:
                    with open(target, "rb") as capture:
                        response = requests.put(
                            self.server_http_url + "/upload_capture",
                            data=capture,
                            headers={"Content-Type": "application/octet-stream"},
                            timeout=(10, 300)
                        )
                    response.raise_for_status()
                    self.log("CAPTURE", "PCAPNG uploaded to FOTA server")
                    saved.append("PCAPNG uploaded to FOTA server")
                except (OSError, requests.RequestException) as error:
                    self.log("CAPTURE", f"Server upload failed: {type(error).__name__}: {error}")
                    saved.append("Server upload failed; dashboard ZIP will not contain this capture")
        log_file = os.path.splitext(target)[0] + ".log"
        with self.lock, open(log_file, "x", encoding="utf-8") as file:
            set_file_owner(file)
            file.write("\n".join(self.lines) + "\n")
        saved.append(log_file)
        return saved

    def save_default(self):
        ensure_output_dir(LOG_DIR)
        return self.save(str(LOG_DIR / self.default_file_name()))

    def discard(self):
        if self.capture_file and os.path.exists(self.capture_file):
            os.remove(self.capture_file)

    # ---------------------------------------------------------------------- run

    def run(self, connection_loop):
        """Starts capture and the server connection, then shows the log window until the TBM is stopped."""
        self.start_capture()
        threading.Thread(target=self._upload_logs, daemon=True).start()
        threading.Thread(target=connection_loop, daemon=True).start()
        stop_requested = threading.Event()
        signal.signal(signal.SIGINT, lambda *_: stop_requested.set())
        signal.signal(signal.SIGTERM, lambda *_: stop_requested.set())
        if IS_WINDOWS or os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
            try:
                self._run_window(stop_requested, connection_loop)
                return
            except ImportError:
                self.log("TBM", "tkinter not available (sudo apt install python3-tk); using terminal mode")
        self._run_terminal(stop_requested)

    def _shutdown_connection(self):
        self.stop_event.set()
        for callback in self.shutdown_callbacks:
            try:
                callback()
            except Exception as error:
                self.log("TBM", f"ERROR stopping background service: {error}")
        ws = self.ws
        if ws is not None:
            try:
                ws.close()
            except Exception:
                pass
        self.stop_capture()

    def _run_terminal(self, stop_requested):
        self.log("TBM", "Running without a display. Press Ctrl+C to stop the TBM and save the capture.")
        stop_requested.wait()
        self._shutdown_connection()
        exit_code = 0
        try:
            for path in self.save_default():
                print("Saved:", path)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            self.log("TBM", f"ERROR saving capture and logs: {error}; temporary capture: {self.capture_file}")
            exit_code = 1
        sys.stdout.flush()
        os._exit(exit_code)

    def _run_window(self, stop_requested, connection_loop):
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.title(f"TBM Monitor - {self.vin or self.name}")
        root.geometry("1300x820")
        root.minsize(900, 640)
        
        bg = "#0a0e14"
        surface = "#11161d"
        surface2 = "#1a2332"
        accent = "#00d9ff"
        accent_muted = "#00b3cc"
        success = "#00ff88"
        warning = "#ffaa00"
        error = "#ff4444"
        text_primary = "#ffffff"
        text_secondary = "#b0bcc4"
        text_muted = "#7a8a98"
        
        font = "Segoe UI" if IS_WINDOWS else "DejaVu Sans"
        mono = "Consolas" if IS_WINDOWS else "DejaVu Sans Mono"
        root.configure(bg=bg)

        topbar = tk.Frame(root, bg=surface, height=90)
        topbar.pack(fill="x")
        topbar.pack_propagate(False)

        topbar_content = tk.Frame(topbar, bg=surface)
        topbar_content.pack(fill="both", expand=True, padx=24, pady=16)

        left_section = tk.Frame(topbar_content, bg=surface)
        left_section.pack(side="left", fill="both", expand=True)
        
        tk.Label(left_section, text="⚙  TBM OPERATIONS", bg=surface, fg=accent,
                 font=(font, 10, "bold")).pack(anchor="w")
        tk.Label(left_section, text="Live System Monitor", bg=surface, fg=text_primary,
                 font=(font, 26, "bold")).pack(anchor="w", pady=(4, 0))

        btn_frame = tk.Frame(topbar_content, bg=surface)
        btn_frame.pack(side="right", fill="y", padx=(20, 0))
        
        is_running = [True]
        connection_thread = [None]
        
        def stop_tbm():
            """Stop TBM and save logs (keeps monitor open)"""
            if self.stop_event.is_set():
                return
            stop_button.configure(state="disabled")
            run_button.configure(state="disabled")
            root.update_idletasks()
            self._shutdown_connection()
            is_running[0] = False
            exit_code = 0
            try:
                for path in self.save_default():
                    self.log("TBM", f"Saved: {path}")
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                self.log("TBM", f"ERROR saving capture and logs: {error}; temporary capture: {self.capture_file}")
                messagebox.showerror("Save failed", f"{error}\nTemporary capture: {self.capture_file}", parent=root)
                exit_code = 1
            self.log("TBM", "⏹ TBM Stopped - Use 'Run' to restart")
            stop_button.configure(state="normal")
            run_button.configure(state="normal")
        
        def run_tbm():
            """Start/restart TBM"""
            if is_running[0]:
                self.log("TBM", "⚠ TBM is already running")
                return
            
            run_button.configure(state="disabled")
            stop_button.configure(state="disabled")
            self.log("TBM", "▶ Starting TBM...")
            root.update_idletasks()
            
            self.stop_event.clear()
            is_running[0] = True
            self.started_at = datetime.datetime.now()
            self.sgw_packets = 0
            self.server_connected = False
            self.approved = False
            self.tbm_pending = []
            self.tbm_dropped = 0
            self.sgw_pending = []
            self.sgw_dropped = 0
            
            self.start_capture()
            
            def restart_connection():
                connection_loop()
            
            connection_thread[0] = threading.Thread(target=restart_connection, daemon=True)
            connection_thread[0].start()
            
            self.log("TBM", "✓ TBM Restarted")
            stop_button.configure(state="normal")
            run_button.configure(state="normal")
        
        def on_window_close():
            """Close monitor window"""
            if is_running[0]:
                self._shutdown_connection()
            root.destroy()
            sys.stdout.flush()
            os._exit(0)
        
        def exit_monitor():
            """Exit monitor when stop is requested"""
            if is_running[0]:
                self._shutdown_connection()
            root.destroy()
            sys.stdout.flush()
            os._exit(0)

        stop_button = tk.Button(btn_frame, text="⏹  Stop", command=stop_tbm, bg=error, fg=text_primary,
                                activebackground="#ff6666", activeforeground=text_primary,
                                font=(font, 10, "bold"), relief="flat",
                                padx=16, pady=10, cursor="hand2", bd=0)
        stop_button.pack(side="left", padx=(0, 10))
        
        run_button = tk.Button(btn_frame, text="▶  Run", command=run_tbm, bg=success, fg="#000000",
                               activebackground="#00ff99", activeforeground="#000000",
                               font=(font, 10, "bold"), relief="flat",
                               padx=16, pady=10, cursor="hand2", bd=0)
        run_button.pack(side="left")
        
        root.protocol("WM_DELETE_WINDOW", on_window_close)

        metrics = tk.Frame(root, bg=bg, height=140)
        metrics.pack(fill="x", padx=24, pady=(12, 16))
        metrics.pack_propagate(False)
        
        metrics.grid_columnconfigure(0, weight=1, uniform="metric")
        metrics.grid_columnconfigure(1, weight=1, uniform="metric")
        metrics.grid_columnconfigure(2, weight=1, uniform="metric")
        metrics.grid_columnconfigure(3, weight=1, uniform="metric")

        def make_metric(col, icon, title, detail):
            card = tk.Frame(metrics, bg=surface2, highlightbackground="#2a3844", highlightthickness=1)
            card.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else 6, 0 if col == 3 else 6), pady=0)
            
            top = tk.Frame(card, bg=surface2)
            top.pack(fill="x", padx=16, pady=(14, 4))
            tk.Label(top, text=icon, bg=surface2, fg=accent, font=(font, 16)).pack(side="left")
            tk.Label(top, text=title, bg=surface2, fg=text_muted, font=(font, 9, "bold"), anchor="w").pack(side="left", padx=(10, 0), fill="x", expand=True)
            
            value = tk.Label(card, name=f"metric_{col}", text="—", bg=surface2, fg=text_primary, font=(mono, 18, "bold"), anchor="w")
            value.pack(fill="x", padx=16, pady=(4, 2))
            
            tk.Label(card, text=detail, bg=surface2, fg=text_muted, font=(font, 8), anchor="w").pack(fill="x", padx=16, pady=(2, 14))
            return value

        server_value = make_metric(0, "🌐", "SERVER", "WebSocket connection")
        capture_value = make_metric(1, "📡", "CAPTURE", f"Interface: {CAPTURE_INTERFACE}")
        packet_value = make_metric(2, "📦", "SGW TRAFFIC", "Packets observed")
        uptime_value = make_metric(3, "⏱", "SESSION TIME", "Elapsed duration")

        content = tk.Frame(root, bg=bg)
        content.pack(fill="both", expand=True, padx=24, pady=(0, 24))

        activity_header = tk.Frame(content, bg=bg)
        activity_header.pack(fill="x", pady=(0, 14))
        tk.Label(activity_header, text="📋  Activity Stream", bg=bg, fg=text_primary,
                 font=(font, 14, "bold"), anchor="w").pack(side="left")
        count_label = tk.Label(activity_header, bg=bg, fg=text_muted, font=(font, 9), anchor="e")
        count_label.pack(side="right")

        toolbar = tk.Frame(content, bg=surface2, highlightbackground="#2a3844", highlightthickness=1)
        toolbar.pack(fill="x", pady=(0, 0))

        search_container = tk.Frame(toolbar, bg=surface2)
        search_container.pack(fill="both", expand=True, padx=16, pady=12)
        
        tk.Label(search_container, text="🔍", bg=surface2, fg=text_muted, font=(font, 11)).pack(side="left", padx=(0, 12))
        query = tk.StringVar()
        search = tk.Entry(search_container, name="search", textvariable=query, bg=surface, fg=text_primary,
                          insertbackground=accent, relief="flat", font=(font, 11), 
                          highlightthickness=1, highlightbackground="#2a3844", highlightcolor=accent)
        search.pack(side="left", fill="both", expand=True, ipady=7, ipadx=10)
        
        autoscroll = tk.BooleanVar(value=True)
        tk.Checkbutton(search_container, text="Auto-scroll", variable=autoscroll, bg=surface2, fg=text_secondary,
                       selectcolor=accent, activebackground=surface2, activeforeground=accent,
                       font=(font, 9)).pack(side="right", padx=(12, 0), pady=0)

        filters = {}
        colors = {"TX -> SERVER": "#78dbc5", "RX <- SERVER": "#8ab4f8", "SGW": "#eed29a",
                  "CAPTURE": "#c9a0f0", "TBM": "#cad7d2"}
        history = deque()
        visible_count = 0
        redraw_job = None

        log_frame = tk.Frame(content, bg=surface2, highlightbackground="#2a3844", highlightthickness=1)
        log_frame.pack(fill="both", expand=True, pady=(12, 0))
        
        view = tk.Text(log_frame, name="log_view", bg=surface, fg=text_primary, insertbackground=accent, 
                       relief="flat", font=(mono, 9), wrap="none", padx=12, pady=10, state="disabled")
        yscroll = tk.Scrollbar(log_frame, orient="vertical", command=view.yview, bg=surface, troughcolor=surface2, activebackground=accent)
        xscroll = tk.Scrollbar(log_frame, orient="horizontal", command=view.xview, bg=surface, troughcolor=surface2, activebackground=accent)
        view.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        yscroll.pack(side="right", fill="y")
        xscroll.pack(side="bottom", fill="x")
        view.pack(fill="both", expand=True)
        
        for source, color in colors.items():
            view.tag_configure(source, foreground=color)
        view.tag_configure("ERROR", foreground=error)

        def matches(source, line):
            return query.get().strip().casefold() in line.casefold()

        def insert_line(source, line):
            tags = (source, "ERROR") if "ERROR" in line or "failed" in line.lower() else (source,)
            view.insert("end", line + "\n", tags)

        def update_count():
            count_label.configure(text=f"{visible_count:,} shown  /  {len(history):,} recent")

        def redraw():
            nonlocal redraw_job, visible_count
            redraw_job = None
            view.configure(state="normal")
            view.delete("1.0", "end")
            visible_count = 0
            for source, line in history:
                if matches(source, line):
                    insert_line(source, line)
                    visible_count += 1
            view.configure(state="disabled")
            if autoscroll.get():
                view.see("end")
            update_count()

        def schedule_redraw(*_):
            nonlocal redraw_job
            if redraw_job is not None:
                root.after_cancel(redraw_job)
            redraw_job = root.after(150, redraw)

        query.trace_add("write", schedule_redraw)

        def poll():
            nonlocal visible_count
            if stop_requested.is_set():
                exit_monitor()
                return
            view.configure(state="normal")
            for _ in range(500):
                try:
                    source, line = self.view_queue.get_nowait()
                except queue.Empty:
                    break
                if len(history) == WINDOW_MAX_LINES:
                    old_source, old_line = history.popleft()
                    if redraw_job is None and matches(old_source, old_line):
                        lines = old_line.count("\n") + 1
                        view.delete("1.0", f"{lines + 1}.0")
                        visible_count -= 1
                history.append((source, line))
                if redraw_job is None and matches(source, line):
                    insert_line(source, line)
                    visible_count += 1
            view.configure(state="disabled")
            if autoscroll.get():
                view.see("end")
            
            capture_states = [p.poll() is None for p in self.capture_processes]
            capture_running = bool(capture_states) and all(capture_states)
            capture = "🟢 Running" if capture_running else "🟡 Degraded" if any(capture_states) else "🔴 Stopped"
            
            server_status = "Approved" if self.approved else "Connected" if self.server_connected else "Disconnected"
            server_icon = "🟢" if self.approved else "🟡" if self.server_connected else "🔴"
            
            server_value.configure(text=f"{server_icon} {server_status}", fg=success if self.approved else warning if self.server_connected else error)
            capture_value.configure(text=capture, fg=success if capture_running else warning)
            packet_value.configure(text=f"{self.sgw_packets:,}", fg=accent)
            
            seconds = max(0, int((datetime.datetime.now() - self.started_at).total_seconds()))
            hours, remainder = divmod(seconds, 3600)
            minutes, seconds = divmod(remainder, 60)
            uptime_value.configure(text=f"{hours:02}:{minutes:02}:{seconds:02}", fg=accent)
            
            update_count()
            root.after(200, poll)

        poll()
        root.mainloop()
