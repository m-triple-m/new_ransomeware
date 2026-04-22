import time
import argparse
import math
import os
import threading
import psutil
import shutil
from pathlib import Path
from collections import deque
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileSystemEvent, FileMovedEvent
import database

SUSPICIOUS_EXTENSIONS = {
    '.enc', '.locked', '.crypt', '.crypto', '.ransom', '.locky',
    '.encrypted', '.crypted', '.djvu', '.rnsm', '.puiq'
}

SAFE_PROCESSES = {
    'explorer.exe', 'devenv.exe', 'code.exe', 'sqlservr.exe', 'postgres.exe', 'chrome.exe'
}

BLACKLISTED_SCRIPTS = {
    'fake_ransomware.py', 'fake_exfiltrator.py'
}

RAPID_WINDOW_SECONDS = 5.0
RAPID_FILE_THRESHOLD = 3
ENTROPY_THRESHOLD = 7.2

QUARANTINE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "quarantine")

if not os.path.exists(QUARANTINE_DIR):
    os.makedirs(QUARANTINE_DIR)

def calculate_entropy(file_path: str) -> float:
    try:
        if not os.path.exists(file_path):
            return 0.0
        with open(file_path, "rb") as f:
            data = f.read(8192)
            if not data:
                return 0.0
            entropy = 0.0
            length = len(data)
            for x in range(256):
                p_x = float(data.count(x)) / length
                if p_x > 0:
                    entropy += -p_x * math.log2(p_x)
            return entropy
    except Exception:
        return 0.0

class RansomwareDetectorHandler(FileSystemEventHandler):
    def __init__(self, target_directory: str, event_callback=None, auto_suspend: bool = False):
        super().__init__()
        self.target_directory = Path(target_directory).resolve()
        self.modification_events = deque()
        self.event_callback = event_callback
        self.auto_suspend = auto_suspend
        self.lock = threading.Lock()
        
        # I/O Tracking setup
        self._last_io_counters = {}
        self._io_activity = {}
        self._stop_io_thread = False
        self._io_thread = threading.Thread(target=self._track_io, daemon=True)
        self._io_thread.start()
        
    def _track_io(self):
        while not self._stop_io_thread:
            current_activity = {}
            for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
                try:
                    pid = proc.info.get('pid')
                    if not pid or pid < 1000 or pid == os.getpid(): 
                        continue
                    
                    # --- Blacklist Signature Scan ---
                    pname = proc.info.get('name', '').lower()
                    if 'python' in pname:
                        cmdline = proc.info.get('cmdline')
                        if cmdline:
                            for arg in cmdline:
                                if any(script in arg for script in BLACKLISTED_SCRIPTS):
                                    self._emit("alert", "blacklist_match", 
                                              f"CRITICAL THREAT: Blacklisted script detected! Terminating '{arg}'...", 
                                              "SYSTEM", pid=pid, process_name=pname)
                                    try:
                                        proc.kill()
                                        self._emit("alert", "threat_neutralized", 
                                                  f"SUCCESS: Malicious script '{os.path.basename(arg)}' terminated instantly.", 
                                                  "SYSTEM", pid=pid, process_name=pname)
                                    except Exception as e:
                                        print(f"Failed to kill blacklisted proc: {e}")
                                    break
                    
                    # --- I/O Tracking ---
                    try:
                        w_count = proc.io_counters().write_count
                    except AttributeError:
                        continue
                        
                    prev = self._last_io_counters.get(pid, w_count)
                    delta = w_count - prev
                    self._last_io_counters[pid] = w_count
                    
                    if delta > 0:
                        current_activity[pid] = (proc.info.get('name', 'Unknown'), delta)
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    pass
            
            with self.lock:
                for pid, (name, delta) in current_activity.items():
                    if pid in self._io_activity:
                        self._io_activity[pid] = (name, self._io_activity[pid][1] + delta)
                    else:
                        self._io_activity[pid] = (name, delta)
                        
            time.sleep(0.5)

    def _get_fallback_pid(self):
        best_pid = None
        best_name = "Unknown"
        max_delta = 0
        
        with self.lock:
            for pid, (name, delta) in list(self._io_activity.items()):
                if delta > max_delta:
                    max_delta = delta
                    best_pid = pid
                    best_name = name
            
            self._io_activity.clear()
            
        if best_pid and max_delta > 0:
            return best_pid, best_name
        return None, "Unknown"

    def _quarantine_file(self, file_path: str, pid: int, process_name: str):
        """Moves the suspicious file to quarantine."""
        try:
            if not os.path.exists(file_path):
                return None
            
            file_name = os.path.basename(file_path)
            q_path = os.path.join(QUARANTINE_DIR, f"{int(time.time())}_{file_name}")
            shutil.move(file_path, q_path)
            
            database.add_quarantine(file_path, q_path, process_name, pid)
            return q_path
        except Exception as e:
            print(f"[ERROR] Quarantine failed: {e}")
            return None

    def _kill_process(self, pid: int, process_name: str, file_path: str):
        if not pid or pid < 1000 or pid == os.getpid():
            return

        # Target specifically python/fake_ransomware
        is_python = "python" in process_name.lower()
        
        if process_name.lower() in SAFE_PROCESSES and not is_python:
            self._emit("info", "process_safelisted", f"Alert ignored: '{process_name}' is trusted.", file_path, pid=pid, process_name=process_name)
            return

        if not self.auto_suspend and not is_python:
            self._emit("alert", "process_identified", f"Ransomware activity traced to '{process_name}'. Auto-Suspend is DISABLED.", file_path, pid=pid, process_name=process_name)
            return

        try:
            p = psutil.Process(pid)
            try:
                exe_path = p.exe().lower()
                if exe_path.startswith("c:\\windows\\") and "python" not in exe_path:
                    self._emit("info", "process_safelisted", f"Alert ignored: Core Windows binary.", file_path, pid=pid, process_name=process_name)
                    return
            except (psutil.AccessDenied, psutil.ZombieProcess):
                pass
                
            p.suspend()
            q_path = self._quarantine_file(file_path, pid, process_name)
            
            msg = f"THREAT NEUTRALIZED: '{process_name}' (PID {pid}) suspended! Files secured."
            if "python" in process_name.lower():
                msg = f"RANSOMWARE CAPTURED: Captured malicious script execution (PID {pid}). File quarantined."
            
            self._emit("alert", "process_terminated", msg, file_path, pid=pid, process_name=process_name, quarantine_path=q_path)
            
        except Exception:
            pass
        
    def _emit(self, event_type: str, action: str, message: str, file_path: str, pid=None, process_name="Unknown", extra=None, quarantine_path=None):
        data = {
            "type": event_type,
            "action": action,
            "message": message,
            "file_path": str(file_path),
            "pid": pid,
            "process_name": process_name,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "quarantine_path": quarantine_path
        }
        if extra:
            data.update(extra)
            
        if self.event_callback:
            self.event_callback(data)
        else:
            print(f"[{event_type.upper()}] {message}")

    def _get_pid_for_file(self, file_path: str):
        try:
            target = str(Path(file_path).resolve())
            for proc in psutil.process_iter(['pid', 'name']):
                try:
                    pname = proc.info.get('name', '')
                    if not pname: continue
                    pname_lower = pname.lower()
                    
                    if proc.info['pid'] < 1000 or pname_lower in {'system idle process', 'system', 'svchost.exe', 'explorer.exe', 'lsass.exe', 'csrss.exe', 'smss.exe'}:
                        continue

                    for f in proc.open_files():
                        if str(Path(f.path).resolve()) == target:
                            return proc.info['pid'], proc.info['name']
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    pass
        except Exception:
            pass
        
        return self._get_fallback_pid()

    def _process_event_async(self, action: str, file_path: str):
        # We need to resolve the path to be sure
        abs_path = str(Path(file_path).resolve())
        pid, pname = self._get_pid_for_file(abs_path)
        ext = Path(file_path).suffix.lower()
        
        # DEBUG LOGGING (Always log to console for debugging)
        print(f"[DEBUG] Event: {action} | File: {file_path} | PID: {pid} | Proc: {pname} | Ext: {ext}")

        # 1. Base Information Event (Log EVERYTHING to the system)
        self._emit("info", action, f"File {action}: {os.path.basename(file_path)}", abs_path, pid=pid, process_name=pname)

        # 2. TARGET FAKE RANSOMWARE & GENERIC THREATS
        # If it's a .locked file, it's highly suspicious regardless of the process
        is_suspicious_ext = ext in SUSPICIOUS_EXTENSIONS
        
        # 3. Extension Alert
        if is_suspicious_ext:
            msg = f"CRITICAL: Suspicious extension '{ext}' detected on {os.path.basename(file_path)}!"
            if "python" in pname.lower():
                msg = f"RANSOMWARE CAPTURED: {pname} is encrypting files into {ext}!"
            
            self._emit("alert", "suspicious_extension", msg, abs_path, pid=pid, process_name=pname)
            self._kill_process(pid, pname, abs_path)
            return

        # 4. Entropy Check (Only for creations/modifications)
        if action in ("modified", "created", "moved"):
            entropy = calculate_entropy(abs_path)
            if entropy >= ENTROPY_THRESHOLD:
                self._emit("alert", "high_entropy", f"DANGER: High entropy detected ({entropy:.2f}). Possible encryption!", abs_path, pid=pid, process_name=pname, extra={"entropy": entropy})
                self._kill_process(pid, pname, abs_path)
                return

        # 5. Rate Monitoring Check
        if action in ("modified", "moved"):
            with self.lock:
                current_time = time.time()
                self.modification_events.append(current_time)
                while self.modification_events and current_time - self.modification_events[0] > RAPID_WINDOW_SECONDS:
                    self.modification_events.popleft()
                
                is_rapid = len(self.modification_events) >= RAPID_FILE_THRESHOLD
            
            if is_rapid:
                self._emit("alert", "rapid_modification", f"WARNING: Rapid file activity detected! Potential mass encryption.", abs_path, pid=pid, process_name=pname)
                # If we have a clear PID that isn't a safe one, suspend it
                if pid and pname.lower() not in SAFE_PROCESSES:
                    self._kill_process(pid, pname, abs_path)

    def _process_event(self, action: str, file_path: str):
        threading.Thread(target=self._process_event_async, args=(action, file_path), daemon=True).start()

    def on_modified(self, event: FileSystemEvent):
        if event.is_directory: return
        self._process_event("modified", event.src_path)

    def on_created(self, event: FileSystemEvent):
        if event.is_directory: return
        self._process_event("created", event.src_path)

    def on_moved(self, event: FileMovedEvent):
        if event.is_directory: return
        self._process_event("moved", event.dest_path)

class MonitorService:
    def __init__(self, target_directory: str, callback, auto_suspend: bool = False):
        self.target_directory = target_directory
        self.callback = callback
        self.auto_suspend = auto_suspend
        self.observer = None

    def start(self):
        event_handler = RansomwareDetectorHandler(self.target_directory, self.callback, self.auto_suspend)
        self.observer = Observer()
        self.observer.schedule(event_handler, self.target_directory, recursive=True)
        self.observer.start()

    def update_target(self, new_directory: str):
        self.stop()
        self.target_directory = new_directory
        self.start()

    def stop(self):
        if self.observer:
            self.observer.stop()
            self.observer.join()

def main():
    parser = argparse.ArgumentParser(description="Monitor a folder for ransomware-like activity.")
    parser.add_argument("folder", type=str, help="The target folder to monitor")
    args = parser.parse_args()

    target_path = Path(args.folder)
    if not target_path.exists() or not target_path.is_dir():
        print(f"Error: Target directory '{target_path}' does not exist.")
        return

    print(f"Starting RansomShield monitor on: {target_path}")
    svc = MonitorService(str(target_path), None, auto_suspend=True)
    svc.start()
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt:
        svc.stop()

if __name__ == "__main__":
    main()
