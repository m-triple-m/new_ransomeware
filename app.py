import os
import json
import queue
import time
import secrets
import psutil
from flask import Flask, render_template, Response, jsonify, request, session, redirect, url_for, flash
import threading
from functools import wraps
from ransomware_monitor import MonitorService
import database

app = Flask(__name__)
app.secret_key = secrets.token_hex(24)

event_listeners = []
monitor_svc = None

# --- Helpers ---

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def event_callback(data: dict):
    database.save_event(data)
    # Broadcast to all connected listeners
    for q in event_listeners[:]:
        try:
            q.put(data)
        except Exception:
            if q in event_listeners:
                event_listeners.remove(q)

# --- Auth Routes ---

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        user = database.authenticate_user(username, password)
        if user:
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            return redirect(url_for('dashboard'))
        flash("Invalid username or password", "error")
    return render_template("login.html")

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get("username")
        email = request.form.get("email")
        password = request.form.get("password")
        success, msg = database.create_user(username, email, password)
        if success:
            flash("Account created! Please login.", "success")
            return redirect(url_for('login'))
        flash(msg, "error")
    return render_template("signup.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for('login'))

# --- Main Routes ---

@app.route("/")
@login_required
def dashboard():
    return render_template("dashboard.html", 
                           username=session.get('username'),
                           auto_suspend=app.config.get('AUTO_SUSPEND', False), 
                           auto_backup=app.config.get('AUTO_BACKUP', False),
                           current_folder=app.config.get('MONITOR_FOLDER', ''))

@app.route("/logs")
@login_required
def logs():
    return render_template("logs.html", username=session.get('username'))

@app.route("/live")
@login_required
def live_monitor():
    return render_template("live.html", username=session.get('username'), current_folder=app.config.get('MONITOR_FOLDER', ''))

@app.route("/alerts")
@login_required
def alerts():
    return render_template("alerts.html", username=session.get('username'))

@app.route("/feedback", methods=["GET", "POST"])
@login_required
def feedback():
    if request.method == "POST":
        rating = request.form.get("rating")
        category = request.form.get("category")
        message = request.form.get("message")
        database.save_feedback(session.get('username'), rating, category, message)
        flash("Thank you for your feedback!", "success")
        return redirect(url_for('feedback'))
    return render_template("feedback.html", username=session.get('username'))

# --- API Routes ---

@app.route("/api/logs")
@login_required
def api_logs():
    limit = request.args.get("limit", 100, type=int)
    search = request.args.get("search")
    event_type = request.args.get("type")
    return jsonify(database.get_recent_events(limit=limit, event_type=event_type, search=search))

@app.route("/api/stats")
@login_required
def api_stats():
    return jsonify(database.get_stats())

@app.route("/api/backup", methods=["POST"])
@login_required
def create_backup():
    target = app.config.get('MONITOR_FOLDER')
    if not target or not os.path.exists(target):
        return jsonify({"error": "Target folder not found"}), 400
    
    backup_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backups")
    if not os.path.exists(backup_dir):
        os.makedirs(backup_dir)
    
    import shutil
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    backup_name = f"backup_{timestamp}"
    backup_path = os.path.join(backup_dir, backup_name)
    
    try:
        # Create a zip archive
        shutil.make_archive(backup_path, 'zip', target)
        
        event_callback({
            "type": "info",
            "action": "backup",
            "message": f"Manual backup created: {backup_name}.zip",
            "process_name": "System",
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
        })
        return jsonify({"success": True, "name": f"{backup_name}.zip"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/backups")
@login_required
def list_backups():
    backup_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backups")
    if not os.path.exists(backup_dir):
        return jsonify([])
    
    backups = []
    for f in os.listdir(backup_dir):
        if f.endswith(".zip"):
            path = os.path.join(backup_dir, f)
            backups.append({
                "name": f,
                "size": f"{os.path.getsize(path) / 1024:.1f} KB",
                "date": time.ctime(os.path.getmtime(path))
            })
    return jsonify(sorted(backups, key=lambda x: x['date'], reverse=True))

@app.route("/api/auto_backup", methods=["POST"])
@login_required
def toggle_auto_backup():
    data = request.json
    enabled = data.get("enabled", False)
    app.config['AUTO_BACKUP'] = enabled
    
    status_text = "enabled" if enabled else "disabled"
    event_callback({
        "type": "info",
        "action": "system",
        "message": f"Auto backup {status_text}",
        "process_name": "System",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    })
    
    return jsonify({"success": True, "enabled": enabled})

@app.route("/api/active_processes")
@login_required
def active_processes():
    target = app.config.get('MONITOR_FOLDER')
    if not target or not os.path.exists(target):
        return jsonify([])
    
    target_path = os.path.abspath(target).lower()
    if not target_path.endswith(os.sep):
        target_path += os.sep
        
    active = []
    
    print(list(psutil.process_iter(['pid', 'name'])))

    try:
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                # Skip system processes to save time
                if proc.info['pid'] < 1000 or proc.info['name'].lower() in {'system idle process', 'system', 'svchost.exe', 'explorer.exe', 'lsass.exe', 'csrss.exe', 'smss.exe'}:
                    continue
                    
                open_files = proc.open_files()
                for f in open_files:
                    if os.path.abspath(f.path).lower().startswith(target_path):
                        active.append({
                            "pid": proc.info['pid'],
                            "name": proc.info['name'],
                            "file": os.path.basename(f.path)
                        })
                        break # Found one file, no need to list more for this process
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError, AttributeError):
                pass
    except Exception as e:
        print(f"Error scanning processes: {e}")
        
    return jsonify(active)

@app.route("/api/python_processes")
@login_required
def python_processes():
    python_procs = []
    try:
        for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'cpu_percent', 'memory_info', 'status', 'create_time']):
            try:
                name = proc.info['name'].lower()
                if 'python' in name:
                    # Get the script name from cmdline if possible
                    cmdline = proc.info['cmdline']
                    script = "Unknown"
                    if cmdline:
                        for arg in cmdline[1:]:
                            if arg.endswith('.py'):
                                script = os.path.basename(arg)
                                break
                    
                    python_procs.append({
                        "pid": proc.info['pid'],
                        "name": proc.info['name'],
                        "script": script,
                        "cpu": proc.info['cpu_percent'],
                        "memory": f"{proc.info['memory_info'].rss / 1024 / 1024:.1f} MB",
                        "status": proc.info['status'],
                        "cmdline": " ".join(cmdline) if cmdline else ""
                    })
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass
    except Exception as e:
        print(f"Error scanning python processes: {e}")
        
    return jsonify(python_procs)

@app.route("/api/target", methods=["POST"])
@login_required
def update_target():
    global monitor_svc
    data = request.json
    new_folder = data.get("folder")
    
    if not new_folder:
        return jsonify({"error": "Folder path is required"}), 400
        
    target_path = os.path.abspath(new_folder)
    if not os.path.exists(target_path) or not os.path.isdir(target_path):
        return jsonify({"error": f"Directory does not exist: {target_path}"}), 400
        
    app.config['MONITOR_FOLDER'] = target_path
    if monitor_svc:
        monitor_svc.update_target(target_path)
        
    event_callback({
        "type": "info",
        "action": "system",
        "message": f"Switched monitoring target to: {target_path}",
        "process_name": "System",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    })
    
    return jsonify({"success": True, "folder": target_path})

@app.route("/stream")
@login_required
def stream():
    def event_stream():
        q = queue.Queue()
        event_listeners.append(q)
        try:
            while True:
                try:
                    event = q.get(timeout=5.0)
                    yield f"data: {json.dumps(event)}\n\n"
                except queue.Empty:
                    yield ": heartbeat\n\n"
        finally:
            if q in event_listeners:
                event_listeners.remove(q)
    return Response(event_stream(), content_type="text/event-stream")

# --- Initialization ---

def auto_backup_task():
    while True:
        # Check every 60 minutes
        time.sleep(3600)
        if app.config.get('AUTO_BACKUP'):
            target = app.config.get('MONITOR_FOLDER')
            if target and os.path.exists(target):
                backup_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backups")
                if not os.path.exists(backup_dir):
                    os.makedirs(backup_dir)
                import shutil
                timestamp = time.strftime("%Y%m%d_%H%M%S")
                backup_name = f"autobackup_{timestamp}"
                backup_path = os.path.join(backup_dir, backup_name)
                try:
                    shutil.make_archive(backup_path, 'zip', target)
                    event_callback({
                        "type": "info",
                        "action": "backup",
                        "message": f"Auto backup created: {backup_name}.zip",
                        "process_name": "System",
                        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
                    })
                except Exception as e:
                    print(f"Auto backup failed: {e}")

if __name__ == "__main__":
    database.create_user("admin", "admin@shield.com", "admin123", role="admin")
    
    target_path = os.path.abspath("target_folder")
    if not os.path.exists(target_path):
        os.makedirs(target_path, exist_ok=True)
        
    app.config['MONITOR_FOLDER'] = target_path
    app.config['AUTO_SUSPEND'] = True
    app.config['AUTO_BACKUP'] = False

    # Start auto backup thread
    backup_thread = threading.Thread(target=auto_backup_task, daemon=True)
    backup_thread.start()

    print(f"==> Starting RansomShield Dashboard on port 5000")
    
    monitor_svc = MonitorService(target_path, event_callback, auto_suspend=True)
    monitor_svc.start()

    try:
        app.run(host="127.0.0.1", port=5000, threaded=True, debug=True)
    finally:
        if monitor_svc:
            monitor_svc.stop()
