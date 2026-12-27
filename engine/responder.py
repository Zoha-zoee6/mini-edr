import psutil

# --- RESPONSE CONFIGURATION ---
# Mode options: "manual" (wait for dashboard click) or "auto" (act immediately)
RESPONSE_MODE = "manual"
# Action to take in "auto" mode when a CRITICAL alert fires: "suspend" or "kill"
AUTO_ACTION = "suspend"


def set_response_mode(mode, action="suspend"):
    """Called by Manal's Flask API when the user toggles Auto/Manual in the UI."""
    global RESPONSE_MODE, AUTO_ACTION
    if mode in ("manual", "auto"):
        RESPONSE_MODE = mode
    if action in ("suspend", "kill"):
        AUTO_ACTION = action
    return {
        "mode": RESPONSE_MODE,
        "auto_action": AUTO_ACTION,
    }


def get_response_mode():
    """Returns the current response mode and auto action."""
    return {
        "mode": RESPONSE_MODE,
        "auto_action": AUTO_ACTION,
    }


def suspend_process(pid):
    """Pauses a suspicious process without killing it."""
    try:
        proc = psutil.Process(pid)
        proc.suspend()
        return {
            "success": True,
            "action": "suspend",
            "pid": pid,
            "message": f"Suspended {proc.name()} (PID {pid})",
        }
    except psutil.NoSuchProcess:
        return {
            "success": False,
            "action": "suspend",
            "pid": pid,
            "message": f"Process {pid} not found",
        }
    except psutil.AccessDenied:
        return {
            "success": False,
            "action": "suspend",
            "pid": pid,
            "message": f"Access denied for PID {pid} (try running as Admin)",
        }
    except Exception as e:
        return {
            "success": False,
            "action": "suspend",
            "pid": pid,
            "message": str(e),
        }


def resume_process(pid):
    """Resumes a previously suspended process."""
    try:
        proc = psutil.Process(pid)
        proc.resume()
        return {
            "success": True,
            "action": "resume",
            "pid": pid,
            "message": f"Resumed {proc.name()} (PID {pid})",
        }
    except psutil.NoSuchProcess:
        return {
            "success": False,
            "action": "resume",
            "pid": pid,
            "message": f"Process {pid} not found",
        }
    except psutil.AccessDenied:
        return {
            "success": False,
            "action": "resume",
            "pid": pid,
            "message": f"Access denied for PID {pid}",
        }
    except Exception as e:
        return {
            "success": False,
            "action": "resume",
            "pid": pid,
            "message": str(e),
        }


def kill_process(pid):
    """Terminates a malicious process."""
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        proc.terminate()
        proc.wait(timeout=3)
        return {
            "success": True,
            "action": "kill",
            "pid": pid,
            "message": f"Killed {name} (PID {pid})",
        }
    except psutil.NoSuchProcess:
        return {
            "success": False,
            "action": "kill",
            "pid": pid,
            "message": f"Process {pid} not found",
        }
    except psutil.AccessDenied:
        return {
            "success": False,
            "action": "kill",
            "pid": pid,
            "message": f"Access denied for PID {pid} (try running as Admin)",
        }
    except psutil.TimeoutExpired:
        # Force kill if it ignores terminate()
        proc.kill()
        return {
            "success": True,
            "action": "kill",
            "pid": pid,
            "message": f"Force-killed PID {pid}",
        }
    except Exception as e:
        return {
            "success": False,
            "action": "kill",
            "pid": pid,
            "message": str(e),
        }


def handle_alert(alert):
    """
    Takes an alert dictionary from detector.py.
    - In "auto" mode: immediately suspends or kills CRITICAL alerts.
    - In "manual" mode: returns pending_manual_review for the dashboard UI.
    """
    if not alert or not alert.get("pid"):
        return None

    pid = alert["pid"]

    if RESPONSE_MODE == "auto" and alert.get("severity") == "CRITICAL":
        if AUTO_ACTION == "kill":
            return kill_process(pid)
        return suspend_process(pid)

    return {
        "success": True,
        "action": "pending_manual_review",
        "pid": pid,
        "message": f"Manual mode: awaiting action for PID {pid}",
    }


# --- QUICK SELF-TEST ---
if __name__ == "__main__":
    import subprocess
    import sys
    import time

    # Spawn a harmless background Python sleep process (no Windows 11 stub quirks)
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    pid = proc.pid
    print(f"Started harmless test process with PID: {pid}\n")
    time.sleep(0.5)

    fake_alert = {
        "severity": "CRITICAL",
        "rule": "UNAUTHORIZED_PORT",
        "pid": pid,
        "process_name": "python.exe",
        "message": f"Test alert on PID {pid}",
    }

    print("--- Test 1: Manual Mode ---")
    set_response_mode("manual")
    print("Mode:", get_response_mode())
    print("handle_alert:", handle_alert(fake_alert))

    print("\n--- Test 2: Auto Mode (suspend) ---")
    set_response_mode("auto", action="suspend")
    print("Mode:", get_response_mode())
    print("handle_alert:", handle_alert(fake_alert))
    time.sleep(0.5)

    print("\n--- Test 3: Manual Resume & Kill ---")
    print("resume:", resume_process(pid))
    time.sleep(0.5)
    print("kill:", kill_process(pid))