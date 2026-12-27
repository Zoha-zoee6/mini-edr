import time
from collections import defaultdict, deque

# --- CONFIGURATION THRESHOLDS ---
CPU_THRESHOLD = 80.0          # Percent
FILE_EDIT_LIMIT = 5           # Max edits allowed in window
FILE_EDIT_WINDOW = 10         # Seconds
SUSPICIOUS_PORTS = {4444, 1337, 6667, 5555, 9001}  # Common reverse-shell / C2 ports

# Keeps track of recent file modification timestamps per process/folder
# Format: { "source_key": deque([timestamp1, timestamp2, ...]) }
file_edit_history = defaultdict(deque)


def check_cpu_spike(event):
    """
    Expects event: {"type": "process", "pid": 1234, "name": "evil.exe", "cpu": 92.5}
    """
    cpu = event.get("cpu", 0)
    if cpu >= CPU_THRESHOLD:
        return {
            "severity": "HIGH",
            "rule": "CPU_SPIKE",
            "pid": event.get("pid"),
            "process_name": event.get("name"),
            "message": f"High CPU usage detected: {event.get('name')} (PID {event.get('pid')}) at {cpu}%"
        }
    return None


def check_suspicious_port(event):
    """
    Expects event: {"type": "network", "pid": 1234, "name": "nc.exe", "remote_port": 4444, "remote_ip": "10.0.0.5"}
    """
    port = event.get("remote_port")
    if port in SUSPICIOUS_PORTS:
        return {
            "severity": "CRITICAL",
            "rule": "UNAUTHORIZED_PORT",
            "pid": event.get("pid"),
            "process_name": event.get("name"),
            "message": f"Connection to suspicious port {port} ({event.get('remote_ip')}) by {event.get('name')}"
        }
    return None


def check_rapid_file_edits(event):
    """
    Expects event: {"type": "file", "path": "C:/test/doc.txt", "action": "modified"}
    """
    now = time.time()
    # Group by parent directory or a general "filesystem" key
    key = "global_fs"
    history = file_edit_history[key]

    # Add current event timestamp
    history.append(now)

    # Remove timestamps older than the sliding window
    while history and (now - history[0]) > FILE_EDIT_WINDOW:
        history.popleft()

    if len(history) > FILE_EDIT_LIMIT:
        # Clear or leave depending on whether you want repeated alerts
        return {
            "severity": "CRITICAL",
            "rule": "RAPID_FILE_EDITS",
            "pid": event.get("pid"),
            "process_name": event.get("name", "unknown"),
            "message": f"Rapid file activity: {len(history)} edits in {FILE_EDIT_WINDOW}s (last: {event.get('path')})"
        }
    return None


def analyze_event(event):
    """
    Main entry point: Zoha's collectors pass raw events here.
    Returns an alert dictionary if suspicious, otherwise None.
    """
    event_type = event.get("type")

    if event_type == "process":
        return check_cpu_spike(event)
    elif event_type == "network":
        return check_suspicious_port(event)
    elif event_type == "file":
        return check_rapid_file_edits(event)

    return None


# --- QUICK SELF-TEST ---
if __name__ == "__main__":
    print("Testing Detection Engine...\n")

    test_events = [
        {"type": "process", "pid": 404, "name": "chrome.exe", "cpu": 12.0},
        {"type": "process", "pid": 999, "name": "miner.exe", "cpu": 95.4},
        {"type": "network", "pid": 888, "name": "cmd.exe", "remote_ip": "192.168.1.50", "remote_port": 4444},
    ]

    for ev in test_events:
        alert = analyze_event(ev)
        if alert:
            print(f"[ALERT] {alert['severity']} | {alert['rule']} -> {alert['message']}")
        else:
            print(f"[OK] Normal event: {ev}")

    print("\nSimulating rapid file edits...")
    for i in range(6):
        alert = analyze_event({"type": "file", "path": f"D:\\test\\file_{i}.txt", "action": "modified"})
        if alert:
            print(f"[ALERT] {alert['severity']} | {alert['rule']} -> {alert['message']}")