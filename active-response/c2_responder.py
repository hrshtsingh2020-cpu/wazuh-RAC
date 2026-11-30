#!/usr/bin/env python3
import datetime
import json
import subprocess
import sys

WINDOWS_HOST = "192.168.56.105"
WINDOWS_USER = "vboxuser"
SSH_KEY = "/root/.ssh/id_ed25519"
LOG_FILE = "/var/ossec/logs/active_response_c2.log"

def extract_pid(alert: dict) -> str:
    win_data = alert.get("data", {}).get("win", {}).get("eventdata", {})
    for key in ("processId", "ProcessId", "pid"):
        val = win_data.get(key)
        if val is not None and str(val).strip().isdigit():
            return str(val).strip()
    data_block = alert.get("data", {})
    for key in ("processId", "ProcessId", "pid"):
        val = data_block.get(key)
        if val is not None and str(val).strip().isdigit():
            return str(val).strip()
    return ""

def main() -> None:
    raw = sys.stdin.read().strip()
    rule_id = "unknown"
    rule_desc = ""
    agent_id = "unknown"
    agent_name = "unknown"
    artifact = "unknown"
    pid = ""

    try:
        payload = json.loads(raw) if raw else {}
        alert = payload.get("parameters", {}).get("alert", payload)
        rule = alert.get("rule", {})
        agent = alert.get("agent", {})
        win_data = alert.get("data", {}).get("win", {}).get("eventdata", {})

        rule_id = str(rule.get("id", "unknown"))
        rule_desc = str(rule.get("description", ""))
        agent_id = str(agent.get("id", "unknown"))
        agent_name = str(agent.get("name", "unknown"))
        artifact = str(
            win_data.get("image")
            or win_data.get("targetFilename")
            or alert.get("data", {}).get("image")
            or "unknown"
        )
        pid = extract_pid(alert)
    except Exception as exc:
        action_taken = f"Failed to parse alert JSON: {exc}"
        status = "ERROR"
    else:
        if not pid.isdigit():
            action_taken = f"No valid numeric PID found in alert for rule {rule_id}."
            status = "SKIPPED"
        else:
            ssh_cmd = [
                "ssh",
                "-i", SSH_KEY,
                "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "ConnectTimeout=10",
                f"{WINDOWS_USER}@{WINDOWS_HOST}",
                f"taskkill /F /PID {pid}"
            ]
            proc = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=15)
            output = (proc.stdout or proc.stderr).strip()
            if proc.returncode == 0:
                action_taken = f"Executed taskkill /F /PID {pid} on {WINDOWS_HOST}: {output}"
                status = "TERMINATED"
            else:
                action_taken = f"taskkill /F /PID {pid} failed (rc={proc.returncode}): {output}"
                status = "FAILED"

    record = {
        "timestamp": datetime.datetime.now().isoformat(),
        "agent": {"id": agent_id, "name": agent_name},
        "rule_id": rule_id,
        "rule_description": rule_desc,
        "detected_artifact": artifact,
        "target_pid": pid,
        "action_taken": action_taken,
        "remediation_status": status,
    }
    with open(LOG_FILE, "a", encoding="utf-8") as log_fh:
        log_fh.write(json.dumps(record) + "\n")

if __name__ == "__main__":
    main()
