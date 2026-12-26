import os
from datetime import datetime
import psutil

# Standard web/DNS/SSH + common local ports (25565 for Minecraft, 51820 for WireGuard)
ALLOWED_PORTS = {22, 53, 80, 123, 443, 3389, 5353, 8080, 25565, 51820}

LOG_DIR = r"C:\Logs\Triage"
os.makedirs(LOG_DIR, exist_ok=True)
LOG_FILE = os.path.join(LOG_DIR, f"net_triage_{datetime.now().strftime('%Y%m%d')}.log")


def is_local_ip(ip):
    # Windows often wraps IPv4 addresses in IPv6 format (e.g., ::ffff:192.168.1.5)
    if ip.startswith("::ffff:"):
        ip = ip[7:]

    if ip == "::1" or ip.startswith(("127.", "10.", "192.168.")):
        return True

    if ip.startswith("172.") and ":" not in ip:
        try:
            second_octet = int(ip.split(".")[1])
            return 16 <= second_octet <= 31
        except (IndexError, ValueError):
            return False

    return False


def scan_connections():
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    alerts = []

    for conn in psutil.net_connections(kind="inet"):
        if conn.status != "ESTABLISHED" or not conn.raddr:
            continue

        remote_ip = conn.raddr.ip
        remote_port = conn.raddr.port

        if is_local_ip(remote_ip) or remote_port in ALLOWED_PORTS:
            continue

        try:
            proc = psutil.Process(conn.pid)
            proc_name = proc.name()
            proc_path = proc.exe()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            proc_name = "unknown"
            proc_path = "access denied"

        line = f"[{timestamp}] PID:{conn.pid} | {proc_name} ({proc_path}) -> {remote_ip}:{remote_port}"
        print(line)
        alerts.append(line)

    if alerts:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            for item in alerts:
                f.write(item + "\n")
        print(f"\nLogged {len(alerts)} unusual connection(s) to {LOG_FILE}")
    else:
        print(f"[{timestamp}] No unusual outbound connections found.")


if __name__ == "__main__":
    scan_connections()
