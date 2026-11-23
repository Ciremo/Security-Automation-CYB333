"""Simple Week 2 TCP port scanner. Only scan class-approved test targets."""

import socket
import subprocess
import time
from datetime import datetime

# ===== EDIT YOUR SCAN SETTINGS HERE =====
TARGET = "127.0.0.1"          # "127.0.0.1" or "scanme.nmap.org"
PORTS = list(range(5000, 5050))     # Choose individual TCP ports
# PORTS = list(range(4998, 5003))   # Or scan a range: 4998 through 5002
TIMEOUT = 0.5                       # Local connection timeout (seconds)
DELAY = 0.1                         # Pause between local attempts (seconds)
SIMULATE_UNREACHABLE = False        # True = test an unreachable-host error safely
# ========================================


def main():
    print(f"Time: {datetime.now():%Y-%m-%d %H:%M:%S}")
    print(f"Target: {TARGET}\n")

    # Restrict this class project to approved targets.
    if TARGET not in ("127.0.0.1", "localhost", "scanme.nmap.org"):
        print("ERROR: Target not authorized for this assignment.")
        return
    if not PORTS or any(type(p) is not int or p < 1 or p > 65535 for p in PORTS):
        print("ERROR: Ports must be whole numbers between 1 and 65535.")
        return
    if len(PORTS) > (10 if TARGET == "scanme.nmap.org" else 1000):
        print("ERROR: Too many ports selected for this classroom scan.")
        return
    if SIMULATE_UNREACHABLE:
        print("SIMULATED ERROR: Host unreachable (no scan performed).")
        return

    started = time.perf_counter()

    if TARGET == "scanme.nmap.org":
        # Nmap's test host permits scanning with Nmap, not custom socket scanners.
        # Nmap must be installed separately for this option.
        command = ["nmap", "-sT", "-Pn", "--scan-delay", "1s",
                   "-p", ",".join(map(str, PORTS)), "scanme.nmap.org"]
        try:
            subprocess.run(command, check=True, timeout=120)
        except FileNotFoundError:
            print("ERROR: Nmap is not installed or not on PATH.")
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            print(f"ERROR: Nmap scan failed: {error}")
    else:
        open_ports = 0
        for port in PORTS:
            try:
                # 'with' closes the socket even if the connection fails.
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(TIMEOUT)
                    result = sock.connect_ex(("127.0.0.1", port))
                status = "OPEN" if result == 0 else "CLOSED or FILTERED"
                print(f"Port {port}: {status}")
                open_ports += (result == 0)
            except OSError as error:
                print(f"Port {port}: ERROR - {error}")
            time.sleep(DELAY)
        print(f"\nOpen ports: {open_ports} of {len(PORTS)}")

    print(f"Elapsed: {time.perf_counter() - started:.2f} seconds")


if __name__ == "__main__":
    main()
