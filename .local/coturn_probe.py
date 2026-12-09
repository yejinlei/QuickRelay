"""Start quickrelay.exe on a free port and print a WSL-friendly header."""
import os, socket, subprocess, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "release", "quickrelay.exe")

def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
    finally:
        s.close()
    return p

port = free_port()
log = open(os.path.join(ROOT, ".local", "coturn_server.log"), "w", encoding="utf-8")
proc = subprocess.Popen(
    [BIN, "--control-stdin", "--listening-ip", "127.0.0.1", "--listening-port", str(port)],
    stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT)
time.sleep(1.5)
print("PORT %d PID %d" % (port, proc.pid))
