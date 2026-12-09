import os, socket, struct, subprocess, time, sys
import subprocess as sp
BIN = os.path.abspath("target/release/quickrelay.exe")
def free_udp():
    for p in range(42000, 43000):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try: s.bind(("127.0.0.1",p)); s.close(); return p
        except OSError: s.close()
port = free_udp()
log = open(".local/probe4.log","w",encoding="utf-8")
proc = subprocess.Popen([BIN,"--listening-ip","127.0.0.1","--listening-port",str(port),
                         "--control-stdin"], stdin=subprocess.PIPE,
                        stdout=log, stderr=subprocess.STDOUT)
time.sleep(1.5)
pid = proc.pid
cmd = ("Get-Process -Id {pid} | Select-Object Id,Threads.Count,TotalProcessorTime,HandleCount | Format-List").format(pid=pid)
print(sp.run(["powershell","-NoProfile","-Command",cmd],capture_output=True).stdout.decode("utf-8","replace"))
time.sleep(1.0)
cmd2 = ("Get-Process -Id {pid} | Select-Object Id,Threads.Count,TotalProcessorTime,HandleCount | Format-List").format(pid=pid)
print("after 1s idle:")
print(sp.run(["powershell","-NoProfile","-Command",cmd2],capture_output=True).stdout.decode("utf-8","replace"))
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
c.settimeout(3)
m = struct.pack("!HH",0x0001,0) + bytes(2) + struct.pack("!I",0x2112A442) + bytes(12)
c.sendto(m, ("127.0.0.1",port))
try:
    d,a = c.recvfrom(65536); print("UDP reply", a, hex(struct.unpack("!H",d[:2])[0]))
except Exception as e: print("UDP failed:", repr(e))
proc.stdin.close()
try: proc.wait(timeout=8)
except Exception as e: print("wait:",e); proc.kill()
print("--- log ---")
print(open(".local/probe4.log",encoding="utf-8",errors="replace").read())
