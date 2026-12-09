import os, socket, struct, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(os.path.dirname(HERE), "target", "release", "quickrelay.exe")
MAGIC = 0x2112A442
def msg(t, i, attrs=b""):
    return struct.pack("!HH", t, len(attrs)) + struct.pack("!I", MAGIC) + i + attrs
def attr(c, v):
    return struct.pack("!HH", c, len(v)) + v + bytes((4 - len(v) % 4) % 4)
def show(label, buf):
    t, n = struct.unpack("!HH", buf[:4])
    print("%-28s mtype=%04x len=%d  txid=%s" % (label, t, n, buf[8:20].hex()))
    for k in range(20, 20 + n, 4):
        c, l = struct.unpack("!HH", buf[k:k+4])
        print("      attr %04x (%3d) = %s" % (c, l, buf[k+4:k+4+l].hex()))
port = 34900
log = open(os.path.join(HERE,"dump.log"),"w",encoding="utf-8")
proc = subprocess.Popen([BIN,"--listening-ip","127.0.0.1","--listening-port",str(port)],
                        stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT)
time.sleep(2.0)
srv = ("127.0.0.1", port)
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.bind(("127.0.0.1",0))
c.settimeout(8)
cases = [
    ("plain",        msg(0x0001, bytes([0x11])*12)),
    ("CHANGE-REQ A", msg(0x0001, bytes([0x33])*12, attr(0x0003, struct.pack("!I",1)))),
    ("CHANGE-REQ B", msg(0x0001, bytes([0x34])*12, attr(0x0003, struct.pack("!I",2)))),
    ("CHANGE-REQ AB",msg(0x0001, bytes([0x35])*12, attr(0x0003, struct.pack("!I",3)))),
    ("both roles",   msg(0x0001, bytes([0x44])*12, attr(0x8029,bytes(8))+attr(0x802A,bytes(8)))),
]
for label, m in cases:
    c.sendto(m, srv)
    try:
        d,_ = c.recvfrom(65536); show(label, d)
    except Exception as e:
        print(label, "NO REPLY", e)
c.close()
proc.kill()
log.close()
print(open(os.path.join(HERE,"dump.log"),encoding="utf-8",errors="replace").read())
