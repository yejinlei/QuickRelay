import os, socket, struct, subprocess, time
BIN = os.path.abspath("target/release/quickrelay.exe")
MAGIC = 0x2112A442
HDR = 20
CR, IC, INC = 0x0003, 0x8029, 0x802A


def attr(code, v):
    return struct.pack("!HH", code, len(v)) + v + bytes((4 - len(v) % 4) % 4)


def msg(t, i, attrs=b""):
    return struct.pack("!HH", t, len(attrs)) + struct.pack("!I", MAGIC) + i + attrs


def parse(buf):
    t, n = struct.unpack("!HH", buf[:4])
    a = {}
    k, end = HDR, HDR + n
    while k + 4 <= end:
        c, l = struct.unpack("!HH", buf[k:k + 4])
        a[c] = buf[k + 4:k + 4 + l]
        k += 4 + l + (4 - l % 4) % 4
    return t, n, a


def show(label, buf, sent=b""):
    t, n, a = parse(buf)
    ec = a.get(0x0009)
    code = None
    phrase = ""
    if ec:
        code = ec[2] * 100 + ec[3]
        phrase = ec[4:].rstrip(b"\x00").decode("utf-8", "replace")
    print("%-22s mtype=%04x len=%-3d attrs=%-22s code=%-4s %s" % (
        label, t, n, ",".join("%04x" % x for x in sorted(a)) or "-", code, phrase))


port = 34920
log = open(".local/probeE.log", "w", encoding="utf-8")
proc = subprocess.Popen([BIN, "--listening-ip", "127.0.0.1", "--listening-port", str(port)],
                        stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT)
time.sleep(2.0)
srv = ("127.0.0.1", port)

c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
c.bind(("127.0.0.1", 0))
c.settimeout(8)


def ask(label, req):
    c.sendto(req, srv)
    d, _ = c.recvfrom(65536)
    show(label, d)


tie8 = bytes(8)
tie1 = bytes([0x01])
tie_canon = bytes([0x08, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00])
tie2 = bytes([0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00])

ask("plain", msg(0x0001, bytes([0x11]) * 12))
ask("CR A=1", msg(0x0001, bytes([0x31]) * 12, attr(CR, struct.pack("!I", 1))))
ask("CR A|B=3", msg(0x0001, bytes([0x33]) * 12, attr(CR, struct.pack("!I", 3))))
ask("roles 8-octet", msg(0x0001, bytes([0x41]) * 12, attr(IC, tie8) + attr(INC, tie8)))
ask("roles 1-octet", msg(0x0001, bytes([0x42]) * 12, attr(IC, tie1) + attr(INC, tie1)))
ask("roles canonical", msg(0x0001, bytes([0x43]) * 12, attr(IC, tie_canon) + attr(INC, tie2)))
ask("controlled only", msg(0x0001, bytes([0x44]) * 12, attr(IC, tie_canon)))
c.close()

# ICE-TCP path
for label, body in (
    ("tcp roles 8-octet", attr(IC, tie8) + attr(INC, tie8)),
    ("tcp roles canon", attr(IC, tie_canon) + attr(INC, tie2)),
):
    s2 = socket.create_connection(srv, timeout=8)
    s2.settimeout(8)
    req = msg(0x0001, bytes([0x61]) * 12, body)
    s2.sendall(struct.pack("!H", len(req)) + req)
    h = b""
    while len(h) < 2:
        h += s2.recv(2 - len(h))
    n = struct.unpack("!H", h)[0]
    b = b""
    while len(b) < n:
        b += s2.recv(n - len(b))
    show(label, b)
    s2.close()

proc.kill()
log.close()
