"""Send a STUN Binding request from here and print the reply."""
import socket, struct, sys
MAGIC = 0x2112A442
KEY4 = bytes.fromhex("2112a442")
attrs = b""
def attr(code, v): return struct.pack("!HH", code, len(v)) + v + bytes((4-len(v)%4)%4)
def msg(t,i,a=b""): return struct.pack("!HH",t,len(a))+struct.pack("!I",MAGIC)+i+a
def unxmap(v):
    if len(v) < 8 or v[1] != 1: return "n/a"
    addr = socket.inet_ntoa(bytes(x^y for x,y in zip(v[4:8], KEY4)))
    return "%s:%d" % (addr, struct.unpack("!H", v[2:4])[0] ^ 0x2112)
def walk(buf):
    out = {}
    k, end = 20, 20 + struct.unpack("!H", buf[2:4])[0]
    while k + 4 <= end:
        c, l = struct.unpack("!HH", buf[k:k+4]); out[c] = buf[k+4:k+4+l]; k += 4+l+(4-l%4)%4
    return out
host, port = sys.argv[1], int(sys.argv[2])
for label, body in (("plain", b""), ("CR B", attr(3, struct.pack("!I", 2))),
                    ("CR A|B", attr(3, struct.pack("!I", 3)))):
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.settimeout(4)
    try:
        c.sendto(msg(1, bytes([0x42])*12, body), (host, port))
        d, f = c.recvfrom(65536)
        t, n, _, a = d[0:2], struct.unpack("!H", d[2:4])[0], None, walk(d)
        ec = a.get(9)
        code = ec[2]*100+ec[3] if ec else None
        phrase = ec[4:].rstrip(b"\x00").decode() if ec else ""
        print("%-7s REPLY mtype=%04x code=%s %s xor=%s addr=%s" % (
            label, t, code, phrase, unxmap(a.get(0x20, b"")), unxmap(a.get(1, b""))))
    except Exception as e:
        print("%-7s NO REPLY (%s)" % (label, e))
    finally:
        c.close()
