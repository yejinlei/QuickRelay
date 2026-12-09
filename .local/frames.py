"""Frame-aware dump: what does the server actually send, per frame?"""
import socket
import struct
import sys

HOST, PORT = "127.0.0.1", int(sys.argv[1])
MAGIC = 0x2112A442
TXID = bytes(range(12))


def req(attrs=b""):
    return struct.pack("!HH", 0x0001, len(attrs)) + MAGIC.to_bytes(4, "big") + TXID + attrs


def frame_of(payload):
    return struct.pack("!H", len(payload)) + payload


PLAIN = req()
SOFT = req(struct.pack("!HH", 0x8022, 8) + b"smoke\x00\x00\x00")
CHANGE = req(struct.pack("!HH", 0x0003, 4) + (1).to_bytes(4, "big"))


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise EOFError("server closed")
        buf += c
    return buf


def read_frame(s):
    (n,) = struct.unpack("!H", recv_exact(s, 2))
    return recv_exact(s, n)


def show(label, payload):
    i = 20
    attrs = []
    while i + 4 <= len(payload):
        name, length = struct.unpack("!HH", payload[i : i + 4])
        value = payload[i + 4 : i + 4 + length]
        attrs.append(f"0x{name:04x}/len={length}")
        i += 4 + ((length + 3) & ~3)
    print(f"  {label}: {len(payload)}B type=0x{struct.unpack('!H', payload[:2])[0]:04x} msglen={struct.unpack('!H', payload[2:4])[0]} attrs={','.join(attrs)}")


s = socket.create_connection((HOST, PORT), timeout=5)
s.settimeout(5)
for label, r in (("PLAIN", PLAIN), ("SOFT", SOFT), ("CHANGE", CHANGE)):
    s.sendall(frame_of(r))
    show(label, read_frame(s))
s.close()
print("done")
