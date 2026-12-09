import socket
import struct
import sys

HOST, PORT = "127.0.0.1", int(sys.argv[1])
MAGIC = 0x2112A442
TXID = bytes(range(12))


def frame(payload):
    return struct.pack("!H", len(payload)) + payload


def binding_request(attrs=b""):
    return struct.pack("!HH", 0x0001, len(attrs)) + MAGIC.to_bytes(4, "big") + TXID + attrs


CASES = {
    "plain": binding_request(),
    "software": binding_request(struct.pack("!HH", 0x8022, 8) + b"smoke\x00\x00\x00"),
    "change": binding_request(struct.pack("!HH", 0x0003, 4) + (1).to_bytes(4, "big")),
}

for name, req in CASES.items():
    s = socket.create_connection((HOST, PORT), timeout=5)
    s.settimeout(3)
    s.sendall(frame(req))
    out = b""
    try:
        while not out:
            out = s.recv(4096)
    except socket.timeout:
        print(f"{name:10} -> timeout (no reply)")
    except OSError as e:
        print(f"{name:10} -> ERROR {e}")
        continue
    print(f"{name:10} -> {len(out)}B {out.hex()}")
    s.close()
