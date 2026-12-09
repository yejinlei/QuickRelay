import socket
import struct
import sys

HOST, PORT = "127.0.0.1", int(sys.argv[1])
MAGIC = 0x2112A442
TXID = bytes(range(12))
REQ = struct.pack("!HH", 0x0001, 0) + MAGIC.to_bytes(4, "big") + TXID
SOFT = struct.pack("!HH", 0x8022, 8) + b"smoke\x00\x00\x00"
REQ_SOFT = struct.pack("!HH", 0x0001, 8) + MAGIC.to_bytes(4, "big") + TXID + SOFT

s = socket.create_connection((HOST, PORT), timeout=5)
s.settimeout(2)


def send(payload):
    s.sendall(struct.pack("!H", len(payload)) + payload)


def recv_some():
    try:
        return s.recv(4096)
    except socket.timeout:
        return b""


print("REQ      :", REQ.hex(), len(REQ))
print("REQ_SOFT :", REQ_SOFT.hex(), len(REQ_SOFT))

send(REQ)
for i in range(4):
    chunk = recv_some()
    if chunk:
        print(f"  recv{i}: {chunk.hex()}")

print("-- with SOFTWARE --")
send(REQ_SOFT)
for i in range(4):
    chunk = recv_some()
    if chunk:
        print(f"  recv{i}: {chunk.hex()}")

print("-- CHANGE-REQUEST (fresh conn) --")
s2 = socket.create_connection((HOST, PORT), timeout=5)
s2.settimeout(3)
ch = struct.pack("!HH", 0x0003, 4) + (1).to_bytes(4, "big")
req_ch = struct.pack("!HH", 0x0001, 4) + MAGIC.to_bytes(4, "big") + TXID + ch
s2.sendall(struct.pack("!H", len(req_ch)) + req_ch)
chunk = recv_some()
print(f"  frame: {len(chunk)}B {chunk.hex()}")

s.close()
