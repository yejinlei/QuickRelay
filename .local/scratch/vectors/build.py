"""Derive RFC 5769 Section 2.2/2.3/2.4 byte vectors from their RFC text."""
import hashlib, struct, zlib

COOKIE = bytes.fromhex("2112a442")
TXID = bytes.fromhex("b7e7a701bc34d686fa87dfae")
SECRET = b"VOkJxbRl1RmTxUk/WvJxBt"
SOFTWARE = b"test vector"

def h16(code, value):
    assert len(value) % 4 == 0, (code, len(value))
    return struct.pack(">HH", code, len(value)) + value

def pad4(b, n):
    return b + b"\0" * ((4 - len(b) % 4) % 4) if len(b) % 4 else b

def xor_addr_v4(ip, port):
    a = ip[0] ^ 0x21; b_ = ip[1] ^ 0x12; c = ip[2] ^ 0xa4; d = ip[3] ^ 0x42
    p = port ^ 0x2112
    return bytes([0, 0]) + bytes([a, b_, c, d]) + struct.pack(">H", p)

def xor_addr_v6(ip, port):
    k = bytes.fromhex("2112a442") + TXID
    return bytes([0, 0]) + bytes(x ^ k[i] for i, x in enumerate(ip)) + struct.pack(">H", port ^ 0x2112)

def header(msg_type, length):
    return struct.pack(">HH", msg_type, length) + COOKIE + TXID

def mi(msg_prefix_no_mi, key):
    """Append MESSAGE-INTEGRITY: patch length to end of MI, HMAC, restore."""
    need = 20
    out = bytearray(msg_prefix_no_mi)
    patch_to = (out.__len__() + 4 + need) - 20
    out[2:4] = struct.pack(">H", patch_to)
    tag = hashlib.sha1(key + bytes(out)).digest()
    out += struct.pack(">HH", 0x0008, need) + tag
    out[2:4] = struct.pack(">H", len(out) - 20)
    return bytes(out)

def fp(msg_prefix_no_fp):
    out = bytearray(msg_prefix_no_fp)
    out[2:4] = struct.pack(">H", len(out) - 20 + 4 + 4)  # include FP attr
    crc = (zlib.crc32(bytes(out)) ^ 0x5354554E) & 0xffffffff
    out += struct.pack(">HH", 0x8028, 4) + struct.pack(">I", crc)
    out[2:4] = struct.pack(">H", len(out) - 20)
    return bytes(out)

def emit(tag, datagram):
    print(f"// {tag}  ({len(datagram)} octets)")
    rows = [datagram[i:i+16] for i in range(0, len(datagram), 16)]
    for r in rows:
        print("    " + ", ".join(f"0x{x:02x}" for x in r) + ",")
    print()

# --- 2.2 IPv4, SOFTWARE + XOR-MAPPED-ADDRESS
for pad_len in (16,):
    body = h16(0x8022, SOFTWARE.ljust(pad_len, b"\0"))
    body += h16(0x0020, xor_addr_v4(bytes([192, 0, 2, 1]), 32853))
    d = mi(header(0x0101, 0), body)
    d = fp(d)
    print("software padded to", pad_len, "len", len(d))
    emit("2.2 ipv4 pad=%d" % pad_len, d)

# --- 2.3 IPv6
body = h16(0x8022, SOFTWARE.ljust(16, b"\0"))
body += h16(0x0020, xor_addr_v6(bytes([0x20,1,0x0d,0xb8,0x12,0x34,0x56,0x78,0,0x11,0x22,0x33,0x44,0x55,0x66,0x77]), 32853))
d = fp(mi(header(0x0101, 0), body))
emit("2.3 ipv6", d)

# --- 2.4 long-term
user = "\U0001031E\U00010318\U0001032A\U00010313\U0001022F\U00010239".encode()
nonce = b"f//499k954d6OL34oL9FSTvy64sA"
realm = b"example.org"
key = hashlib.md5(b"user1@example.org:example.org:testpasswd").digest()
print("long-term key:", key.hex())
body = h16(0x0006, pad4(user, 4))
body += h16(0x0015, pad4(nonce, 4))
body += h16(0x0014, pad4(realm, 4))
d = mi(header(0x0001, 0), body)
emit("2.4 long-term", d)
