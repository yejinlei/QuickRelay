import hashlib
import zlib

SECRET = b"VOkJxbRl1RmTxUk/WvJxBt"
TXID = bytes.fromhex("b7e7a701bc34d686fa87dfae")
COOKIE = bytes.fromhex("2112a442")


def emit(tag, d):
    print("    // %s: %d octets, message-length 0x%02x" % (tag, len(d), len(d) - 20))
    print("    " + ", ".join("0x%02x" % x for x in d))
    print()


def head(mtype, length):
    return mtype.to_bytes(2, "big") + length.to_bytes(2, "big") + COOKIE + TXID


def h16(code, value):
    return code.to_bytes(2, "big") + len(value).to_bytes(2, "big") + value


def build(mtype, body, key, want_fp):
    msg = head(mtype, len(body)) + body
    if key is not None:
        mi_hdr = (0x0008).to_bytes(2, "big") + (20).to_bytes(2, "big")
        pre = msg + mi_hdr
        patch = ((len(pre) + 20) - 20).to_bytes(2, "big")
        ins = pre[:2] + patch + pre[4:] + (b"\0" * 20)
        tag = hashlib.sha1(key + ins).digest()
        msg = pre + tag
    if want_fp:
        fp_hdr = (0x8028).to_bytes(2, "big") + (4).to_bytes(2, "big")
        pre = msg + fp_hdr
        patch = ((len(pre) + 4 + 4) - 20).to_bytes(2, "big")
        ins = pre[:2] + patch + pre[4:] + (b"\0" * 4)
        crc = (zlib.crc32(ins) ^ 0x5354554E) & 0xFFFFFFFF
        msg = pre + crc.to_bytes(4, "big")
    return msg[:2] + (len(msg) - 20).to_bytes(2, "big") + msg[4:]


# --- 2.1 request: SOFTWARE "STUN test client", PRIORITY, ICE-CONTROLLED, USERNAME
sw = b"STUN test client"
body = (
    h16(0x8022, sw)
    + h16(0x0024, (0x6E0001FF).to_bytes(4, "big"))
    + h16(0x8029, bytes.fromhex("932ff9b151263b36"))
    + h16(0x0006, b"evtj:h6vY")
)
emit("RFC5769_2_1", build(0x0001, body, SECRET, True))

# --- 2.2 IPv4 response
xv4 = bytes([192 ^ 0x21, 0 ^ 0x12, 2 ^ 0xA4, 1 ^ 0x42])
body = h16(0x8022, b"test vector") + h16(0x0020, b"\x00\x01" + xv4 + (32853 ^ 0x2112).to_bytes(2, "big"))
emit("RFC5769_2_2", build(0x0101, body, SECRET, True))

# --- 2.3 IPv6 response
ip = bytes([0x20, 1, 0x0D, 0xB8, 0x12, 0x34, 0x56, 0x78, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77])
k = COOKIE + TXID
val = b"\x00\x02" + bytes(ip[i] ^ k[i] for i in range(16)) + (32853 ^ 0x2112).to_bytes(2, "big")
body = h16(0x8022, b"test vector") + h16(0x0020, val)
emit("RFC5769_2_3", build(0x0101, body, SECRET, True))

# --- 2.4 long-term credential request
user = "\U0001031E\U00010318\U0001032A\U00010313\U0001022F\U00010239".encode()
nonce = b"f//499k954d6OL34oL9FSTvy64sA"
realm = b"example.org"
lt = hashlib.md5(b"user1@example.org:example.org:testpasswd").digest()
print("    // long-term key: " + lt.hex())
body = h16(0x0006, user) + h16(0x0015, nonce) + h16(0x0014, realm)
emit("RFC5769_2_4", build(0x0001, body, lt, False))
