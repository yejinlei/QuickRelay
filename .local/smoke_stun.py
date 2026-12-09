"""Black-box probe of a built quickrelay.exe: STUN Binding over UDP and ICE-TCP.

Wire conventions here are this workspace's, taken from quickrelay-protocol:
a 20-octet header with the magic cookie at octet 4 and no reserved pair
(message.rs), and XOR-MAPPED-ADDRESS addressed with the magic cookie for
IPv4 and the 0x2112 port key (address.rs).
"""
import os
import re
import socket
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(os.path.dirname(HERE), "target", "release", "quickrelay.exe")
MAGIC = 0x2112A442
KEY4 = bytes.fromhex("2112a442")
HDR = 20
CR, EC, XM, SW, IC, INC = 0x0003, 0x0009, 0x0020, 0x8022, 0x8029, 0x802A
STRIP = re.compile(r"\x1b\[[0-9;]*m")


def txid(n):
    return bytes([n]) * 12


def attr(code, value):
    return struct.pack("!HH", code, len(value)) + value + bytes((4 - len(value) % 4) % 4)


def msg(t, i, attrs=b""):
    return struct.pack("!HH", t, len(attrs)) + struct.pack("!I", MAGIC) + i + attrs


def parse(buf):
    """Message type, length, transaction id, and a code -> value map."""
    t, n = struct.unpack("!HH", buf[:4])
    i = buf[HDR - 12:HDR]
    a = {}
    k, end = HDR, HDR + n
    while k + 4 <= end:
        c, l = struct.unpack("!HH", buf[k:k + 4])
        a[c] = buf[k + 4:k + 4 + l]
        k += 4 + l + (4 - l % 4) % 4
    return t, n, i, a


def xmap(v):
    """Un-XOR a mapped-address value: reserved, family, port, address."""
    if len(v) < 8:
        return None
    if v[1] != 0x01:
        raise ValueError("unexpected address family %d" % v[1])
    addr = socket.inet_ntoa(bytes((a ^ b) for a, b in zip(v[4:8], KEY4)))
    return "%s:%d" % (addr, struct.unpack("!H", v[2:4])[0] ^ 0x2112)


def err_code(a):
    """ERROR-CODE: 2 reserved octets, class, number, then the reason phrase."""
    v = a.get(EC)
    if v is None or len(v) < 4:
        return None, None
    return v[2] * 100 + v[3], v[4:].rstrip(b"\x00").decode("utf-8", "replace")


def fwrite(s, p):
    s.sendall(struct.pack("!H", len(p)) + p)


def fread(s):
    h = b""
    while len(h) < 2:
        h += s.recv(2 - len(h))
    n = struct.unpack("!H", h)[0]
    b = b""
    while len(b) < n:
        b += s.recv(n - len(b))
    return b


def free_port():
    for p in range(34900, 37000):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("127.0.0.1", p))
        except OSError:
            s.close()
            continue
        s.close()
        return p
    raise RuntimeError("no free port")


def start(args, results, port):
    """Run one server, probe it, and append (label, ok) pairs to `results`."""
    log = open(os.path.join(HERE, "server_probe.log"), "w", encoding="utf-8")
    proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT)
    try:
        time.sleep(1.5)
        if proc.poll() is not None:
            results.append(("server started", False))
            log.close()
            return
        srv = ("127.0.0.1", port)
        results.append(("server started", True))

        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.bind(("127.0.0.1", 0))
        c.settimeout(8)

        def ask(m):
            c.sendto(m, srv)
            d, f = c.recvfrom(65536)
            return f == srv, parse(d)

        ok, (t, _l, i, a) = ask(msg(0x0001, txid(0x11)))
        results.append(("UDP Binding -> 100 Success", t == 0x0101 and i == txid(0x11)))
        results.append(("reply leaves the listening address", ok))
        results.append(("XOR-MAPPED-ADDRESS == the real server address",
                        xmap(a.get(XM, b"0" * 8)) == "127.0.0.1:%d" % port))

        ok, (t, _l, i, a) = ask(msg(0x0001, txid(0x22), attr(SW, b"probe")))
        results.append(("SOFTWARE answered with a server name", bool(a.get(SW))))

        # RFC 5780 Table 1: A alone is IPv6-only, so 437; A|B over IPv4 is the
        # CHANGE-ADDRESS row, so 386.
        for flags, want in ((1, 437), (2, 437), (3, 386)):
            ok, (t, _l, i, a) = ask(msg(0x0001, txid(0x30 | flags), attr(CR, struct.pack("!I", flags))))
            code, phrase = err_code(a)
            results.append(("CHANGE-REQUEST %d over IPv4 -> %d" % (flags, want),
                            t == 0x0111 and code == want))
            results.append(("error carries no mapped address (%d)" % flags, XM not in a))

        tie8 = bytes(8)
        ok, (t, _l, i, a) = ask(msg(0x0001, txid(0x44), attr(IC, tie8) + attr(INC, tie8)))
        code, phrase = err_code(a)
        results.append(("both ICE roles -> 487 Role Conflict (not 430)", t == 0x0111 and code == 487))
        results.append(("487 carries no mapped address", XM not in a))
        results.append(("487 reason phrase is spelled out", phrase == "Role Conflict"))

        ok, (t, _l, i, a) = ask(msg(0x0001, txid(0x55), attr(INC, tie8)))
        results.append(("a single well-formed ICE role -> 100", t == 0x0101 and XM in a))

        ok, (t, _l, i, a) = ask(msg(0x0001, txid(0x56), attr(0x0024, struct.pack("!I", 0x6e0001ff))))
        code, phrase = err_code(a)
        results.append(("ICE-PRIORITY on Binding -> 388", t == 0x0111 and code == 388))

        ok, (t, _l, i, a) = ask(msg(0x0001, txid(0x57), attr(0x0006, b"alice")))
        code, phrase = err_code(a)
        results.append(("USERNAME (not a Binding attribute) -> 388", t == 0x0111 and code == 388))

        # Legacy CHANGE-ADDRESS (0x0005, RFC 5780 Section 6.1.2) is Reserved
        # and must never be read as the A|B flag. quickrelay-protocol refuses
        # the code point at parse time, so silence is acceptable here too --
        # only a success with an alternate address would be wrong.
        try:
            ok, (t, _l, i, a) = ask(msg(0x0001, txid(0x58), attr(0x0005, struct.pack("!HH", 1, 3479))))
            results.append(("legacy CHANGE-ADDRESS is not read as A|B", t != 0x0101))
        except socket.timeout:
            results.append(("legacy CHANGE-ADDRESS is not read as A|B", True))

        p = socket.create_connection(srv, timeout=8)
        p.settimeout(8)
        fwrite(p, msg(0x0001, txid(0x66)))
        t, _l, i, a = parse(fread(p))
        results.append(("ICE-TCP Binding -> 100 Success", t == 0x0101 and i == txid(0x66)))
        results.append(("ICE-TCP maps the address the connection reached",
                        xmap(a.get(XM, b"0" * 8)) == "127.0.0.1:%d" % port))
        p.close()

        p = socket.create_connection(srv, timeout=8)
        p.settimeout(8)
        fwrite(p, msg(0x0001, txid(0x77), attr(IC, tie8) + attr(INC, tie8)))
        t, _l, i, a = parse(fread(p))
        code, phrase = err_code(a)
        results.append(("ICE-TCP both roles -> 487", code == 487))
        results.append(("ICE-TCP 487 carries no mapped address", XM not in a))
        p.close()
        c.close()
        proc.stdin.close()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            pass
    finally:
        if proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        log.close()


def main():
    if not os.path.exists(BIN):
        print("MISSING", BIN)
        return 2
    results = []

    # One listener. CHANGE-REQUEST is resolved against the listen list, so
    # with a single candidate RFC 5780 Table 1 decides: A alone is IPv6-only
    # from an IPv4 peer (437), B has nothing else to switch to (437), and
    # A|B is the CHANGE-ADDRESS row (386).
    port = free_port()
    start([BIN, "--control-stdin", "--listening-ip", "127.0.0.1",
           "--listening-port", str(port)], results, port)

    for label, ok in results:
        print("%s  %s" % ("PASS" if ok else "FAIL", label))
    print("%s  all %d checks" % ("PASS" if all(g for _, g in results) else "FAIL", len(results)))
    return 0 if all(g for _, g in results) else 1


if __name__ == "__main__":
    sys.exit(main())
