import os, socket, struct, subprocess, time
BIN = os.path.abspath("target/release/quickrelay.exe")
MAGIC = 0x2112A442; HDR = 20
def attr(code, v): return struct.pack("!HH", code, len(v)) + v + bytes((4-len(v)%4)%4)
def msg(t,i,attrs=b""): return struct.pack("!HH",t,len(attrs))+struct.pack("!I",MAGIC)+i+attrs
def parse(b):
    t,n=struct.unpack("!HH",b[:4]); a={}; k,end=HDR,HDR+n
    while k+4<=end:
        c,l=struct.unpack("!HH",b[k:k+4]); a[c]=b[k+4:k+4+l]; k+=4+l+(4-l%4)%4
    return t,n,a
port=34950
log=open(".local/probeF.log","w",encoding="utf-8")
p=subprocess.Popen([BIN,"--listening-ip","127.0.0.1","--listening-port",str(port)],stdin=subprocess.PIPE,stdout=log,stderr=subprocess.STDOUT)
time.sleep(1.5)
srv=("127.0.0.1",port)
c=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); c.bind(("127.0.0.1",0)); c.settimeout(4)
tests=[("plain",b""),("legacy 0x0004",attr(0x0004,b"")),("legacy 0x0005",attr(0x0005,struct.pack("!HH",1,3479))),
       ("legacy 0x0006",attr(0x0006,struct.pack("!HH",1,3479))),("username",attr(0x0006,b"x") if False else attr(0x0006,b"alice"))]
for label,attrs in tests:
    try:
        c.sendto(msg(0x0001,bytes([0x50]) * 12,attrs),srv)
        d,f=c.recvfrom(65536)
        t,n,a=parse(d)
        ec=a.get(0x0009); code=ec[2]*100+ec[3] if ec else None
        phrase=ec[4:].rstrip(b"\x00").decode() if ec else ""
        print("%-14s REPLY mtype=%04x code=%s %s attrs=%s" % (label,t,code,phrase,",".join("%04x"%x for x in sorted(a))))
    except Exception as e:
        print("%-14s NO REPLY (%s)" % (label,e))
p.kill(); log.close()
