import socket, struct, sys, time
HOST, PORT="127.0.0.1", int(sys.argv[1])
MAGIC=0x2112A442; TXID=bytes(range(12))
def frame(p): return struct.pack("!H",len(p))+p
def req(attrs=b""): return struct.pack("!HH",0x0001,len(attrs))+MAGIC.to_bytes(4,"big")+TXID+attrs
SOFT=req(struct.pack("!HH",0x8022,8)+b"smoke\x00\x00\x00")
PLAIN=req()
s=socket.create_connection((HOST,PORT),timeout=5); s.settimeout(4)
s.sendall(frame(PLAIN)); print("sent PLAIN")
print("  reply1:", s.recv(4096).hex())
time.sleep(1.5)
s.sendall(frame(SOFT)); print("sent SOFT after 1.5s idle")
try:
    d=s.recv(4096)
    print("  reply2:", len(d),"B",d.hex())
except OSError as e:
    print("  reply2: ERROR",e)
try:
    s.settimeout(0.5)
    print("  more:", s.recv(4096).hex())
except OSError as e:
    print("  more: ERROR",e)
