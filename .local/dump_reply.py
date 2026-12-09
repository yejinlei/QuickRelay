import socket, struct, sys
PORT=int(sys.argv[1])
MAGIC=0x2112A442; TXID=bytes(range(12))
req=struct.pack("!HH",0x0001,0)+MAGIC.to_bytes(4,"big")+TXID
print("request:", req.hex())
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 41999))
s.settimeout(5)
s.sendto(req,("127.0.0.1",PORT))
data,peer=s.recvfrom(65535)
print("peer:", peer)
print("reply:", data.hex())
i=20
while i+4<=len(data):
    code,ln=struct.unpack("!HH",data[i:i+4])
    val=data[i+4:i+4+ln]
    print(f"  off={i} 0x{code:04x} len={ln} val={val.hex()}")
    i+=8+ln
port=PORT ^ (MAGIC & 0xFFFF)
exp = b"\x01\x00" + port.to_bytes(2,"big") + bytes(a^(b&0xff) for a,b in zip([127,0,0,1], MAGIC.to_bytes(4,"big")))
print("expected xor-mapped-addr value:", exp.hex())
