import paramiko, time, hashlib, hmac, struct, random

ssh = paramiko.SSHClient()
ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
ssh.connect('120.48.95.95', port=22, username='root', password='jykj2027', timeout=15, banner_timeout=15)

def run(cmd, timeout=20):
    _, out, err = ssh.exec_command(cmd, timeout=timeout)
    return out.read().decode().strip(), err.read().decode().strip()

# === RESET + START ===
print('=== RESET ===')
run("pkill -9 -f 'target/release/quickrelay --config' 2>/dev/null; sleep 2")
run('systemctl restart quickrelay 2>/dev/null; sleep 2')

CFG_A = '''[server]
instance_id = "node-a"
listening_ip = ["127.0.0.1"]
listening_port = 3499
num_workers = 1
[turn]
relay_ip = "127.0.0.1"
relay_advertise_ip = "127.0.0.1"
min_port = 61000
max_port = 61100
alternate_server = "127.0.0.1:3500"
max_allocations_per_user = 32
allow_udp_relay = true
allow_tcp_relay = true
[auth]
realm = "qr-realm"
static_auth_secret = "testsecretfork8w9x2z5c3h1m7y4n6p8q0r2t4v6x8z0"
users = ["quickrelay:QuickRelay@2026"]
nonce_ttl_secs = 600
[rest]
enabled = true
bind_addr = "127.0.0.1:18099"
bearer_token = "tokena123"
[metrics]
enabled = true
bind_addr = "127.0.0.1:29099"
'''
CFG_B = '''[server]
instance_id = "node-b"
listening_ip = ["127.0.0.1"]
listening_port = 3500
num_workers = 1
[turn]
relay_ip = "127.0.0.1"
relay_advertise_ip = "127.0.0.1"
min_port = 61101
max_port = 61200
alternate_server = "127.0.0.1:3499"
max_allocations_per_user = 32
allow_udp_relay = true
allow_tcp_relay = true
[auth]
realm = "qr-realm"
static_auth_secret = "testsecretfork8w9x2z5c3h1m7y4n6p8q0r2t4v6x8z0"
users = ["quickrelay:QuickRelay@2026"]
nonce_ttl_secs = 600
[rest]
enabled = true
bind_addr = "127.0.0.1:18100"
bearer_token = "tokenb456"
[metrics]
enabled = true
bind_addr = "127.0.0.1:29100"
'''
sftp = ssh.open_sftp()
with sftp.file('/tmp/qa.toml', 'w') as f: f.write(CFG_A)
with sftp.file('/tmp/qb.toml', 'w') as f: f.write(CFG_B)
sftp.close()
run('nohup /root/src/QuickRelay/target/release/quickrelay --config /tmp/qa.toml > /tmp/qa.log 2>&1 < /dev/null &')
run('nohup /root/src/QuickRelay/target/release/quickrelay --config /tmp/qb.toml > /tmp/qb.log 2>&1 < /dev/null &')
time.sleep(3)
o, _ = run("ss -lnup | grep -E '3499|3500' | wc -l")
print(f'BOTH UP ({o.strip()})')

# STUN script — pure inline Python
STUN = r'''
import socket, struct, hashlib, hmac, random, sys

CODE_USER=0x0006; CODE_MI=0x0008; CODE_ERR=0x0009; CODE_REALM=0x0014; CODE_NONCE=0x0015
CODE_RELAY=0x0016; CODE_XPORT=0x0019; CODE_LIFE=0x000D; CODE_ALT=0x8023
MAGIC=0x2112A442; REALM=b'qr-realm'; USER=b'quickrelay'; PASS=b'QuickRelay@2026'
LTK=hashlib.md5(USER+b':'+REALM+b':'+PASS).digest()

def tid(): return bytes([random.randint(0,255) for _ in range(12)])
def ea(c,v):
    p=(4-len(v)%4)%4
    return struct.pack('!HH',c,len(v))+v+b'\x00'*p
def signed(tp,body,ltk):
    t=tid(); ao=20+len(body); lf=ao+4+20-20
    hi=struct.pack('!HHI',tp,lf,MAGIC)+t+body
    mi=hmac.new(ltk,hi,hashlib.sha1).digest()
    return hi+struct.pack('!HH',CODE_MI,20)+mi
def parse_attrs(d):
    r={}; i=20
    while i<len(d)-4:
        try:
            at,al=struct.unpack('!HH',d[i:i+4]); v=d[i+4:i+4+al]
            st=4+al+(4-al%4)%4
            if i+st>len(d): break
            r[at]=v; i+=st
        except: break
    return r
def parse_xor(v):
    if len(v)>=8 and v[1]==1:
        p=struct.unpack('!H',v[2:4])[0]^0x2112
        return f"{v[4]^0x21}.{v[5]^0x12}.{v[6]^0xA4}.{v[7]^0x42}:{p}"
    return None
def parse_alt(v):
    if len(v)>=8 and v[0]==1:
        p=struct.unpack('!H',v[2:4])[0]
        return f"{v[4]}.{v[5]}.{v[6]}.{v[7]}:{p}"
    return None

def test(port, label):
    print(f'\n--- {label} ({port}) ---', flush=True)
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(5)
    XPORT=ea(CODE_XPORT,b'\x11\x00\x00\x00')
    # probe
    m=struct.pack('!HHI',0x0003,len(XPORT),MAGIC)+tid()+XPORT
    s.sendto(m,('127.0.0.1',port))
    try: d,_=s.recvfrom(4096)
    except: print('  PROBE TIMEOUT'); s.close(); return
    a=parse_attrs(d); n=a.get(CODE_NONCE,b'').rstrip(b'\x00')
    if not n: print('  NO NONCE'); s.close(); return
    # allocate
    body=XPORT+ea(CODE_USER,USER)+ea(CODE_REALM,REALM)+ea(CODE_NONCE,n)
    m=signed(0x0003,body,LTK)
    s.sendto(m,('127.0.0.1',port))
    try: d,_=s.recvfrom(4096)
    except: print('  ALLOCATE TIMEOUT'); s.close(); return
    a=parse_attrs(d); mt=d[0]*256+d[1]; is_err=(mt&0x10)!=0
    if CODE_ERR in a and len(a[CODE_ERR])>=4: ec_cls=a[CODE_ERR][2]; ec_num=a[CODE_ERR][3]
    else: ec_cls=ec_num=None
    alt=parse_alt(a.get(CODE_ALT,b'')) if CODE_ALT in a else None
    relay=parse_xor(a.get(CODE_RELAY,b'')) if CODE_RELAY in a else None
    life=struct.unpack('!I',a[CODE_LIFE])[0] if CODE_LIFE in a else None
    s.close()
    if is_err and ec_cls==3 and ec_num==0 and alt:
        print(f'  🎉🎉🎉 300 TryAlternate → ALTERNATE-SERVER={alt}')
    elif not is_err and relay:
        print(f'  ✅✅ Allocate OK relay={relay} life={life}s')
    elif is_err:
        print(f'  ❌ ERROR code={ec_cls*100+ec_num if ec_cls is not None else "?"}')
    else:
        print(f'  ??? mt=0x{mt:04x}')
test(3499,'NODE A pre-drain')
test(3500,'NODE B pre-drain')
'''

sftp = ssh.open_sftp()
with sftp.file('/tmp/stun_a.py','w') as f: f.write(STUN)
sftp.close()
o, e = run('python3 -u /tmp/stun_a.py', timeout=20)
print('\n=== PHASE 1: PRE-DRAIN ===')
print(o)
if e: print('STDERR:', e)

# DRAIN NODE A
print('\n=== DRAIN NODE A ===')
o, _ = run("curl -s -X POST http://127.0.0.1:18099/api/v1/drain -H 'Authorization: Bearer tokena123' -d 'true'")
print(f'drain response: {o}')
time.sleep(1.0)
o, _ = run("ss -lnup | grep -E '3499|3500'")
print(f'UDP after drain: {o}')

# STUN script again
STUN2 = STUN.replace('NODE A pre-drain','NODE A POST-DRAIN').replace('NODE B pre-drain','NODE B POST-DRAIN')
sftp = ssh.open_sftp()
with sftp.file('/tmp/stun_b.py','w') as f: f.write(STUN2)
sftp.close()
o, e = run('python3 -u /tmp/stun_b.py', timeout=20)
print('\n=== PHASE 2: POST-DRAIN ===')
print(o)
if e: print('STDERR:', e)

# CLEANUP
print('\n=== CLEANUP ===')
run('pkill -9 -f qa.toml; pkill -9 -f qb.toml')
ssh.close()
print('Done!')
