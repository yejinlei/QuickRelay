import io

p = r'crates/quickrelay-binding/src/decision.rs'
s = io.open(p, encoding='utf-8').read()
pairs = [
    ('''            other_address: other_value(IpFamily::V6, [0xff; 16], 50000)
                .expect("family code 0x02 is valid"),''',
     '''            other_address: Some(other_value(IpFamily::V6, [0xff; 16], 50000)
                .expect("family code 0x02 is valid")),'''),
    ('''            other_address: other_value(IpFamily::V4, [10, 0, 0, 7, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0], 50000)
                .expect("family code 0x01 is valid"),''',
     '''            other_address: Some(other_value(IpFamily::V4,
                [10, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 50000)
                .expect("family code 0x01 is valid")),'''),
    ('''            other_address: other_value(IpFamily::V6, [0xff; 16], 50000).unwrap(),''',
     '''            other_address: Some(other_value(IpFamily::V6, [0xff; 16], 50000).unwrap()),'''),
]
for old, new in pairs:
    c = s.count(old)
    assert c == 1, 'count=%d for %r' % (c, old[:60])
    s = s.replace(old, new)
io.open(p, 'w', encoding='utf-8', newline='').write(s)
print('patched', p)
