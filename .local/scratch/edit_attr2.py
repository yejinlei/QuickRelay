p = r'crates/quickrelay-protocol/src/attribute.rs'
t = open(p, encoding='utf-8').read()


def rep(a, b):
    global t
    c = t.count(a)
    assert c == 1, (c, a[:90])
    t = t.replace(a, b)


rep(
    "        assert_eq!(AttrCode::all().count(), 41);",
    "        assert_eq!(AttrCode::all().count(), 42);",
)
rep(
    """        // 0x0005 is unassigned, so it stays unknown and comprehension-optional.
        assert_eq!(AttrCode::attr_from_wire(0x0005), AttributeKind::Unknown(0x0005));
        assert!(is_comprehension_optional(AttributeKind::Unknown(0x0005)));""",
    """        // 0x0005 is unassigned: it stays unknown, and its cleared high bit
        // makes it comprehension-required, so it must be rejected like 0x000B.
        assert_eq!(AttrCode::attr_from_wire(0x0005), AttributeKind::Unknown(0x0005));
        assert!(!is_comprehension_optional(AttributeKind::Unknown(0x0005)));""",
)
open(p, 'w', encoding='utf-8', newline='\n').write(t)
print('ok')
