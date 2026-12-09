fn pad_len(v: usize) -> usize { (4 - v % 4) % 4 }
fn attr_size(v: usize) -> usize { 4 + v + pad_len(v) }
fn main() {
    let mut out = Vec::new();
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&3u16.to_be_bytes());
    out.extend_from_slice(b"abc");
    out.extend(std::iter::repeat_n(0u8, pad_len(3)));
    println!("after abc: {} {}", out.len(), attr_size(3));
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&[0u8;4]);
    out.extend(std::iter::repeat_n(0u8, pad_len(4)));
    println!("after fp: {} {}", out.len(), attr_size(4));
    out.extend_from_slice(&3u16.to_be_bytes());
    out.extend_from_slice(&10u16.to_be_bytes());
    out.extend_from_slice(&[0u8;10]);
    out.extend(std::iter::repeat_n(0u8, pad_len(10)));
    println!("after 10: {} {}", out.len(), attr_size(10));
}
