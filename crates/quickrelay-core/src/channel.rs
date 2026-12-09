//! RFC 8656 §11 ChannelData zero-copy framing (`0x4000..=0x7FFF`).
//!
//! Wire layout:
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |         Channel Number        |            Length             |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                                                               |
//! /                       Application Data                        /
//! /                                                               /
//! |                                                               |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

/// Minimum valid TURN channel number (RFC 8656 §11).
pub const CHANNEL_MIN: u16 = 0x4000;
/// Maximum valid TURN channel number (RFC 8656 §11).
pub const CHANNEL_MAX: u16 = 0x7FFF;
/// ChannelData fixed header size in octets.
pub const CHANNEL_HEADER_LEN: usize = 4;

/// Returns `true` if `buf` begins with a valid ChannelData channel number (`0x4000..=0x7FFF`).
#[inline]
pub fn is_channel_data(buf: &[u8]) -> bool {
    if buf.len() < CHANNEL_HEADER_LEN {
        return false;
    }
    let ch = u16::from_be_bytes([buf[0], buf[1]]);
    (CHANNEL_MIN..=CHANNEL_MAX).contains(&ch)
}

/// Zero-copy decode of a ChannelData datagram. Returns `(channel_number, payload_slice)`.
#[inline]
pub fn decode_channel_data(buf: &[u8]) -> Option<(u16, &[u8])> {
    if buf.len() < CHANNEL_HEADER_LEN {
        return None;
    }
    let ch = u16::from_be_bytes([buf[0], buf[1]]);
    if !(CHANNEL_MIN..=CHANNEL_MAX).contains(&ch) {
        return None;
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if buf.len() < CHANNEL_HEADER_LEN + len {
        return None;
    }
    Some((ch, &buf[CHANNEL_HEADER_LEN..CHANNEL_HEADER_LEN + len]))
}

/// Zero-allocation encode of a ChannelData message into `out`.
/// If `pad_to_4` is true (required on TCP/TLS streams per RFC 8656 §11.5), pads to 4-byte boundary.
/// Returns total bytes written, or `None` if `out` is too small or `channel` is invalid.
#[inline]
pub fn encode_channel_data(
    channel: u16,
    payload: &[u8],
    pad_to_4: bool,
    out: &mut [u8],
) -> Option<usize> {
    if !(CHANNEL_MIN..=CHANNEL_MAX).contains(&channel) || payload.len() > u16::MAX as usize {
        return None;
    }
    let unpadded = CHANNEL_HEADER_LEN + payload.len();
    let total = if pad_to_4 {
        (unpadded + 3) & !3
    } else {
        unpadded
    };
    if out.len() < total {
        return None;
    }
    out[0..2].copy_from_slice(&channel.to_be_bytes());
    out[2..4].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    out[CHANNEL_HEADER_LEN..unpadded].copy_from_slice(payload);
    if total > unpadded {
        out[unpadded..total].fill(0);
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_udp_and_tcp_padded() {
        let mut buf = [0u8; 64];
        let payload = b"hello";
        let n_udp = encode_channel_data(0x4000, payload, false, &mut buf).unwrap();
        assert_eq!(n_udp, 9);
        assert!(is_channel_data(&buf[..n_udp]));
        assert_eq!(decode_channel_data(&buf[..n_udp]), Some((0x4000, &payload[..])));

        let n_tcp = encode_channel_data(0x7FFF, payload, true, &mut buf).unwrap();
        assert_eq!(n_tcp, 12); // 4 + 5 = 9 -> padded to 12
        assert_eq!(decode_channel_data(&buf[..n_tcp]), Some((0x7FFF, &payload[..])));
    }

    #[test]
    fn rejects_invalid_channel() {
        let mut buf = [0u8; 32];
        assert_eq!(encode_channel_data(0x3FFF, b"x", false, &mut buf), None);
        assert_eq!(encode_channel_data(0x8000, b"x", false, &mut buf), None);
    }
}
