//! TURN over TCP / TLS 443 control & ChannelData framing adapter (RFC 6062 / RFC 8326).
//!
//! Reads RFC 4571 16-bit big-endian length-prefixed STUN/TURN or ChannelData frames
//! from a TCP or TLS stream and encodes replies with 4-byte padding where required.

use std::io::{self, Read, Write};

use quickrelay_core::{decode_channel_data, encode_channel_data, is_channel_data};

/// Read one 16-bit length-prefixed frame (RFC 4571 / RFC 6062) from `reader`.
pub fn read_framed<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf)?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(payload)
}

/// Write one 16-bit length-prefixed frame to `writer`.
pub fn write_framed<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > u16::MAX as usize {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame too large"));
    }
    let len_bytes = (payload.len() as u16).to_be_bytes();
    writer.write_all(&len_bytes)?;
    writer.write_all(payload)?;
    Ok(())
}

/// Round-trip helper for TCP/TLS ChannelData frames (enforces 4-byte padding per RFC 8656 §11.5).
pub fn write_tcp_channel_data<W: Write>(
    writer: &mut W,
    channel: u16,
    payload: &[u8],
) -> io::Result<()> {
    let mut buf = vec![0u8; payload.len() + 8];
    let n = encode_channel_data(channel, payload, true, &mut buf)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid channel data"))?;
    write_framed(writer, &buf[..n])
}

/// Classify a framed TCP/TLS packet as ChannelData or STUN/TURN control.
pub fn decode_tcp_frame(frame: &[u8]) -> Option<(u16, &[u8])> {
    if is_channel_data(frame) {
        decode_channel_data(frame)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn tcp_framed_channel_data_roundtrip() {
        let mut wire = Vec::new();
        write_tcp_channel_data(&mut wire, 0x4005, b"turn-over-tcp-443").unwrap();
        let mut cursor = Cursor::new(wire);
        let frame = read_framed(&mut cursor).unwrap();
        assert_eq!(frame.len() % 4, 0);
        let (ch, payload) = decode_tcp_frame(&frame).unwrap();
        assert_eq!(ch, 0x4005);
        assert_eq!(payload, b"turn-over-tcp-443");
    }
}
