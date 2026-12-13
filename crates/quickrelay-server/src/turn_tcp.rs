//! TURN over TCP / TLS control & ChannelData framing adapter (RFC 6062 / RFC 8326).
//!
//! RFC 8489 §6.2.2: on a STUN-only connection (the well-known TURN/TLS port),
//! STUN messages are sent **without any additional framing or demultiplexing**.
//! The STUN header carries its own message length at octets 2..4, so the
//! receiver can extract complete messages from the byte stream directly.
//! ChannelData (RFC 8656 §12.4) carries its own 4-byte header (channel number
//! + length) and is padded to a 4-byte boundary on TCP/TLS streams (RFC 8656
//! §11.5), so the frame length is `4 + padded(data_len)`.
//!
//! This module therefore provides stream-oriented helpers that extract one
//! complete STUN/TURN message or ChannelData frame from a TCP/TLS stream
//! without the RFC 4571 16-bit length prefix that was previously (and
//! incorrectly) used.

use std::io::{self, Read, Write};

use quickrelay_core::{decode_channel_data, encode_channel_data, is_channel_data};

/// Fixed STUN/TURN message header size (RFC 8489 §6).
const STUN_HEADER_LEN: usize = 20;
/// STUN message length field offset within the fixed header.
const STUN_LEN_OFFSET: usize = 2;
/// ChannelData fixed header size (RFC 8656 §12.4).
const CHANNEL_HEADER_LEN: usize = 4;
/// ChannelData length field offset within its header.
const CHANNEL_LEN_OFFSET: usize = 2;

/// Read one complete STUN/TURN message or ChannelData frame from `reader`.
///
/// Returns the raw frame (header + body) **without** any length prefix. The
/// frame boundary is derived from the message's own length field:
/// - ChannelData: `4 + padded(data_len)` where padding is to a 4-byte boundary
/// - STUN/TURN: `20 + message_len`
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    // Peek enough to classify STUN vs ChannelData and extract the length.
    let mut head = [0u8; CHANNEL_HEADER_LEN];
    reader.read_exact(&mut head)?;

    let frame_len = if is_channel_data(&head) {
        let data_len = u16::from_be_bytes([head[CHANNEL_LEN_OFFSET], head[CHANNEL_LEN_OFFSET + 1]])
            as usize;
        // RFC 8656 §11.5: TCP/TLS ChannelData padded to 4-byte boundary.
        let padded = (data_len + 3) & !3;
        CHANNEL_HEADER_LEN + padded
    } else {
        // STUN/TURN message: header 20 bytes, length field at octets 2..4.
        let msg_len =
            u16::from_be_bytes([head[STUN_LEN_OFFSET], head[STUN_LEN_OFFSET + 1]]) as usize;
        STUN_HEADER_LEN + msg_len
    };

    let mut frame = Vec::with_capacity(frame_len);
    frame.extend_from_slice(&head);
    let mut rest = vec![0u8; frame_len - head.len()];
    reader.read_exact(&mut rest)?;
    frame.extend_from_slice(&rest);
    Ok(frame)
}

/// Write one complete STUN/TURN message or ChannelData frame to `writer`.
///
/// `payload` is the raw frame (header + body) **without** a length prefix; it
/// is written verbatim. This matches RFC 8489 §6.2.2 (no framing on the
/// STUN-only well-known port).
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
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
    write_frame(writer, &buf[..n])
}

/// Classify a framed TCP/TLS packet as ChannelData or STUN/TURN control.
pub fn decode_tcp_frame(frame: &[u8]) -> Option<(u16, &[u8])> {
    if is_channel_data(frame) {
        decode_channel_data(frame)
    } else {
        None
    }
}

/// Returns `true` if `frame` is a ChannelData frame (RFC 8656 §12.4).
pub fn is_tcp_channel_data(frame: &[u8]) -> bool {
    is_channel_data(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn tcp_framed_channel_data_roundtrip() {
        let mut wire = Vec::new();
        write_tcp_channel_data(&mut wire, 0x4005, b"turn-over-tcp-443").unwrap();
        // No length prefix: the frame is 4-byte aligned ChannelData.
        let mut cursor = Cursor::new(wire.clone());
        let frame = read_frame(&mut cursor).unwrap();
        assert_eq!(frame.len() % 4, 0);
        let (ch, payload) = decode_tcp_frame(&frame).unwrap();
        assert_eq!(ch, 0x4005);
        assert_eq!(payload, b"turn-over-tcp-443");
        // write_frame emits the frame verbatim.
        assert_eq!(wire, frame);
    }

    #[test]
    fn stun_frame_roundtrip_without_prefix() {
        // A minimal STUN Binding request with an empty body (message length 0).
        let mut stun = Vec::new();
        stun.extend_from_slice(&0x0001u16.to_be_bytes()); // Binding request
        stun.extend_from_slice(&0u16.to_be_bytes()); // message length (no attrs)
        stun.extend_from_slice(&0x2112A442u32.to_be_bytes()); // magic cookie
        stun.extend_from_slice(&[0u8; 12]); // txid
        assert_eq!(stun.len(), STUN_HEADER_LEN);

        let mut cursor = Cursor::new(stun.clone());
        let frame = read_frame(&mut cursor).unwrap();
        assert_eq!(frame, stun);

        let mut out = Vec::new();
        write_frame(&mut out, &frame).unwrap();
        assert_eq!(out, stun);
    }

    #[test]
    fn stun_frame_with_attribute_uses_message_length_field() {
        // STUN Binding request with one attribute: message length = 4 + 20 = 24.
        let msg_len = 24u16;
        let mut stun = Vec::new();
        stun.extend_from_slice(&0x0001u16.to_be_bytes());
        stun.extend_from_slice(&msg_len.to_be_bytes());
        stun.extend_from_slice(&0x2112A442u32.to_be_bytes()); // magic cookie
        stun.extend_from_slice(&[0u8; 12]); // txid
        stun.extend_from_slice(&0x0008u16.to_be_bytes()); // MESSAGE-INTEGRITY
        stun.extend_from_slice(&20u16.to_be_bytes()); // attribute length
        stun.extend_from_slice(&[0u8; 20]); // value
        assert_eq!(stun.len(), STUN_HEADER_LEN + msg_len as usize);

        let mut cursor = Cursor::new(stun.clone());
        let frame = read_frame(&mut cursor).unwrap();
        assert_eq!(frame, stun);
    }

    #[test]
    fn rejects_short_frame() {
        let mut cursor = Cursor::new(vec![0x00u8]); // too short
        assert!(read_frame(&mut cursor).is_err());
    }
}
