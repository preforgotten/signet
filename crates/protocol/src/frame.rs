//! Length-prefixed frames over a byte stream.
//!
//! A frame is a 4-byte big-endian length followed by that many bytes of
//! message body. The length counts the body only. Frames larger than
//! [`MAX_FRAME_BYTES`] are rejected before the body is allocated.
//!
//! [`read_frame`] and [`write_frame`] use `std::io`. A caller with a TCP
//! socket and no other library can speak the protocol. Async runtimes fill
//! a buffer and call [`body_len`] plus [`decode_body`].

use std::io::{Error, ErrorKind, Read, Write};

use crate::codec::{decode_body, encode_body};
use crate::Message;

/// Largest accepted frame body, in bytes. One mebibyte.
pub const MAX_FRAME_BYTES: u32 = 1 << 20;

/// How many body bytes a header announces, or an error if it is over the maximum.
pub fn body_len(header: [u8; 4]) -> std::io::Result<usize> {
    let len = u32::from_be_bytes(header);
    if len > MAX_FRAME_BYTES {
        return Err(invalid(format!(
            "frame is {len} bytes, maximum is {MAX_FRAME_BYTES}"
        )));
    }
    Ok(len as usize)
}

/// Encode one message as a complete frame, header included.
pub fn encode_frame(msg: &Message) -> std::io::Result<Vec<u8>> {
    let body = encode_body(msg)?;
    let len: u32 = body
        .len()
        .try_into()
        .map_err(|_| invalid("frame longer than u32"))?;
    if len > MAX_FRAME_BYTES {
        return Err(invalid(format!(
            "frame is {len} bytes, maximum is {MAX_FRAME_BYTES}"
        )));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Write one frame to any `std::io::Write`, including a TCP stream.
pub fn write_frame<W: Write>(w: &mut W, msg: &Message) -> std::io::Result<()> {
    let bytes = encode_frame(msg)?;
    w.write_all(&bytes)?;
    w.flush()?;
    Ok(())
}

/// Read one frame from any `std::io::Read`.
///
/// `Ok(None)` means the peer closed the connection before a frame started.
/// A close after some header or body bytes is a truncated frame.
pub fn read_frame<R: Read>(r: &mut R) -> std::io::Result<Option<Message>> {
    let mut header = [0u8; 4];
    let mut filled = 0;
    while filled < 4 {
        match r.read(&mut header[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(unexpected("truncated frame header")),
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let len = body_len(header)?;
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    Ok(Some(decode_body(&body)?))
}

fn invalid(err: impl ToString) -> Error {
    Error::new(ErrorKind::InvalidData, err.to_string())
}

fn unexpected(err: impl ToString) -> Error {
    Error::new(ErrorKind::UnexpectedEof, err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn hello_frame_matches_the_spec() {
        let bytes = encode_frame(&Message::Hello { version: 0 }).unwrap();
        assert_eq!(bytes, [0, 0, 0, 5, 1, 0, 0, 0, 0]);
    }

    #[test]
    fn roundtrip_and_clean_close() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &Message::Sync).unwrap();
        let mut cur = Cursor::new(buf);
        assert!(matches!(read_frame(&mut cur).unwrap(), Some(Message::Sync)));
        assert!(read_frame(&mut cur).unwrap().is_none());
    }

    #[test]
    fn partial_header_is_an_error() {
        let mut cur = Cursor::new(vec![0, 0]);
        let err = read_frame(&mut cur).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    }

    #[test]
    fn rejects_an_oversize_header() {
        let mut cur = Cursor::new((MAX_FRAME_BYTES + 1).to_be_bytes().to_vec());
        let err = read_frame(&mut cur).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }
}
