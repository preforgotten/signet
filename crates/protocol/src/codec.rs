//! Explicit binary encoding of one frame body.
//!
//! Multi-byte integers are big-endian. A string is a `u32` byte length
//! followed by that many UTF-8 bytes. A blob is the same shape, and the
//! bytes are not required to be text. A public key is 32 raw bytes. A nonce
//! is 24 raw bytes. A presence flag is `0` or `1`.
//!
//! The body is consumed exactly. Trailing bytes are an error.

use std::io::{Error, ErrorKind};

use crate::frame::MAX_FRAME_BYTES;
use crate::messages::tag;
use crate::{Envelope, Message, Rotation};

pub fn encode_body(msg: &Message) -> std::io::Result<Vec<u8>> {
    let mut w = Writer::default();
    match msg {
        Message::Hello { version } => {
            w.u8(tag::HELLO);
            w.u32(*version);
        }
        Message::HelloOk => w.u8(tag::HELLO_OK),
        Message::HelloError { reason } => {
            w.u8(tag::HELLO_ERROR);
            w.str(reason)?;
        }
        Message::Register {
            username,
            public_key,
            signing_key,
        } => {
            w.u8(tag::REGISTER);
            w.str(username)?;
            w.bytes(public_key);
            w.bytes(signing_key);
        }
        Message::RegisterChallenge {
            nonce,
            challenge_key,
        } => {
            w.u8(tag::REGISTER_CHALLENGE);
            w.bytes(nonce);
            w.bytes(challenge_key);
        }
        Message::RegisterFinish {
            box_nonce,
            ciphertext,
            signature,
        } => {
            w.u8(tag::REGISTER_FINISH);
            w.bytes(box_nonce);
            w.blob(ciphertext)?;
            w.bytes(signature);
        }
        Message::RegisterOk => w.u8(tag::REGISTER_OK),
        Message::RegisterError { reason } => {
            w.u8(tag::REGISTER_ERROR);
            w.str(reason)?;
        }
        Message::Lookup { username } => {
            w.u8(tag::LOOKUP);
            w.str(username)?;
        }
        Message::LookupResult {
            username,
            public_key,
            signing_key,
            rotation,
            devices,
            epoch,
            account_signature,
        } => {
            w.u8(tag::LOOKUP_RESULT);
            w.str(username)?;
            write_opt32(&mut w, public_key);
            write_opt32(&mut w, signing_key);
            match rotation {
                None => w.u8(0),
                Some(rot) => {
                    w.u8(1);
                    w.bytes(&rot.previous_public_key);
                    w.bytes(&rot.previous_signing_key);
                    w.bytes(&rot.signature);
                }
            }
            w.u64(*epoch);
            let count: u32 = devices
                .len()
                .try_into()
                .map_err(|_| invalid("too many devices"))?;
            w.u32(count);
            for device in devices {
                w.bytes(device);
            }
            w.blob(account_signature)?;
        }
        Message::ResolveKey { key } => {
            w.u8(tag::RESOLVE_KEY);
            w.bytes(key);
        }
        Message::ResolveKeyResult { username } => {
            w.u8(tag::RESOLVE_KEY_RESULT);
            match username {
                None => w.u8(0),
                Some(name) => {
                    w.u8(1);
                    w.str(name)?;
                }
            }
        }
        Message::ListUsers => w.u8(tag::LIST_USERS),
        Message::UserList { usernames } => {
            w.u8(tag::USER_LIST);
            let count: u32 = usernames
                .len()
                .try_into()
                .map_err(|_| invalid("too many usernames"))?;
            w.u32(count);
            for name in usernames {
                w.str(name)?;
            }
        }
        Message::Send { to, envelope } => {
            w.u8(tag::SEND);
            w.bytes(to);
            w.envelope(envelope)?;
        }
        Message::SendOk { id } => {
            w.u8(tag::SEND_OK);
            w.str(id)?;
        }
        Message::SendError { id, reason } => {
            w.u8(tag::SEND_ERROR);
            w.str(id)?;
            w.str(reason)?;
        }
        Message::Deliver { envelope } => {
            w.u8(tag::DELIVER);
            w.envelope(envelope)?;
        }
        Message::Ack { id } => {
            w.u8(tag::ACK);
            w.str(id)?;
        }
        Message::Sync => w.u8(tag::SYNC),
        Message::Prove { public_key } => {
            w.u8(tag::PROVE);
            w.bytes(public_key);
        }
        Message::ProveFinish {
            box_nonce,
            ciphertext,
        } => {
            w.u8(tag::PROVE_FINISH);
            w.bytes(box_nonce);
            w.blob(ciphertext)?;
        }
        Message::ProveOk => w.u8(tag::PROVE_OK),
        Message::Publish {
            epoch,
            signing_key,
            devices,
            signature,
        } => {
            w.u8(tag::PUBLISH);
            w.u64(*epoch);
            w.bytes(signing_key);
            let count: u32 = devices
                .len()
                .try_into()
                .map_err(|_| invalid("too many devices"))?;
            w.u32(count);
            for device in devices {
                w.bytes(device);
            }
            w.bytes(signature);
        }
        Message::PublishOk => w.u8(tag::PUBLISH_OK),
        Message::PublishError { reason } => {
            w.u8(tag::PUBLISH_ERROR);
            w.str(reason)?;
        }
        Message::Attach { username } => {
            w.u8(tag::ATTACH);
            w.str(username)?;
        }
        Message::AttachOk => w.u8(tag::ATTACH_OK),
        Message::AttachError { reason } => {
            w.u8(tag::ATTACH_ERROR);
            w.str(reason)?;
        }
        Message::Rotate {
            public_key,
            signing_key,
            signature,
        } => {
            w.u8(tag::ROTATE);
            w.bytes(public_key);
            w.bytes(signing_key);
            w.bytes(signature);
        }
        Message::RotateOk => w.u8(tag::ROTATE_OK),
        Message::RotateError { reason } => {
            w.u8(tag::ROTATE_ERROR);
            w.str(reason)?;
        }
    }
    if w.buf.len() > MAX_FRAME_BYTES as usize {
        return Err(invalid(format!(
            "frame is {} bytes, maximum is {MAX_FRAME_BYTES}",
            w.buf.len()
        )));
    }
    Ok(w.buf)
}

pub fn decode_body(body: &[u8]) -> std::io::Result<Message> {
    if body.len() > MAX_FRAME_BYTES as usize {
        return Err(invalid(format!(
            "frame is {} bytes, maximum is {MAX_FRAME_BYTES}",
            body.len()
        )));
    }
    if body.is_empty() {
        return Err(invalid("empty frame body"));
    }
    let mut r = Reader { buf: body, i: 0 };
    let msg = match r.u8()? {
        tag::HELLO => Message::Hello { version: r.u32()? },
        tag::HELLO_OK => Message::HelloOk,
        tag::HELLO_ERROR => Message::HelloError { reason: r.str()? },
        tag::REGISTER => Message::Register {
            username: r.str()?,
            public_key: r.arr()?,
            signing_key: r.arr()?,
        },
        tag::REGISTER_CHALLENGE => Message::RegisterChallenge {
            nonce: r.arr()?,
            challenge_key: r.arr()?,
        },
        tag::REGISTER_FINISH => Message::RegisterFinish {
            box_nonce: r.arr()?,
            ciphertext: r.blob()?,
            signature: r.arr()?,
        },
        tag::REGISTER_OK => Message::RegisterOk,
        tag::REGISTER_ERROR => Message::RegisterError { reason: r.str()? },
        tag::LOOKUP => Message::Lookup { username: r.str()? },
        tag::LOOKUP_RESULT => {
            let username = r.str()?;
            let public_key = read_opt32(&mut r)?;
            let signing_key = read_opt32(&mut r)?;
            let rotation = if r.flag()? {
                Some(Rotation {
                    previous_public_key: r.arr()?,
                    previous_signing_key: r.arr()?,
                    signature: r.arr()?,
                })
            } else {
                None
            };
            let epoch = r.u64()?;
            let count = r.u32()? as usize;
            if count > r.remaining() / 32 {
                return Err(invalid("device list longer than the frame"));
            }
            let mut devices = Vec::with_capacity(count);
            for _ in 0..count {
                devices.push(r.arr()?);
            }
            let account_signature = r.blob()?;
            Message::LookupResult {
                username,
                public_key,
                signing_key,
                rotation,
                devices,
                epoch,
                account_signature,
            }
        }
        tag::RESOLVE_KEY => Message::ResolveKey { key: r.arr()? },
        tag::RESOLVE_KEY_RESULT => {
            let username = if r.flag()? { Some(r.str()?) } else { None };
            Message::ResolveKeyResult { username }
        }
        tag::LIST_USERS => Message::ListUsers,
        tag::USER_LIST => {
            let count = r.u32()? as usize;
            let rest = r.remaining();
            if count > rest / 4 {
                return Err(invalid("username list longer than the frame"));
            }
            let mut usernames = Vec::with_capacity(count);
            for _ in 0..count {
                usernames.push(r.str()?);
            }
            Message::UserList { usernames }
        }
        tag::SEND => Message::Send {
            to: r.arr()?,
            envelope: r.envelope()?,
        },
        tag::SEND_OK => Message::SendOk { id: r.str()? },
        tag::SEND_ERROR => Message::SendError {
            id: r.str()?,
            reason: r.str()?,
        },
        tag::DELIVER => Message::Deliver {
            envelope: r.envelope()?,
        },
        tag::ACK => Message::Ack { id: r.str()? },
        tag::SYNC => Message::Sync,
        tag::PROVE => Message::Prove {
            public_key: r.arr()?,
        },
        tag::PROVE_FINISH => Message::ProveFinish {
            box_nonce: r.arr()?,
            ciphertext: r.blob()?,
        },
        tag::PROVE_OK => Message::ProveOk,
        tag::PUBLISH => {
            let epoch = r.u64()?;
            let signing_key = r.arr()?;
            let count = r.u32()? as usize;
            if count > r.remaining() / 32 {
                return Err(invalid("device list longer than the frame"));
            }
            let mut devices = Vec::with_capacity(count);
            for _ in 0..count {
                devices.push(r.arr()?);
            }
            Message::Publish {
                epoch,
                signing_key,
                devices,
                signature: r.arr()?,
            }
        }
        tag::PUBLISH_OK => Message::PublishOk,
        tag::PUBLISH_ERROR => Message::PublishError { reason: r.str()? },
        tag::ATTACH => Message::Attach { username: r.str()? },
        tag::ATTACH_OK => Message::AttachOk,
        tag::ATTACH_ERROR => Message::AttachError { reason: r.str()? },
        tag::ROTATE => Message::Rotate {
            public_key: r.arr()?,
            signing_key: r.arr()?,
            signature: r.arr()?,
        },
        tag::ROTATE_OK => Message::RotateOk,
        tag::ROTATE_ERROR => Message::RotateError { reason: r.str()? },
        other => return Err(invalid(format!("unknown message tag {other}"))),
    };
    if r.i != r.buf.len() {
        return Err(invalid("trailing bytes after message"));
    }
    Ok(msg)
}

struct Reader<'a> {
    buf: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.i)
    }

    fn take(&mut self, n: usize) -> std::io::Result<&'a [u8]> {
        let end = self
            .i
            .checked_add(n)
            .filter(|end| *end <= self.buf.len())
            .ok_or_else(|| invalid("truncated message"))?;
        let s = &self.buf[self.i..end];
        self.i = end;
        Ok(s)
    }

    fn u8(&mut self) -> std::io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> std::io::Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes(b.try_into().unwrap()))
    }

    fn u64(&mut self) -> std::io::Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes(b.try_into().unwrap()))
    }

    fn arr<const N: usize>(&mut self) -> std::io::Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn str(&mut self) -> std::io::Result<String> {
        let n = self.u32()? as usize;
        let bytes = self.take(n)?.to_vec();
        String::from_utf8(bytes).map_err(|_| invalid("string is not utf-8"))
    }

    fn blob(&mut self) -> std::io::Result<Vec<u8>> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }

    fn flag(&mut self) -> std::io::Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(invalid("presence flag must be 0 or 1")),
        }
    }

    fn envelope(&mut self) -> std::io::Result<Envelope> {
        Ok(Envelope {
            id: self.str()?,
            from: self.arr()?,
            to: self.arr()?,
            created_at: self.u64()?,
            nonce: self.arr()?,
            ciphertext: self.blob()?,
        })
    }
}

#[derive(Default)]
struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn bytes(&mut self, v: &[u8]) {
        self.buf.extend_from_slice(v);
    }

    fn str(&mut self, v: &str) -> std::io::Result<()> {
        let n: u32 = v
            .len()
            .try_into()
            .map_err(|_| invalid("string longer than u32"))?;
        self.u32(n);
        self.bytes(v.as_bytes());
        Ok(())
    }

    fn blob(&mut self, v: &[u8]) -> std::io::Result<()> {
        let n: u32 = v
            .len()
            .try_into()
            .map_err(|_| invalid("blob longer than u32"))?;
        self.u32(n);
        self.bytes(v);
        Ok(())
    }

    fn envelope(&mut self, env: &Envelope) -> std::io::Result<()> {
        self.str(&env.id)?;
        self.bytes(&env.from);
        self.bytes(&env.to);
        self.u64(env.created_at);
        self.bytes(&env.nonce);
        self.blob(&env.ciphertext)?;
        Ok(())
    }
}

fn write_opt32(w: &mut Writer, value: &Option<[u8; 32]>) {
    match value {
        None => w.u8(0),
        Some(bytes) => {
            w.u8(1);
            w.bytes(bytes);
        }
    }
}

fn read_opt32(r: &mut Reader<'_>) -> std::io::Result<Option<[u8; 32]>> {
    if r.flag()? {
        Ok(Some(r.arr()?))
    } else {
        Ok(None)
    }
}

fn invalid(err: impl ToString) -> Error {
    Error::new(ErrorKind::InvalidData, err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope() -> Envelope {
        Envelope {
            id: "m1".into(),
            from: [1u8; 32],
            to: [2u8; 32],
            created_at: 99,
            nonce: [3u8; 24],
            ciphertext: vec![9, 8, 7],
        }
    }

    #[test]
    fn hello_bytes_match_the_spec() {
        let body = encode_body(&Message::Hello { version: 0 }).unwrap();
        assert_eq!(body, [tag::HELLO, 0, 0, 0, 0]);
    }

    #[test]
    fn every_message_roundtrips() {
        let key = [4u8; 32];
        let messages = vec![
            Message::Hello { version: 0 },
            Message::HelloOk,
            Message::HelloError {
                reason: "no".into(),
            },
            Message::Register {
                username: "alice".into(),
                public_key: key,
                signing_key: [5u8; 32],
            },
            Message::RegisterOk,
            Message::RegisterChallenge {
                nonce: [1u8; 32],
                challenge_key: [2u8; 32],
            },
            Message::RegisterFinish {
                box_nonce: [3u8; 24],
                ciphertext: vec![4, 5, 6],
                signature: [7u8; 64],
            },
            Message::RegisterError {
                reason: "taken".into(),
            },
            Message::Lookup {
                username: "bob".into(),
            },
            Message::LookupResult {
                username: "bob".into(),
                public_key: None,
                signing_key: None,
                rotation: None,
                devices: vec![],
                epoch: 0,
                account_signature: vec![],
            },
            Message::LookupResult {
                username: "bob".into(),
                public_key: Some(key),
                signing_key: Some([5u8; 32]),
                rotation: Some(Rotation {
                    previous_public_key: [1u8; 32],
                    previous_signing_key: [2u8; 32],
                    signature: [3u8; 64],
                }),
                devices: vec![key],
                epoch: 1,
                account_signature: vec![9, 9],
            },
            Message::Prove { public_key: key },
            Message::ProveFinish {
                box_nonce: [4u8; 24],
                ciphertext: vec![1],
            },
            Message::ProveOk,
            Message::Publish {
                epoch: 2,
                signing_key: [5u8; 32],
                devices: vec![key],
                signature: [6u8; 64],
            },
            Message::PublishOk,
            Message::PublishError {
                reason: "stale".into(),
            },
            Message::Attach {
                username: "alice".into(),
            },
            Message::AttachOk,
            Message::AttachError {
                reason: "not on the account".into(),
            },
            Message::ResolveKey { key },
            Message::ResolveKeyResult { username: None },
            Message::ResolveKeyResult {
                username: Some("bob".into()),
            },
            Message::ListUsers,
            Message::UserList {
                usernames: vec!["alice".into(), "bob".into()],
            },
            Message::Send {
                to: key,
                envelope: envelope(),
            },
            Message::SendOk { id: "m1".into() },
            Message::SendError {
                id: "m1".into(),
                reason: "recipient not found".into(),
            },
            Message::Deliver {
                envelope: envelope(),
            },
            Message::Ack { id: "m1".into() },
            Message::Sync,
            Message::Rotate {
                public_key: key,
                signing_key: [5u8; 32],
                signature: [6u8; 64],
            },
            Message::RotateOk,
            Message::RotateError {
                reason: "bad signature".into(),
            },
        ];
        for msg in messages {
            let body = encode_body(&msg).unwrap();
            assert_eq!(decode_body(&body).unwrap(), msg);
        }
    }

    #[test]
    fn rejects_trailing_bytes_and_bad_flag() {
        let mut body = encode_body(&Message::HelloOk).unwrap();
        body.push(0);
        assert!(decode_body(&body).is_err());
        assert!(decode_body(&[tag::LOOKUP_RESULT, 0, 0, 0, 0, 2]).is_err());
    }
}
