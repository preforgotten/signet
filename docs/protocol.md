# Signet

**Version 0.** This document is normative for the bytes a Signet client and a Signet relay exchange. Signet Chat is the reference application. The code that implements the wire format is the `signet-protocol` crate (`crates/protocol`). The site pages are [`index.html`](index.html), [`introduction.html`](introduction.html), [`devices.html`](devices.html), [`security.html`](security.html), and [`spec.html`](spec.html). This file is the same specification as the site page.

The words **must**, **must not**, and **may** apply to implementations that claim conformance with version 0.

## 1. Scope

This specification covers three layers:

1. The TCP connection.
2. The length-prefixed frame.
3. The binary messages inside a frame, including the sealed envelope those messages carry.

It does not cover how a client stores history on its own disk. A client may keep plaintext, or seal it under a local key. Peers never see that choice. It does not cover copying old history onto a new device. What the seal opens is in [section 9](#9-sealed-payload). Why version 0 keeps long-term mailbox keys is in the [security notes](security.html). TLS is a wrapper around the TCP connection, specified only as that wrapper in [section 3](#3-transport).

## 2. Identities

An account is a username, one Ed25519 signing key, and one or more X25519 mailbox keys:

- each device has its own 32-byte mailbox key, used for routing and for sealing
- the 32-byte signing key authorizes the device list and a replacement of the signing key

The first device to register is epoch 1: that one mailbox key, and an empty account signature. A later device list is epoch plus one, signed by the signing key that was current before the change. The relay stores one queue per mailbox key.

A username is a display alias stored by the relay. It is a UTF-8 string compared exactly, with no case folding and no Unicode normalization. The relay does not restrict which strings are legal.

The relay will tell a client whatever keys it currently has stored for a username. A client that cares which person those keys belong to compares a fingerprint of each 32-byte key with the other person over some other channel. The reference fingerprint is hex of the first 8 bytes of SHA-256, with the bytes separated by colons.

## 3. Transport

The client opens one TCP connection to the relay and keeps it open for the session. Either side may close it at any time.

TLS may wrap that TCP connection. It does not change the frames. Inside TLS, or on a bare socket, the bytes are the frames in [section 4](#4-framing). The reference server turns TLS on when it is given a certificate and a private key. The reference client turns TLS on when it is given that certificate, or the CA that signed it, and trusts nothing else. A TLS client cannot speak to a plain socket, and the reverse is also true.

Without TLS, anyone on the path can see who is connected, when frames are sent, and how large they are. Confidentiality of the message text comes from the seal in [section 9](#9-sealed-payload) either way.

## 4. Framing

A frame is a 4-byte big-endian length followed by that many bytes of message body.

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      length (32 bits, BE)                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                     message body (binary)                     +
|                        (length bytes)                         |
```

- `length` counts the body only. It does not count itself.
- `length` **must** be at most 1,048,576 (1 MiB, `MAX_FRAME_BYTES`). A larger value is an error. The body **must not** be allocated.
- The body **must** be one message, encoded as in [section 5](#5-body-encoding).
- A peer that closes before any byte of a frame has closed cleanly.
- A peer that closes after some but not all of a header or a body has produced a truncated frame. That is an error.
- A body that does not decode as one complete message is an error.
- On any framing or decoding error the connection **must** be closed. No error message is required, because the frame itself could not be trusted.

The smallest legal frame is a `Hello` for version 0. Nine bytes:

```
00 00 00 05  01  00 00 00 00
```

`00 00 00 05` is the length. `01` is the tag. `00 00 00 00` is the version.

## 5. Body encoding

There is no text encoding on the wire. A peer writes the bytes below. Multi-byte integers are big-endian. The body **must** be consumed exactly. Trailing bytes are an error.

| Name | Layout |
|---|---|
| `u8`, `u32`, `u64` | 1, 4, or 8 bytes, big-endian |
| `bytes32`, `bytes24`, `bytes64` | Exactly 32, 24, or 64 raw bytes. No length in front. |
| `string` | `u32` byte length, then that many UTF-8 bytes. The length is bytes, not characters. Invalid UTF-8 is an error. |
| `blob` | `u32` byte length, then that many raw bytes. |
| `flag` | One byte. `0` means absent. `1` means the next field is present. Any other value is an error. |

The first byte of every body is the message tag:

| Tag | Name |
|---|---|
| 1 | `hello` |
| 2 | `hello_ok` |
| 3 | `hello_error` |
| 4 | `register` |
| 5 | `register_ok` |
| 6 | `register_error` |
| 7 | `lookup` |
| 8 | `lookup_result` |
| 9 | `resolve_key` |
| 10 | `resolve_key_result` |
| 11 | `list_users` |
| 12 | `user_list` |
| 13 | `send` |
| 14 | `send_ok` |
| 15 | `send_error` |
| 16 | `deliver` |
| 17 | `ack` |
| 18 | `sync` |
| 19 | `rotate` |
| 20 | `rotate_ok` |
| 21 | `rotate_error` |
| 22 | `register_challenge` |
| 23 | `register_finish` |
| 24 | `prove` |
| 25 | `prove_finish` |
| 26 | `prove_ok` |
| 27 | `publish` |
| 28 | `publish_ok` |
| 29 | `publish_error` |
| 30 | `attach` |
| 31 | `attach_ok` |
| 32 | `attach_error` |

An unknown tag is an error and closes the connection. Fields follow the tag in the order given for that message. A field is not tagged again.

## 6. Messages

The first frame a client sends on a connection **must** be `Hello`. Until the server has accepted it, any other client frame closes the connection.

Directions below are client to server (C→S) or server to client (S→C).

| Tag | Direction | Role |
|---|---|---|
| 1 `hello` | C→S | Announce the protocol version. Must be first. |
| 2 `hello_ok` | S→C | Version accepted. |
| 3 `hello_error` | S→C | Version rejected. The server then closes. |
| 4 `register` | C→S | Bind a username to a mailbox key and a signing key. |
| 5 `register_ok` | S→C | Binding accepted. |
| 6 `register_error` | S→C | Binding rejected. |
| 22 `register_challenge` | S→C | Nonce and the relay's challenge key. |
| 23 `register_finish` | C→S | Signature and sealed nonce. The proof that both private keys are held. |
| 7 `lookup` | C→S | Ask for the keys of a username. |
| 8 `lookup_result` | S→C | Those keys, and the latest rotation if there is one. |
| 9 `resolve_key` | C→S | Ask for the username of a public key. |
| 10 `resolve_key_result` | S→C | That username, or none. |
| 11 `list_users` | C→S | Ask for every registered username. |
| 12 `user_list` | S→C | Those usernames. |
| 13 `send` | C→S | Queue an envelope for a recipient. |
| 14 `send_ok` | S→C | The envelope was queued. |
| 15 `send_error` | S→C | The envelope was not queued. |
| 16 `deliver` | S→C | An envelope from the recipient's queue. |
| 17 `ack` | C→S | The client has stored this id. Remove it from the queue. |
| 18 `sync` | C→S | Push every envelope still queued for this connection. |
| 19 `rotate` | C→S | Replace this connection's mailbox and signing keys. |
| 20 `rotate_ok` | S→C | The directory and queue now use the new keys. |
| 21 `rotate_error` | S→C | The rotation was rejected. |
| 24 `prove` | C→S | Ask to prove a mailbox key that is not yet a username. |
| 25 `prove_finish` | C→S | Open the challenge for that mailbox key. |
| 26 `prove_ok` | S→C | The proof is fresh for ten minutes. |
| 27 `publish` | C→S | Replace the signed device list. |
| 28 `publish_ok` | S→C | The device list is stored. |
| 29 `publish_error` | S→C | The device list was rejected. |
| 30 `attach` | C→S | Attach this connection to a mailbox key already on the account. |
| 31 `attach_ok` | S→C | This connection now receives that device's queue. |
| 32 `attach_error` | S→C | The key was not proved here, or it is not on the account. |

### 6.1 `hello`, `hello_ok`, `hello_error`

```
hello:       tag=1  u32 version
hello_ok:    tag=2
hello_error: tag=3  string reason
```

`version` **must** equal `0` (`PROTOCOL_VERSION`). On a match the server replies `hello_ok` and the connection is open. On a mismatch the server replies `hello_error` and closes. `reason` is human-readable and not parsed.

### 6.2 Registration

```
register:            tag=4   string username  bytes32 public_key  bytes32 signing_key
register_challenge:  tag=22  bytes32 nonce  bytes32 challenge_key
register_finish:     tag=23  bytes24 box_nonce  blob ciphertext  bytes64 signature
register_ok:         tag=5
register_error:      tag=6   string reason
```

`register` asks to bind the username to those two public keys. It does not publish the binding by itself. `signing_key` **must not** be 32 zero bytes.

If the binding cannot be accepted no matter what the proof says, the relay replies `register_error` and attaches nothing. That happens when the username is already bound to a different mailbox key, when either key is already bound to a different username, or when a signing key is already set and this request names a different one.

Otherwise the relay remembers the request for this connection and replies `register_challenge`. `nonce` is 32 fresh bytes. `challenge_key` is the relay's long-term X25519 public key, used only for this proof.

`register_finish` carries the proof:

- `signature` is Ed25519 under `signing_key`. The signed bytes are `signet.register.v0` (18 bytes), one zero byte, the 32-byte `nonce`, the username as a `string`, the mailbox key, the signing key, and the invite as a `string`. The invite is the string the relay was started with. A relay with no invite uses the empty string. The invite is not a separate field on the wire.
- `box_nonce` and `ciphertext` are a `crypto_box` seal of that same 32-byte nonce, from the mailbox secret to `challenge_key`. The seal is the one in [section 9](#9-sealed-payload). The plaintext is the nonce and nothing else.

The relay accepts when the signature verifies and the seal opens to the same nonce, and the directory rules still hold. Those rules are:

- The username, the mailbox key, and the signing key are all new.
- This exact triple is already registered. Reconnecting repeats the proof.
- The username is already registered to this mailbox key and the stored signing key is still 32 zero bytes. The signing key in this registration is stored.

On success the relay publishes the directory entry, attaches this connection to the mailbox key, and replies `register_ok`. A later connection that registers the same mailbox key becomes the live connection for that key.

On failure the relay replies `register_error` and attaches nothing. A failed proof uses the reason `registration proof failed`. A directory conflict uses `username or key already registered`.

A second `register` on the same connection replaces the pending challenge.

`register` is not required for `lookup`, `resolve_key`, or `list_users`. `send`, `ack`, `sync`, `rotate`, and `publish` do nothing useful until this connection is attached, either by `register_ok` or by `attach_ok`. `send`, `ack`, and `sync` received before that are ignored. The server sends no reply. `publish` and `rotate` from an unattached connection are rejected.

### 6.3 Directory queries

```
lookup:              tag=7   string username
lookup_result:       tag=8   string username  flag [bytes32 key]  flag [bytes32 signing_key]  flag [bytes32 previous_key, bytes32 previous_signing, bytes64 signature]  u64 epoch  u32 count  bytes32 device × count  blob account_signature
resolve_key:         tag=9   bytes32 key
resolve_key_result:  tag=10  flag  [string username if flag is 1]
list_users:          tag=11
user_list:           tag=12  u32 count  string username × count
```

`lookup` of an unknown username returns three flags of `0`, then epoch `0`, a device count of `0`, and an empty `account_signature`. `lookup` of a known username returns one mailbox key and the signing key, each behind a flag of `1`. That mailbox key is the account's primary key: the first device, unless a later document dropped it. The third flag is `1` only after a `rotate`, and then the body continues with the previous mailbox key, the previous signing key, and the 64-byte signature. After the flags, `epoch` is the account document epoch (at least 1), `count` is the number of device mailbox keys, and `account_signature` is the signature over that document. An empty signature is the registration root. A signing key of 32 zero bytes means unset. The reference client treats that lookup as not found.

`resolve_key` answers for every device mailbox key on the account, not only the primary key.

`resolve_key` of an unknown key returns a flag of `0`. `user_list` is every registered username. The reference server sorts them in byte order of the UTF-8 string.

These queries are not authenticated. The directory is public.

### 6.4 `send`, `send_ok`, `send_error`

```
send:       tag=13  bytes32 to  envelope
send_ok:    tag=14  string id
send_error: tag=15  string id  string reason
```

`to` selects the queue. It **must** be a registered public key. Otherwise the server replies `send_error` with `reason` `"recipient not found"` and stores nothing.

The `id` in `send_ok` and `send_error` is the envelope id.

### 6.5 `Envelope`

```
string id
bytes32 from
bytes32 to
u64 created_at
bytes24 nonce
blob ciphertext
```

| Field | Meaning |
|---|---|
| `id` | Opaque string chosen by the sender. ACK and deduplication use it. A sender **must** choose an id that does not collide with another envelope still sitting in that recipient's queue. The reference client uses a UUID version 4. |
| `from` | Sender public key. The server **overwrites** this with the public key registered on the sending connection before the envelope is stored or delivered. Clients **must** seal the payload to that same key, and **must** ignore a `from` they set themselves once the server has accepted the send. |
| `to` | Intended recipient. A conforming client sets this equal to the outer `send.to`. The server routes on the outer field and stores `envelope.to` unchanged. |
| `created_at` | Unix time in milliseconds, set by the sender. The server does not check it. |
| `nonce` | 24 fresh random bytes. See [section 9](#9-sealed-payload). |
| `ciphertext` | Sealed plaintext. Opaque to the server. Layout in [section 9](#9-sealed-payload). |

### 6.6 `deliver`, `ack`, `sync`

```
deliver: tag=16  envelope
ack:     tag=17  string id
sync:    tag=18
```

`deliver` carries one queued envelope. `ack` names an id in the queue of the mailbox key attached to this connection. `sync` asks for a `deliver` of every envelope still in that queue.

### 6.7 `rotate`, `rotate_ok`, `rotate_error`

```
rotate:        tag=19  bytes32 public_key  bytes32 signing_key  bytes64 signature
rotate_ok:     tag=20
rotate_error:  tag=21  string reason
```

`public_key` and `signing_key` are the new mailbox key and the new signing key. The signature is Ed25519 under the signing key currently stored for this connection.

The signed bytes are, in order:

1. The 16 bytes `signet.rotate.v0`.
2. One zero byte.
3. The username, as a `string` (a `u32` byte length, then UTF-8).
4. The old mailbox key, the old signing key, the new mailbox key, and the new signing key. Four raw 32-byte values.

The relay accepts the rotation only when all of these hold:

- This connection is registered.
- The signature verifies under the stored signing key.
- The new mailbox key differs from the old one, and the new signing key differs from the old one.
- Neither new key is already bound to a different username.

On success the relay points the username at the new keys, sets the device list to that one new mailbox key, drops the queues of every other device, moves any queued envelopes from the old mailbox key to the new one, and attaches this connection to the new mailbox key. The account signature is cleared. Later `ack` and `sync` on this connection name that new key. `rotate_ok` is sent after the move. The envelopes themselves stay sealed to the old mailbox key. The reference client keeps the previous mailbox secret until the next rotation, and it does not ack a deliver it could not store.

On failure the relay sends `rotate_error` and changes nothing. `reason` is human-readable.

A later `lookup` returns the previous keys and this signature when the third flag is `1`. A contact who pinned that previous signing key can verify the statement. Verification does not by itself authorize use of the new keys. The contact compares the new fingerprints out of band. A change that does not verify under the pinned signing key is not a rotation. The reference client refuses it.

### 6.8 Devices

```
prove:          tag=24  bytes32 public_key
prove_finish:   tag=25  bytes24 box_nonce  blob ciphertext
prove_ok:       tag=26
publish:        tag=27  u64 epoch  bytes32 signing_key  u32 count  bytes32 device × count  bytes64 signature
publish_ok:     tag=28
publish_error:  tag=29  string reason
attach:         tag=30  string username
attach_ok:      tag=31
attach_error:   tag=32  string reason
```

`prove` asks the relay to check a mailbox key that does not yet have a username. The relay answers with `register_challenge`. `prove_finish` is the same seal as registration: the mailbox secret seals the challenge nonce to `challenge_key`. There is no Ed25519 signature on this proof. On success the relay replies `prove_ok` and remembers the proof for 10 minutes. On failure it replies `publish_error`.

`publish` replaces the device list. The connection must already be attached to a mailbox key that is on the account. The relay accepts only when all of these hold:

- `epoch` is the stored epoch plus one. A stored epoch of 0 is treated as 1.
- The device list is not empty. The relay sorts it as raw bytes and drops duplicates before checking the signature.
- `signature` verifies under the signing key stored before this document.
- The signed bytes are the 17 bytes `signet.account.v0`, one zero byte, the epoch as a `u64`, the signing key in the document, a `u32` count, and each device mailbox key in sorted order.
- Every mailbox key that was not already on the account has a `prove` newer than 10 minutes, and is not already bound to a different username.
- A signing key that differs from the stored one is not already bound to a different username.

On success the relay stores the document and replies `publish_ok`. A removed mailbox key loses its queue. The exception is a publisher who removes their own key and adds exactly one new key: that queue moves to the new key, and the connection stays attached to it. If the publisher's key is removed in any other way, that queue is dropped and the connection is no longer attached. `publish_error` changes nothing. `reason` is human-readable.

`attach` binds this connection to a mailbox key proved earlier on the same connection, when that key is already on `username`. `attach_ok` means `send`, `ack`, `sync`, `publish`, and `rotate` now apply to that key. A device that is not the account's original mailbox key connects this way. The reference client tries `register` first, and on the reason `username or key already registered` it proves and attaches.

The relay does not copy one envelope onto every device. A sender who wants every device to receive the text sends one envelope to each confirmed mailbox key.

The account signing secret is what authorizes the next document. The relay cannot replace it. A client must say so when the account is created, again before that secret is copied to another device, and again when a device that holds it is removed. Losing every copy means no further device can be added and the account cannot be rotated.

Signet Chat copies that secret by sealing an ordinary envelope. The plaintext is the 15 bytes `signet.grant.v0`, one zero byte, and the 32-byte Ed25519 seed. The relay treats it as any other envelope. The receiving device stores the seed and can then publish. This copy is an ordinary seal, so a later copy of that mailbox secret opens it when the frame was kept. The operational picture is in [devices.html](devices.html).

## 7. Delivery

The per-recipient queue is the only copy the relay promises to keep. The rule is:

> An envelope enters the recipient's queue when `send` is accepted. It leaves when that recipient `ack`s its id, or when the relay expires it. A rotation moves the still-queued envelopes onto the new mailbox key. It does not delete them.

On an accepted `send` the relay does both of these, in this order:

1. Append the envelope to the recipient's queue.
2. If that recipient has a live connection, also write one `deliver` for it.

The queued copy remains after the push. A connection that dies between `deliver` and `ack` does not lose the envelope.

`sync` writes a `deliver` for each envelope currently in the caller's queue and removes none of them.

`ack` removes every queued envelope for that recipient whose `id` is equal to the ack'd id. An ack for an unknown id is ignored.

The relay **may** deliver the same envelope more than once. A client **must** treat `id` as idempotent: storing an envelope it has already stored is a success, and it still **must** `ack`. The reference client does this with an insert that ignores a repeated id.

A client **must** `ack` only after the plaintext has been stored somewhere the client can read it again after a restart. Acknowledging before that store is what loses mail.

A client **should** send `sync` after every successful `register` on a new connection, including a reconnect.

The relay **may** drop a queued envelope after a finite time. The reference server drops envelopes 7 days after they were queued, and scans for them about once a minute. It writes the queue to disk beside the username directory by replacing the file, and loads envelopes that are still inside the TTL when it starts again. Acknowledged envelopes are not kept. A directory or queue update and its write are one step, so two acks cannot overwrite each other.

By default that deletion is the end of the relay's memory of the send. Version 0 defines no correspondence log, so a conforming relay keeps none. A later version that adds one records one note per send between two accounts, and only after both current signing keys have signed to allow it. A signing-key change ends that consent. Either account can stop further notes alone. Starting again takes both signatures. Deleting notes already recorded requires both signatures. A note names the two accounts and a time. It includes no separate counter, no sequence number, and no plaintext.

## 8. What the relay is allowed to do with an envelope

The relay **may** read every field of the envelope. It **must not** be required to understand `ciphertext`. It cannot produce a `deliver` that the recipient will accept as coming from a registered sender unless it can seal to that sender's secret key, which the relay does not have. It can drop, delay, replay, and reorder. Clients recover from replay by the `id` rule and from loss of the TCP connection by `sync`.

## 9. Sealed payload

`ciphertext` and `nonce` are the body encryption. This is normative for clients that want to read each other's mail. The relay does not implement it.

The construction is RustCrypto `crypto_box::ChaChaBox` (`crypto_box` 0.9 with the `chacha20` feature), which is X25519 and a ChaCha20 secretbox:

1. The sender computes `shared = X25519(sender_secret, recipient_public)`. The recipient computes the same 32 bytes as `X25519(recipient_secret, sender_public)`. `sender_public` is the `from` the server stored, which is the key the sender registered.
2. `box_key = HChaCha20(shared, 16 zero bytes)` with the 10-round HChaCha20 used as a key derivation, not as a stream cipher.
3. Split the 24-byte `nonce` into `prefix = nonce[0..16]` and `suffix = nonce[16..24]`.
4. `subkey = HChaCha20(box_key, prefix)`, again 10-round HChaCha20.
5. Run ChaCha20 (20 rounds) with key `subkey` and 8-byte IV `suffix`. The first 32 bytes of keystream are the Poly1305 key and are not applied to the plaintext. The rest of the keystream encrypts the plaintext.
6. The Poly1305 tag is computed over the ciphertext only, with no padding and no associated data. Associated data **must** be empty.
7. `Envelope.ciphertext` is `tag` (16 bytes) followed by the encrypted plaintext. The nonce is **not** prefixed to the ciphertext. It travels in `nonce`.

A fresh `nonce` **must** be used for every seal under the same pair of long-term keys. The nonce is public.

Opening recomputes `shared` from the recipient's secret and `envelope.from`, then checks the tag. A bad tag **must** cause the client to discard the envelope. The reference client does not `ack` a frame it cannot open, so the relay will offer it again until the TTL. A client that cannot open an envelope and will never be able to **may** `ack` it to stop that retry. The reference client does not.

This seal proves the sender holds the secret for `from`, because the shared secret cannot be computed without it. The same long-term secrets open a later copy of the frame. Version 0 seals to these mailbox keys. It defines no ratchets, no sessions, and no per-message keys. The [security notes](security.html) explain why the protocol stays with that property.

## 10. Versioning

`PROTOCOL_VERSION` is `0`. A breaking change to framing, to the body layout, to the delivery rule, or to the seal **must** increment it. A `hello` whose version is not `0` is rejected. Version 0 is the first layout: the frames, the seal, the signed device list, and a queue per mailbox key.

## 11. Limits

| Limit | Value |
|---|---|
| Maximum frame body | 1,048,576 bytes |
| Public key | 32 bytes |
| Nonce | 24 bytes |
| Authentication tag | 16 bytes, prepended to `ciphertext` |
| Protocol version | 0 |
| Device proof lifetime | 10 minutes |

Ciphertext is raw bytes inside the frame, so a message can use almost the whole mebibyte. The envelope header (id, keys, nonce, lengths) comes out of that budget. One message is one frame. Version 0 has no chunking.

## 12. Out of scope

These exist in the reference client and are not part of the relay protocol:

- The passphrase, Argon2id wrapping, and the local storage key that seals `signet.db`.
- Whether a client pins keys and asks a person before trusting a change. The reference client does. The relay does not.
- WebSocket, or any framing besides the length prefix. TLS wraps the TCP connection and does not replace the frame.
- Copying an existing history onto a newly added device.
- The frames of a correspondence log. The consent rule is in [section 7](#7-delivery). Version 0 defines no messages for it.
- Expiry of messages after they have been acknowledged.
