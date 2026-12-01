# Signet

Signet is a messaging protocol. Version 0. A client seals a message to a mailbox key, and a relay holds the envelope until the recipient has stored it. The relay cannot open the envelope. The secret that opens it is the mailbox key it was sealed to.

This repository is the protocol. The normative text is the [specification](docs/spec.html). [`docs/protocol.md`](docs/protocol.md) is the same document. The site also has an [introduction](docs/introduction.html), a page on [devices](docs/devices.html), and the [security notes](docs/security.html). GitHub Pages serves the `docs` folder from `main`.

Signet Chat, in this same tree, is the reference application. Another implementation can speak the frames without it.

## Characteristics

- **The seal is the security.** The body is `crypto_box` to the recipient's mailbox key. A later copy of that secret opens envelopes that were kept. Version 0 does not add a ratchet to claim a different property. The reason is in the [security notes](docs/security.html).
- **The relay is a queue.** It stores the account and the envelopes that have not been acknowledged. An acknowledged envelope is deleted. The relay may expire undelivered mail. Version 0 defines no correspondence record. The reference relay expires undelivered mail after 7 days.
- **Three keys, three jobs.** The mailbox key seals. The signing key authorizes a change of keys or of devices. The storage key seals local history and never goes on the wire.
- **One mailbox key per device.** The signing key signs the list. Each device has its own queue. A sender who wants every device to receive the text seals one envelope per confirmed device. See [devices](docs/devices.html).
- **A key change is the next document.** The previous signing key signs it, and the epoch moves by one. A client accepts that document when the epoch is newer and the signature verifies under the key it already accepted. Signet Chat compares fingerprints before it seals to a key it has not confirmed.

## The three keys

```
sender                                  relay                         recipient
mailbox key ──seals the envelope──►  queue of sealed envelopes  ──► mailbox key opens it
signing key ──signs the account────►  username directory         ──► pin, then compare fingerprints
storage key ──locks local history     (never sees this key)
```

| Key | What it is | Who else has the public half | What it opens |
|---|---|---|---|
| Mailbox | X25519, one per device | Anyone who looks the account up | An envelope on the wire |
| Signing | Ed25519, one per account | Anyone who looks the account up | Nothing. It signs the device list and the next keys. |
| Storage | 32 random bytes, wrapped by a passphrase | Nobody | The history in the local database |

The username is a label in the directory. Comparison is exact: no case folding, no Unicode normalization. The mailbox key is the identity used for sealing.

A message is sealed to a mailbox key, then deleted by the relay once the recipient has stored it. The recipient's copy of the text is sealed again under their storage key. The sender's copy, if they keep one, is sealed under theirs.

## In this repository

| Path | What it holds |
|---|---|
| `crates/protocol` | The TCP frame and the binary messages. No dependencies beyond Rust itself. |
| `crates/common` | The three keys, the seal, the registration proof, and the account document. |
| `crates/server` | `signet-relay`, the reference relay. |
| `crates/client` | `signet-chat`, the reference client. |
| `tests` | End-to-end runs of those two binaries. |
| `docs` | The site and the specification. |

On the wire, each frame is a 4-byte big-endian length and then one binary message, at most 1 MiB. There is no JSON in the frame. The first message on a connection is `hello` with version 0:

```
00 00 00 05  01  00 00 00 00
```

`00 00 00 05` is the length. `01` is the tag. `00 00 00 00` is version 0.

TLS is optional and sits under the frames. Give the relay a certificate and a key, and give the client that certificate. The client trusts that file and nothing else. A plain client cannot talk to a TLS relay. The name in the certificate has to be the host the client dials.

## What the relay does

1. A client sends an envelope. The relay puts it on that mailbox key's queue.
2. If that mailbox key has an inbox, the relay also pushes a copy. A connection becomes the inbox by sending `sync`. Registering or attaching only lets it send and publish.
3. The device opens it, stores it, and acks.
4. The ack deletes the queue entry.

If the connection dies before the ack, the envelope is still there. The next connection sends `sync` and the relay offers it again. Seeing the same id twice is harmless. The reference client stores each id once.

The directory and the queue are files. A restart loads envelopes that are still inside the 7-day window. The reference client acks only after the local store succeeds.

Registration is a proof, not a bare publish. The client signs a nonce with the signing key and seals the same nonce to the relay's challenge key with the mailbox key. If the relay was started with `--invite`, that string is inside the signature. A relay with no invite still requires the proof, and the invite is the empty string.

## Devices

Each device has its own mailbox key and its own queue. The signing key signs the list, and the epoch only goes up. A new device proves its mailbox key. A device that holds the signing secret publishes the next epoch. The new device then attaches with the same username.

The signing secret is what makes further changes possible. The relay cannot replace a lost one. Devices already on the list keep their queues. No new device can be added, and the account cannot be rotated, once every copy of the secret is gone. Signet Chat says this when the account is created, again before the secret is sealed to another device, and again when that device is removed. A backup of `identity.json` and the passphrase is the recovery.

Signet Chat does not keep a main-device flag. Before add, remove, grant, or rotate, it compares its signing public key with the account lookup. A signing key generated for a new phone does not match until a grant replaces it, so that phone cannot sign or hand out a secret it does not hold. `devices <username>` prints whether this device's key matches.

`device-grant` moves the secret by sealing an ordinary envelope to the other device. Do that while the current device still works. Old history is not copied onto the new device.

`rotate` publishes the next account document: one new mailbox key, one new signing key, and every other device's queue is dropped. The new secret is written beside `identity.json` before the relay accepts it. Use the device list when the other devices should stay.

## Signet Chat

Start the relay. For a machine other people can reach, put TLS under the frames:

```sh
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes \
  -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost,IP:127.0.0.1

cargo run -p signet-relay -- --bind 127.0.0.1:8080 --tls-cert cert.pem --tls-key key.pem
```

Omit `--tls-cert` and `--tls-key` for a plain socket on your own machine:

```sh
cargo run -p signet-relay -- --bind 127.0.0.1:8080
```

Create two users, from two terminals. Each command asks for a passphrase.

```sh
cargo run -p signet-chat -- user create alice
cargo run -p signet-chat -- user create bob
cargo run -p signet-chat -- user use alice
cargo run -p signet-chat -- register
cargo run -p signet-chat -- --user bob register
```

If the relay is using TLS, add `--tls-cert cert.pem` to every client command that connects. Flags go before the subcommand.

To require an invite, start the relay with `--invite desk` and pass the same string on every client command: `--invite desk`.

Chat as Alice:

```sh
cargo run -p signet-chat -- chat
```

```
> bob: hello
> /lookup bob
> /chats
> /history bob
> /quit
```

The first send to Bob prints his fingerprints and pins them, then sends. Compare those with Bob:

```sh
cargo run -p signet-chat -- --user bob fingerprint
```

Rotate Alice's keys, then compare the new signing fingerprint with Bob. His next message to Alice stops and asks him to confirm.

```sh
cargo run -p signet-chat -- rotate
```

A second device uses the same username, in its own home directory. On that device, create the user and prove the mailbox key. The reference relay keeps that proof for 10 minutes:

```sh
cargo run -p signet-chat -- user create alice
cargo run -p signet-chat -- device-prove
```

`device-prove` prints the mailbox key. On the device that holds the signing secret, publish it:

```sh
cargo run -p signet-chat -- device-add <mailbox-key>
```

Back on the new device, `register` attaches:

```sh
cargo run -p signet-chat -- register
```

Grant the secret only when the new device should be able to change the account:

```sh
cargo run -p signet-chat -- device-grant <mailbox-key>
```

Other user commands:

```sh
cargo run -p signet-chat -- user list
cargo run -p signet-chat -- user path alice
cargo run -p signet-chat -- user path alice ~/alice
cargo run -p signet-chat -- user use alice
cargo run -p signet-chat -- user active
cargo run -p signet-chat -- user clean alice
cargo run -p signet-chat -- devices alice
cargo run -p signet-chat -- device-remove <mailbox-key>
```

`--user <name>` overrides the active user for one command. `--data-dir` overrides the directory.

Files, by default under `~/.signet-chat/`:

```
config.json                  where the server and client data live
server/challenge.key         relay key used only to check a registration seal
server/users.json            username directory (survives a restart)
server/queue.json            envelopes not yet acked (survives a restart, until the TTL)
client/config.json           local users and who is active
client/data/<name>/identity.json
                             mailbox key, signing key, storage key, wrapped by the passphrase
client/data/<name>/signet.db
                             history. Message text is sealed with the storage key.
```

`users.json` is who is registered. `queue.json` is mail they have not acked yet. After an ack, that envelope is gone from the file. History that a person can reread lives only in each client's `signet.db`.

## Tests

Unit tests live next to the code. The end-to-end suite builds the real binaries and runs them in a temporary home:

```sh
cargo test -p signet-e2e --test e2e
```

That suite sends a message while the recipient is online, sends one that waits through a relay restart, repeats a session over TLS, rejects a missing invite, and checks that a rotation asks before the next message is sent.

## License

Signet is released under either the MIT license or the Apache License 2.0, at your option. The texts are [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
