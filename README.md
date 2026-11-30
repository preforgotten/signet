# Signet Chat

Signet Chat is the first application built on Signet, a small end-to-end encrypted relay protocol for a few friends. One relay moves sealed messages. It cannot read them. Each person keeps their own history on their own machine.

Signet is version 0. The site in [`docs/`](docs/index.html) is the homepage, the [introduction](docs/introduction.html), and the [specification](docs/spec.html). [`docs/protocol.md`](docs/protocol.md) is the same specification in the repository. GitHub Pages can serve the `docs` folder on `main`.

## The picture

```
Alice's computer                         relay                          Bob's computer
mailbox key ──seals the envelope──►  queue of sealed envelopes  ──► mailbox key opens it
signing key ──signs a key change──►  username directory         ──► pin, then check fingerprints
storage key ──locks signet.db        (never sees this key)
```

Three keys, three jobs:

| Key | What it is | Who else has it | What it opens |
|---|---|---|---|
| Mailbox | X25519 key pair | Friends have the public half | An envelope on the wire |
| Signing | Ed25519 key pair | Friends have the public half | Nothing. It signs the next mailbox key. |
| Storage | One random key, wrapped by your passphrase | Nobody | The message history in `signet.db` |

The username is a label in the relay's directory. The mailbox key is who you are for encryption. The signing key is how your friends recognize a later key change as yours.

A message is sealed to your friend's mailbox key, then thrown away by the relay once they have stored it. Your copy of the text is sealed again, under the storage key, and that copy never leaves the machine.

## What the relay does

It remembers usernames and keys. It holds envelopes until the recipient says they have saved them. That queue is written to `server/queue.json`, so a restart keeps mail that has not been acked and has not expired.

1. You send an envelope. The relay puts it in that person's queue.
2. If they are connected, it also pushes a copy.
3. They open it, write it into their database, and ack.
4. The ack deletes the queue entry.

If the connection dies before the ack, the envelope is still there. The next connection sends `sync` and the relay offers it again. Seeing the same message twice is harmless. The client stores each id once.

Undelivered envelopes last 7 days. The directory and the queue are both files. A restart loads what is still inside that window.

## Changing keys

`signet-chat rotate` makes a new mailbox key and a new signing key. The old signing key signs that replacement. The relay moves your username, and any mail still waiting, onto the new mailbox key in one step.

Friends who already pinned you do not follow along by themselves.

- If the change was signed by the key they pinned, the client stops and asks them to compare the new fingerprints with you.
- If it was not signed by that key, the client treats it as a different person, and asks before pinning it.

The first time you message someone, their current keys are pinned and the message is sent. The client prints the fingerprints and does not wait. Compare them before you trust that first pin. After that, a change is a stop.

Mail that was already sealed to the old mailbox key can still be opened. The client keeps that old secret until the next rotation. It does not ack an envelope it could not store, so the relay offers that envelope again. The storage key does not change, so the history on disk stays readable.

Someone who later steals a mailbox key can still open old wire envelopes sealed to it. Rotation does not reach back into copies they already saved. That is the forward-secrecy limit of version 0.

## Layout

| Crate | What it holds |
|---|---|
| `crates/protocol` | The TCP frame and the binary messages. No dependencies beyond Rust itself. |
| `crates/common` | The three keys, the seal, and the rotation signature. |
| `crates/server` | The relay: directory plus queue. |
| `crates/client` | The CLI, the pins, and the local history. |
| `tests` | End-to-end runs of the real client and relay binaries. |

On the wire, each frame is a 4-byte big-endian length and then one binary message, at most 1 MiB. There is no JSON in the frame. The first message on a connection is `hello` with version 0.

TLS is optional and sits under the frames. Give the relay a certificate and a key, and give the client that certificate. The client trusts that file and nothing else. A plain client cannot talk to a TLS relay.

## Run it

Start the relay. For a machine other people can reach, put TLS under the frames:

```sh
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes \
  -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost,IP:127.0.0.1

cargo run -p signet-relay -- --bind 127.0.0.1:8080 --tls-cert cert.pem --tls-key key.pem
```

The name in the certificate has to be the host the client dials. Omit `--tls-cert` and `--tls-key` for a plain socket on your own machine:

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

If the relay is using TLS, add `--tls-cert cert.pem` to every client command that connects (`register`, `rotate`, `chat`, `lookup`).

To keep strangers from creating accounts, start the relay with `--invite friends` and pass the same string on every client command: `--invite friends`. The invite is part of the signature that proves you hold both private keys. A relay with no invite still requires that proof, and accepts an empty invite.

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

The first send to Bob prints his fingerprints and pins them, then sends. Compare those with Bob, who can print his own:

```sh
cargo run -p signet-chat -- --user bob fingerprint
```

Rotate Alice's keys, then tell Bob the new signing fingerprint. His next message to Alice will stop and ask him to confirm.

```sh
cargo run -p signet-chat -- rotate
```

Other user commands:

```sh
cargo run -p signet-chat -- user list
cargo run -p signet-chat -- user path alice
cargo run -p signet-chat -- user path alice ~/alice
cargo run -p signet-chat -- user use alice
cargo run -p signet-chat -- user active
cargo run -p signet-chat -- user clean alice
```

`--user <name>` overrides the active user for one command. `--data-dir` overrides the directory.

Files, by default under `~/.signet-chat/`:

```
config.json                 where the server and client data live
server/challenge.key       relay key used only to check a registration seal
server/users.json           username directory (survives a restart)
server/queue.json           envelopes not yet acked (survives a restart, until the TTL)
client/config.json          local users and who is active
client/data/<name>/identity.json
                            mailbox key, signing key, storage key, wrapped by the passphrase
client/data/<name>/signet.db
                            history. Message text is sealed with the storage key.
```

`users.json` is who is registered. `queue.json` is mail they have not acked yet. After an ack, that envelope is gone from the file. History that people can reread lives only in each client's `signet.db`.

## What version 0 leaves out

- Forward secrecy. A later copy of a mailbox private key opens old envelopes sealed to it.
- Groups. One envelope is for one recipient.
- Hiding frame sizes from the relay itself. TLS hides them from the rest of the path. The relay still sees who is connected, when, and how large each frame is.
- More than one device using the same keys.

A Double Ratchet, group envelopes, and read receipts are the natural later steps.

## Tests

Unit tests live next to the code. The end-to-end suite is `tests/`. It builds the real binaries and runs them in a temporary home:

```sh
cargo test -p signet-e2e --test e2e
```

That suite sends a message while the recipient is online, sends one that waits through a relay restart, repeats a session over TLS, rejects a missing invite, and checks that a rotation asks before the next message is sent.
