//! End-to-end sessions against the real client and relay binaries.

use signet_e2e::{build_bins, localhost_cert, Home, Server};

fn ready() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(build_bins);
}

#[test]
fn alice_sends_and_bob_receives() {
    ready();
    let server = Server::start(None, None);
    let home = Home::new();
    home.create_user(&server.addr(), "alice");
    home.create_user(&server.addr(), "bob");
    home.register(&server.addr(), "alice", &[]);
    home.register(&server.addr(), "bob", &[]);

    let bob = home.chat(&server.addr(), "bob", None);
    bob.wait_for("Connected as bob");

    let mut alice = home.chat(&server.addr(), "alice", None);
    alice.wait_for("Connected as alice");
    alice.send("bob: hello\n");
    alice.wait_for("sent to bob");
    bob.wait_for("hello");

    alice.quit();
    bob.quit();
}

#[test]
fn queued_mail_survives_a_restart() {
    ready();
    let home = Home::new();
    let data = {
        let server = Server::start(None, None);
        home.create_user(&server.addr(), "alice");
        home.create_user(&server.addr(), "bob");
        home.register(&server.addr(), "alice", &[]);
        home.register(&server.addr(), "bob", &[]);

        let mut alice = home.chat(&server.addr(), "alice", None);
        alice.wait_for("Connected as alice");
        alice.send("bob: after restart\n");
        alice.wait_for("sent to bob");
        alice.quit();
        server.stop()
    };

    let resumed = Server::resume(data);
    let bob = home.chat(&resumed.addr(), "bob", None);
    bob.wait_for("after restart");
    bob.quit();
}

#[test]
fn tls_session_uses_the_given_certificate() {
    ready();
    let dir = std::env::temp_dir().join(format!("signet-e2e-cert-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = localhost_cert(&dir);
    let server = Server::start(None, Some((&cert, &key)));
    let home = Home::new();
    let addr = server.localhost();
    home.create_user(&addr, "alice");
    home.create_user(&addr, "bob");
    home.register(&addr, "alice", &["--tls-cert", cert.to_str().unwrap()]);
    home.register(&addr, "bob", &["--tls-cert", cert.to_str().unwrap()]);

    let bob = home.chat(&addr, "bob", Some(&cert));
    bob.wait_for("Connected as bob");

    let mut alice = home.chat(&addr, "alice", Some(&cert));
    alice.wait_for("Connected as alice");
    alice.send("bob: over tls\n");
    alice.wait_for("sent to bob");
    bob.wait_for("over tls");
    alice.quit();
    bob.quit();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invite_is_required_when_the_relay_has_one() {
    ready();
    let server = Server::start(Some("friends"), None);
    let home = Home::new();
    home.create_user(&server.addr(), "alice");
    let err = home.register_fails(&server.addr(), "alice");
    assert!(
        err.contains("registration proof failed"),
        "unexpected failure: {err}"
    );

    let output_args = ["--invite", "friends"];
    home.register(&server.addr(), "alice", &output_args);
}

#[test]
fn rotation_asks_before_the_next_message() {
    ready();
    let server = Server::start(None, None);
    let home = Home::new();
    home.create_user(&server.addr(), "alice");
    home.create_user(&server.addr(), "bob");
    home.register(&server.addr(), "alice", &[]);
    home.register(&server.addr(), "bob", &[]);

    let mut bob = home.chat(&server.addr(), "bob", None);
    bob.wait_for("Connected as bob");
    bob.send("alice: ping\n");
    bob.wait_for("sent to alice");

    home.rotate(&server.addr(), "alice");

    bob.send("alice: next\n");
    bob.wait_for("changed account signing key");
    bob.send("n\n");
    bob.wait_for("not accepted");
    bob.quit();
}
