//! Helpers for driving the real `signet-relay` and `signet-chat` binaries.
//!
//! Chat sessions run on a pseudo-terminal so the CLI sees a tty and flushes
//! each line. One-shot commands use ordinary pipes and are read after they exit.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Build the client and relay once per test run.
pub fn build_bins() {
    let status = Command::new(env!("CARGO"))
        .args(["build", "-p", "signet-relay", "-p", "signet-chat"])
        .status()
        .expect("spawn cargo build");
    assert!(
        status.success(),
        "cargo build of the client and relay failed"
    );
}

fn slurp(mut pipe: impl Read + Send + 'static, log: Arc<Mutex<String>>) {
    thread::spawn(move || {
        let mut buf = [0u8; 1024];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => log
                    .lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&buf[..n])),
            }
        }
    });
}

fn bin(name: &str) -> PathBuf {
    let mut dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target"));
    dir.push("debug");
    dir.push(name);
    assert!(dir.exists(), "missing binary {}", dir.display());
    dir
}

/// A relay process with its own data directory.
pub struct Server {
    child: Child,
    pub port: u16,
    pub data: PathBuf,
    log: Arc<Mutex<String>>,
    /// When set, dropping the server leaves the data directory in place.
    keep: bool,
}

impl Server {
    pub fn start(invite: Option<&str>, tls: Option<(&Path, &Path)>) -> Self {
        let data = std::env::temp_dir().join(format!(
            "signet-e2e-server-{}-{}",
            std::process::id(),
            unique()
        ));
        let _ = std::fs::remove_dir_all(&data);
        std::fs::create_dir_all(&data).unwrap();
        Self::spawn(data, invite, tls, true)
    }

    fn spawn(
        data: PathBuf,
        invite: Option<&str>,
        tls: Option<(&Path, &Path)>,
        _fresh: bool,
    ) -> Self {
        let port = free_port();
        let mut cmd = Command::new(bin("signet-relay"));
        cmd.arg("--bind")
            .arg(format!("127.0.0.1:{port}"))
            .arg("--data-dir")
            .arg(&data)
            .env("RUST_LOG", "info")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(invite) = invite {
            cmd.arg("--invite").arg(invite);
        }
        if let Some((cert, key)) = tls {
            cmd.arg("--tls-cert").arg(cert).arg("--tls-key").arg(key);
        }
        let mut child = cmd.spawn().expect("spawn signet-relay");
        let log = Arc::new(Mutex::new(String::new()));
        slurp(child.stderr.take().unwrap(), log.clone());
        slurp(child.stdout.take().unwrap(), log.clone());
        let server = Self {
            child,
            port,
            data,
            log,
            keep: false,
        };
        server.wait_ready();
        server
    }

    /// Stop the process and return the data directory, still populated.
    pub fn stop(mut self) -> PathBuf {
        self.keep = true;
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.data.clone()
    }

    /// Start again on a directory left by [`Self::stop`].
    pub fn resume(data: PathBuf) -> Self {
        Self::spawn(data, None, None, false)
    }

    pub fn addr(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// Host name that matches a certificate issued for `localhost`.
    pub fn localhost(&self) -> String {
        format!("localhost:{}", self.port)
    }

    pub fn wait_ready(&self) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if std::net::TcpStream::connect(("127.0.0.1", self.port)).is_ok() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!(
            "server did not accept connections on port {}. log:\n{}",
            self.port,
            self.log.lock().unwrap()
        );
    }

    pub fn log_len(&self) -> usize {
        self.log.lock().unwrap().len()
    }

    pub fn wait_log_after(&self, start: usize, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let log = self.log.lock().unwrap();
            if log[start.min(log.len())..].contains(needle) {
                return;
            }
            if Instant::now() > deadline {
                panic!("timed out waiting for {needle:?} in server log:\n{log}");
            }
            drop(log);
            thread::sleep(Duration::from_millis(30));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if !self.keep {
            let _ = std::fs::remove_dir_all(&self.data);
        }
    }
}

/// A throwaway home directory so client state stays out of the real one.
pub struct Home {
    path: PathBuf,
}

impl Home {
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "signet-e2e-home-{}-{}",
            std::process::id(),
            unique()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    pub fn create_user(&self, server: &str, name: &str) {
        let output = run(
            self,
            server,
            &["user", "create", name],
            "test-pass\ntest-pass\n",
        );
        assert!(
            output.status.success(),
            "create {name} failed: {}",
            text(&output)
        );
        assert!(text(&output).contains(&format!("Created user '{name}'")));
    }

    pub fn register(&self, server: &str, name: &str, extra: &[&str]) {
        let mut args = vec!["--user", name];
        args.extend_from_slice(extra);
        args.push("register");
        let output = run(self, server, &args, "test-pass\n");
        assert!(
            output.status.success(),
            "register {name} failed: {}",
            text(&output)
        );
    }

    pub fn register_fails(&self, server: &str, name: &str) -> String {
        let output = run(self, server, &["--user", name, "register"], "test-pass\n");
        assert!(
            !output.status.success(),
            "register {name} unexpectedly succeeded"
        );
        text(&output)
    }

    pub fn rotate(&self, server: &str, name: &str) {
        let output = run(self, server, &["--user", name, "rotate"], "test-pass\n");
        assert!(
            output.status.success(),
            "rotate {name} failed: {}",
            text(&output)
        );
        assert!(text(&output).contains("Rotated"));
    }

    pub fn chat(&self, server: &str, name: &str, tls_cert: Option<&Path>) -> Chat {
        let mut args = vec!["--user".to_string(), name.to_string()];
        if let Some(cert) = tls_cert {
            args.push("--tls-cert".into());
            args.push(cert.display().to_string());
        }
        args.push("chat".into());
        Chat::spawn(self, server, &args, "test-pass\n")
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn run(home: &Home, server: &str, args: &[&str], stdin: &str) -> Output {
    let mut cmd = Command::new(bin("signet-chat"));
    cmd.current_dir(&home.path)
        .env("HOME", &home.path)
        .arg("--server")
        .arg(server)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn signet-chat");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let output = child.wait_with_output().expect("wait signet-chat");
    output
}

/// An interactive chat session on a pseudo-terminal.
pub struct Chat {
    child: Child,
    master: File,
    output: Arc<Mutex<String>>,
}

impl Chat {
    fn spawn(home: &Home, server: &str, args: &[String], first_input: &str) -> Self {
        let (master, slave) = open_pty();
        let mut cmd = Command::new(bin("signet-chat"));
        cmd.current_dir(&home.path)
            .env("HOME", &home.path)
            .arg("--server")
            .arg(server)
            .args(args)
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave.try_clone().unwrap()));
        drop(slave);
        let child = cmd.spawn().expect("spawn chat");
        let output = Arc::new(Mutex::new(String::new()));
        let mut reader = master.try_clone().unwrap();
        let sink = output.clone();
        thread::spawn(move || {
            let mut buf = [0u8; 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => sink
                        .lock()
                        .unwrap()
                        .push_str(&String::from_utf8_lossy(&buf[..n])),
                }
            }
        });
        let mut chat = Self {
            child,
            master,
            output,
        };
        chat.send(first_input);
        chat
    }

    pub fn send(&mut self, text: &str) {
        self.master.write_all(text.as_bytes()).unwrap();
        let _ = self.master.flush();
    }

    pub fn wait_for(&self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let output = self.output.lock().unwrap().clone();
            if output.contains(needle) {
                return;
            }
            if Instant::now() > deadline {
                panic!("timed out waiting for {needle:?} in chat:\n{output}");
            }
            thread::sleep(Duration::from_millis(30));
        }
    }

    pub fn quit(mut self) {
        let _ = self.master.write_all(b"/quit\n");
        let _ = self.child.wait();
    }
}

impl Drop for Chat {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn open_pty() -> (File, OwnedFd) {
    let mut master = -1;
    let mut slave = -1;
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "openpty failed");
    let master = unsafe { File::from_raw_fd(master) };
    let slave = unsafe { OwnedFd::from_raw_fd(slave) };
    (master, slave)
}

fn text(output: &Output) -> String {
    format!(
        "status: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn unique() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

/// Write a localhost certificate and its key. Returns `(cert, key)`.
pub fn localhost_cert(dir: &Path) -> (PathBuf, PathBuf) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    std::fs::write(&key, certified.key_pair.serialize_pem()).unwrap();
    (cert, key)
}
