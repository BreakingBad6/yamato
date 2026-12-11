use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use yamato_core::agent::{response_nonce, Request, Response};
use crate::serial::{find, SerialHub};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Vport,
    Tcp,
    Console,
}
impl Via {
    pub fn name(self) -> &'static str {
        match self {
            Via::Vport => "virtio-serial",
            Via::Tcp => "tcp",
            Via::Console => "console",
        }
    }
}
const PROBE: Duration = Duration::from_millis(1500);
const CONSOLE_MAX_LINES: usize = 90;
pub struct AgentLink {
    vport: Option<PathBuf>,
    tcp: Option<SocketAddr>,
    preferred: Mutex<Option<Via>>,
    vport_lock: Mutex<()>,
    console_lock: Mutex<()>,
    answered: AtomicBool,
    notes: Mutex<Vec<String>>,
}
impl AgentLink {
    pub fn new(vport: Option<PathBuf>, tcp: Option<SocketAddr>) -> Arc<Self> {
        Arc::new(Self {
            vport,
            tcp,
            preferred: Mutex::new(None),
            vport_lock: Mutex::new(()),
            console_lock: Mutex::new(()),
            answered: AtomicBool::new(false),
            notes: Mutex::new(vec![]),
        })
    }
    pub fn take_notes(&self) -> Vec<String> {
        std::mem::take(&mut *self.notes.lock().unwrap())
    }
    fn note(&self, via: Via, what: &str, e: String, waited: Duration) {
        if e != "busy" && self.answered.load(Ordering::SeqCst) {
            self.notes.lock().unwrap().push(format!("{} {} failed after {} ms: {}", via.name(), what, waited.as_millis(), e));
        }
    }
    pub fn preferred(&self) -> Option<Via> {
        *self.preferred.lock().unwrap()
    }
    pub fn forget(&self) {
        *self.preferred.lock().unwrap() = None;
    }
    pub fn request(
        self: &Arc<Self>,
        serial: &SerialHub,
        line: &str,
        timeout: Duration,
        fallback: bool,
        only: Option<Via>,
    ) -> Result<(String, Via), String> {
        let deadline = Instant::now() + timeout;
        let mut errors: Vec<String> = vec![];
        let console_left = || deadline.saturating_duration_since(Instant::now()) + Duration::from_secs(5);
        let nonce = nonce();
        let tagged = format!("{} {}", line.trim_end_matches(['\r', '\n']), B64.encode(format!("{}{nonce}", yamato_core::agent::NONCE_PREFIX).as_bytes()));
        if only == Some(Via::Console) {
            return match self.console_exec(serial, line, console_left()) {
                Ok(resp) => Ok((resp, Via::Console)),
                Err(e) => Err(format!("{}: {e}", Via::Console.name())),
            };
        }
        let mut order = match only {
            Some(v) => vec![v],
            None => vec![Via::Vport, Via::Tcp],
        };
        while let Some(via) = order.first().copied() {
            order.remove(0);
            if !self.available(via) {
                errors.push(format!("{}: not configured", via.name()));
                continue;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                errors.push("out of time".into());
                break;
            }
            let trusted = via == Via::Vport && self.preferred() == Some(via);
            if !trusted {
                let started = Instant::now();
                match self.probe(via, PROBE.min(left), &nonce) {
                    Ok(()) => {}
                    Err(e) => {
                        self.note(via, "probe", e.clone(), started.elapsed());
                        errors.push(format!("{}: {e}", via.name()));
                        continue;
                    }
                }
            }
            let started = Instant::now();
            let outcome = self.raw(via, &tagged, deadline.saturating_duration_since(Instant::now()), &nonce);
            match outcome {
                Ok(resp) => {
                    self.answered.store(true, Ordering::SeqCst);
                    *self.preferred.lock().unwrap() = Some(via);
                    return Ok((resp, via));
                }
                Err(e) => {
                    self.note(via, "wait", e.clone(), started.elapsed());
                    errors.push(format!("{}: {e}", via.name()));
                }
            }
        }
        *self.preferred.lock().unwrap() = None;
        if fallback {
            match self.console_exec(serial, line, console_left()) {
                Ok(resp) => return Ok((resp, Via::Console)),
                Err(e) => errors.push(format!("{}: {e}", Via::Console.name())),
            }
        }
        Err(if errors.is_empty() { "no usable lane".to_string() } else { errors.join("; ") })
    }
    fn probe(&self, via: Via, timeout: Duration, nonce: &str) -> Result<(), String> {
        let ping = Request::ping().with_nonce(nonce);
        let answered = |line: &str| response_nonce(line).map_or_else(|| is_ping_reply(line), |n| n == nonce);
        match via {
            Via::Vport => {
                let _guard = self.vport_lock.try_lock().map_err(|_| "busy".to_string())?;
                let mut s = UnixStream::connect(self.vport.as_ref().unwrap()).map_err(|e| format!("cannot connect: {e}"))?;
                s.timeouts(Duration::from_millis(250), timeout);
                s.write_all(ping.as_bytes()).and_then(|_| s.write_all(b"\n")).map_err(|e| format!("write failed: {e}"))?;
                read_until(&mut s, Instant::now() + timeout, answered)
            }
            Via::Tcp => {
                let addr = self.tcp.unwrap();
                let mut s = TcpStream::connect(addr).map_err(|e| format!("cannot connect to {addr}: {e}"))?;
                s.timeouts(Duration::from_millis(250), timeout);
                s.write_all(ping.as_bytes()).and_then(|_| s.write_all(b"\n")).map_err(|e| format!("write failed: {e}"))?;
                read_until(&mut s, Instant::now() + timeout, answered)
            }
            Via::Console => Err("the serial console is not a regular lane".into()),
        }
    }
    fn available(&self, via: Via) -> bool {
        match via {
            Via::Vport => self.vport.is_some(),
            Via::Tcp => self.tcp.is_some(),
            Via::Console => true,
        }
    }
    fn raw(&self, via: Via, line: &str, timeout: Duration, nonce: &str) -> Result<String, String> {
        match via {
            Via::Vport => {
                let _guard = self.vport_lock.try_lock().map_err(|_| "busy")?;
                let mut s = UnixStream::connect(self.vport.as_ref().unwrap()).map_err(|e| format!("cannot connect: {e}"))?;
                exchange(&mut s, line, nonce, timeout)
            }
            Via::Tcp => {
                let addr = self.tcp.unwrap();
                let mut s = TcpStream::connect(addr).map_err(|e| format!("cannot connect to {addr}: {e}"))?;
                exchange(&mut s, line, nonce, timeout)
            }
            Via::Console => Err("the serial console is not a regular lane".into()),
        }
    }
}
fn is_ping_reply(line: &str) -> bool {
    matches!(Response::decode(line), Ok(Response::Ok { ref data, .. }) if data.starts_with(b"yamato-agent/"))
}
fn answers_to(line: &str, nonce: &str) -> bool {
    response_nonce(line).is_none_or(|n| n == nonce)
}
fn read_until<S: Lane>(s: &mut S, deadline: Instant, done: impl Fn(&str) -> bool) -> Result<(), String> {
    loop {
        let line = read_line(s, deadline)?;
        if done(&line) {
            return Ok(());
        }
    }
}
fn exchange<S: Lane>(s: &mut S, line: &str, nonce: &str, timeout: Duration) -> Result<String, String> {
    s.timeouts(Duration::from_millis(250), timeout);
    s.write_all(line.as_bytes()).map_err(|e| format!("write failed: {e}"))?;
    s.write_all(b"\n").map_err(|e| format!("write failed: {e}"))?;
    let deadline = Instant::now() + timeout;
    loop {
        let line = read_line(s, deadline)?;
        if answers_to(&line, nonce) {
            return Ok(line);
        }
    }
}
fn read_line<S: Lane>(s: &mut S, deadline: Instant) -> Result<String, String> {
    let mut buf: Vec<u8> = vec![];
    let mut chunk = [0u8; 16384];
    loop {
        if Instant::now() >= deadline {
            return Err("no response in time".into());
        }
        match s.read(&mut chunk) {
            Ok(0) => return Err("peer closed".into()),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(i) = buf.iter().position(|&b| b == b'\n') {
                    return Ok(String::from_utf8_lossy(&buf[..i]).into_owned());
                }
                if buf.len() > yamato_core::agent::MAX_LINE {
                    return Err("response exceeds the line limit".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => return Err(format!("read failed: {e}")),
        }
    }
}
fn nonce() -> String {
    let n = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0) as u64;
    let mix = n.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ((std::process::id() as u64) << 32);
    format!("{:08x}", (mix >> 16) as u32)
}
trait Lane: Read + Write {
    fn timeouts(&mut self, read: Duration, write: Duration);
}
impl Lane for UnixStream {
    fn timeouts(&mut self, read: Duration, write: Duration) {
        let _ = self.set_read_timeout(Some(read));
        let _ = self.set_write_timeout(Some(write));
    }
}
impl Lane for TcpStream {
    fn timeouts(&mut self, read: Duration, write: Duration) {
        let _ = self.set_read_timeout(Some(read));
        let _ = self.set_write_timeout(Some(write));
    }
}
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
impl AgentLink {
    fn console_exec(&self, serial: &SerialHub, line: &str, timeout: Duration) -> Result<String, String> {
        let mut req = Request::decode(line).map_err(|e| e.to_string())?;
        if req.op == "PING" {
            req = Request::run("echo yamato-agent/1 (via console)", "", &[], 5_000);
        }
        if req.op != "RUN" {
            return Err("this operation cannot use the serial console".into());
        }
        let guard = self.console_lock.lock().unwrap();
        let started = Instant::now();
        let arg = |i: usize| String::from_utf8_lossy(req.args.get(i).map(Vec::as_slice).unwrap_or(&[])).into_owned();
        let Ok(timeout_ms) = arg(0).parse::<u64>() else {
            return Err("the first RUN argument is not a timeout".into());
        };
        let mut script = String::new();
        let cwd = arg(2);
        if !cwd.is_empty() {
            script.push_str(&format!("cd {} || exit 127\n", sh_quote(&cwd)));
        }
        for kv in arg(3).lines().filter(|l| !l.is_empty()) {
            if let Some((k, v)) = kv.split_once('=') {
                if !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    script.push_str(&format!("export {}={}\n", k, sh_quote(v)));
                }
            }
        }
        script.push_str(&arg(1));
        script.push('\n');
        let nonce = nonce();
        let tmp = format!("/yamato/tmp/.fb-{nonce}");
        let encoded = B64.encode(script.as_bytes());
        let mut lines: Vec<String> = vec![format!("echo -n > {tmp}.b64")];
        for piece in encoded.as_bytes().chunks(96) {
            lines.push(format!("echo -n {} >> {tmp}.b64", std::str::from_utf8(piece).unwrap_or("")));
        }
        if lines.len() + 2 > CONSOLE_MAX_LINES {
            return Err("command too long for the serial console".into());
        }
        lines.push(format!("base64 -d {tmp}.b64 > {tmp}.sh"));
        lines.push(format!(
            "timeout -s KILL {} /yamato/bin/sh {tmp}.sh > {tmp}.out 2>&1; echo \"YA-\"\"{nonce}-RC:$?\"; \
             base64 {tmp}.out; echo \"YA-\"\"{nonce}-END\"; rm -f {tmp}.*",
            timeout_ms.div_ceil(1000) + 2
        ));
        let (tap, rx) = serial.add_tap();
        let text = lines.join("\n");
        let result = match serial.write(format!("\n{text}\n").as_bytes()) {
            Err(e) => Err(format!("serial write failed: {e}")),
            Ok(()) => wait_markers(&rx, &nonce, timeout, started),
        };
        if result.is_err() {
            let _ = serial.write(b"\x03");
        }
        serial.remove_tap(tap);
        drop(guard);
        result
    }
}
fn wait_markers(rx: &Receiver<Box<[u8]>>, nonce: &str, timeout: Duration, started: Instant) -> Result<String, String> {
    let start = format!("YA-{nonce}-RC:").into_bytes();
    let end = format!("YA-{nonce}-END").into_bytes();
    let deadline = Instant::now() + timeout;
    let mut buf: Vec<u8> = vec![];
    loop {
        if let Some(i) = find(&buf, &start) {
            let mut j = i + start.len();
            let mut rc = String::new();
            while j < buf.len() && buf[j].is_ascii_digit() {
                rc.push(buf[j] as char);
                j += 1;
            }
            if !rc.is_empty() {
                if let Some(k) = find(&buf[j..], &end) {
                    let text: String = buf[j..j + k].iter().filter(|b| b.is_ascii_alphanumeric() || **b == b'+' || **b == b'/' || **b == b'=').map(|b| *b as char).collect();
                    let data = B64.decode(text).unwrap_or_default();
                    let timed_out = u8::from(rc == "137" || rc == "143");
                    return Ok(Response::Ok {
                        data,
                        meta: format!("rc={rc} timed_out={timed_out} duration_ms={} signal= via=console", started.elapsed().as_millis()),
                    }
                    .encode());
                }
            }
        }
        if Instant::now() >= deadline {
            return Err("no answer on the serial console (the shell above may be busy)".into());
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(chunk) => {
                if buf.len() + chunk.len() > (8 << 20) {
                    return Err("output too large for the serial console".into());
                }
                buf.extend_from_slice(&chunk);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Err("serial disconnected".into()),
        }
    }
}
