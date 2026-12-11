use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use serde_json::{json, Value};
use yamato_core::agent::{Request, Response};
use yamato_core::qemu::{HostFwd, MachineSpec};
use crate::agentlink::{AgentLink, Via};
use crate::qmp::Monitor;
use crate::serial::{find, SerialHub};
pub const AGENT_GUEST_PORT: u16 = 31350;
const MAX_REQUEST: usize = 160 << 20;
const NAME_MAX: usize = 64;
static STOP: AtomicBool = AtomicBool::new(false);
static T0: OnceLock<Instant> = OnceLock::new();
extern "C" fn on_signal(_sig: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}
fn say(msg: &str) {
    let secs = T0.get_or_init(Instant::now).elapsed().as_secs();
    eprintln!("[yamato-emu {secs:>5}s] {msg}");
}
struct Supervisor {
    spec: MachineSpec,
    argv: Vec<String>,
    state_dir: PathBuf,
    qemu_pid: AtomicI32,
    started_at: u64,
    serial: Arc<SerialHub>,
    monitor: Monitor,
    agent: Arc<AgentLink>,
    hostfwd: Mutex<Vec<HostFwd>>,
    exit_code: Mutex<Option<i32>>,
    lane_notes: Mutex<(Option<Instant>, Vec<String>)>,
}
fn host_picture(qemu_pid: i32) -> String {
    let mut parts = vec![];
    if let Ok(load) = std::fs::read_to_string("/proc/loadavg") {
        let f: Vec<&str> = load.split_whitespace().collect();
        if f.len() >= 4 {
            parts.push(format!("host load {}, running {}", f[0], f[3]));
        }
    }
    for (file, name) in [("/proc/pressure/cpu", "CPU"), ("/proc/pressure/memory", "memory"), ("/proc/pressure/io", "I/O")] {
        let avg10 = std::fs::read_to_string(file).ok().and_then(|t| {
            t.lines()
                .next()
                .and_then(|l| l.split_whitespace().find(|w| w.starts_with("avg10=")))
                .map(str::to_owned)
        });
        if let Some(avg10) = avg10 {
            parts.push(format!("{name} pressure {avg10}"));
        }
    }
    let ticks = || -> Option<u64> {
        let text = std::fs::read_to_string(format!("/proc/{qemu_pid}/stat")).ok()?;
        let f: Vec<&str> = text.rsplit(')').next()?.split_whitespace().collect();
        Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
    };
    if let Some(a) = ticks() {
        std::thread::sleep(Duration::from_millis(500));
        if let Some(b) = ticks() {
            parts.push(format!("QEMU used {:.0}% of one core in the last half second", (b.saturating_sub(a) as f64) * 2.0));
        }
    }
    parts.join(", ")
}
pub fn run(spec_path: &str) -> i32 {
    T0.get_or_init(Instant::now);
    let raw = match std::fs::read_to_string(spec_path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[yamato-emu] cannot read {spec_path}: {e}");
            return 2;
        }
    };
    let spec: MachineSpec = match serde_json::from_str(&raw) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[yamato-emu] {spec_path} is not a valid MachineSpec: {e}");
            return 2;
        }
    };
    let argv = match yamato_core::qemu::build_command(&spec) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[yamato-emu] {e}");
            return 2;
        }
    };
    let state_dir = Path::new(&spec.serial_socket).parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let ctl_path = state_dir.join("ctl.sock");
    let console_path = state_dir.join("console.sock");
    let mut stale = vec![
        PathBuf::from(&spec.serial_socket),
        PathBuf::from(&spec.qmp_socket),
        ctl_path.clone(),
        console_path.clone(),
    ];
    if let Some(a) = &spec.agent_socket {
        stale.push(PathBuf::from(a));
    }
    for p in &stale {
        let _ = std::fs::remove_file(p);
    }
    let serial_log = spec.serial_log.as_ref().and_then(|p| {
        let _ = std::fs::rename(p, format!("{p}.1"));
        match File::create(p) {
            Ok(f) => Some(f),
            Err(e) => {
                eprintln!("[yamato-emu] cannot create the serial log {p}: {e}");
                None
            }
        }
    });
    let qemu_log_path = state_dir.join("qemu.log");
    let out = match File::create(&qemu_log_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[yamato-emu] cannot create {}: {e}", qemu_log_path.display());
            return 2;
        }
    };
    let err = match out.try_clone() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[yamato-emu] {}: {e}", qemu_log_path.display());
            return 2;
        }
    };
    let mut child = match Command::new(&argv[0]).args(&argv[1..]).stdin(Stdio::null()).stdout(out).stderr(err).spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[yamato-emu] cannot start {}: {e}", argv[0]);
            return 2;
        }
    };
    let qemu_pid = child.id() as i32;
    say(&format!("QEMU started (pid {qemu_pid}): {}", argv.join(" ")));
    let serial_stream = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                eprintln!("[yamato-emu] QEMU exited on its own: {status}, its output is in {}", qemu_log_path.display());
                print_tail(&qemu_log_path, 4000);
                return status.code().unwrap_or(1);
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("[yamato-emu] no QEMU status in time: {e}");
                return 2;
            }
        }
        match UnixStream::connect(&spec.serial_socket) {
            Ok(s) => break s,
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    let serial = SerialHub::spawn(serial_stream, serial_log);
    let monitor = Monitor::new(Path::new(&spec.qmp_socket));
    let deadline = Instant::now() + Duration::from_secs(15);
    while monitor.connect().is_err() {
        if Instant::now() > deadline {
            say("QMP never connected: port forwarding and snapshots are unavailable");
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let tcp = spec
        .hostfwd
        .iter()
        .find(|h| h.proto == "tcp" && h.guest_port == AGENT_GUEST_PORT)
        .map(|h| SocketAddr::from(([127, 0, 0, 1], h.host_port)));
    let agent = AgentLink::new(spec.agent_socket.clone().map(PathBuf::from), tcp);
    let _ = std::fs::write(state_dir.join("emu.pid"), format!("{}\n", std::process::id()));
    let sup = Arc::new(Supervisor {
        argv: argv.clone(),
        state_dir: state_dir.clone(),
        qemu_pid: AtomicI32::new(qemu_pid),
        started_at: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        serial,
        monitor,
        agent,
        hostfwd: Mutex::new(spec.hostfwd.clone()),
        exit_code: Mutex::new(None),
        lane_notes: Mutex::new((None, vec![])),
        spec,
    });
    {
        let sup = Arc::clone(&sup);
        std::thread::Builder::new().name("qemu".into()).spawn(move || wait_qemu(sup, child)).expect("spawn qemu waiter");
    }
    let console_listener = match UnixListener::bind(&console_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[yamato-emu] cannot listen on {}: {e}", console_path.display());
            sup.stop();
            return 2;
        }
    };
    {
        let sup = Arc::clone(&sup);
        std::thread::Builder::new().name("console".into()).spawn(move || serve_console(sup, console_listener)).expect("spawn console");
    }
    let ctl_listener = match UnixListener::bind(&ctl_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[yamato-emu] cannot listen on {}: {e}", ctl_path.display());
            sup.stop();
            return 2;
        }
    };
    if ctl_listener.set_nonblocking(true).is_err() {
        eprintln!("[yamato-emu] cannot set the control socket to non-blocking");
        sup.stop();
        return 2;
    }
    say("ready");
    let mut incoming = libc::pollfd {
        fd: ctl_listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        if STOP.swap(false, Ordering::SeqCst) {
            sup.stop();
        }
        if unsafe { libc::poll(&mut incoming, 1, 500) } <= 0 {
            continue;
        }
        match ctl_listener.accept() {
            Ok((stream, _)) => {
                let sup = Arc::clone(&sup);
                let _ = std::thread::Builder::new().name("ctl".into()).spawn(move || serve_ctl(sup, stream));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}
fn print_tail(path: &Path, max: usize) {
    let Ok(text) = std::fs::read(path) else { return };
    let start = text.len().saturating_sub(max);
    eprintln!("--- end of {} ---\n{}", path.display(), String::from_utf8_lossy(&text[start..]));
}
fn wait_qemu(sup: Arc<Supervisor>, mut child: Child) -> ! {
    let status = child.wait();
    let code = match status {
        Ok(s) => s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0)),
        Err(_) => 1,
    };
    *sup.exit_code.lock().unwrap() = Some(code);
    sup.serial.mark_closed();
    say(&format!("QEMU exited (code {code})"));
    for name in ["qemu.pid", "emu.pid", "ctl.sock", "console.sock"] {
        let _ = std::fs::remove_file(sup.state_dir.join(name));
    }
    std::thread::sleep(Duration::from_millis(200));
    std::process::exit(code & 0xff);
}
fn serve_console(sup: Arc<Supervisor>, listener: UnixListener) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let sup = Arc::clone(&sup);
        let _ = std::thread::Builder::new().name("console-client".into()).spawn(move || console_client(sup, stream));
    }
}
fn console_client(sup: Arc<Supervisor>, stream: UnixStream) {
    const REPLAY: usize = 32 * 1024;
    let mut out = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let (id, rx, history) = sup.serial.add_client(REPLAY);
    let open = sup.serial.is_open();
    let broken = |r: io::Result<()>| r.is_err();
    if broken(out.write_all(&history).and_then(|_| out.flush())) {
        sup.serial.remove_client(id);
        return;
    }
    if !open {
        let _ = out.write_all("\r\n[yamato-emu] QEMU exited, console closed\r\n".as_bytes());
        let _ = out.flush();
        return;
    }
    let closer = match out.try_clone() {
        Ok(s) => s,
        Err(_) => {
            sup.serial.remove_client(id);
            return;
        }
    };
    let writer = std::thread::spawn(move || {
        loop {
            match rx.recv() {
                Ok(chunk) => {
                    if broken(out.write_all(&chunk).and_then(|_| out.flush())) {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = closer.shutdown(Shutdown::Both);
    });
    let mut stream = stream;
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if sup.serial.write(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    sup.serial.remove_client(id);
    let _ = stream.shutdown(Shutdown::Both);
    let _ = writer.join();
}
fn serve_ctl(sup: Arc<Supervisor>, stream: UnixStream) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut stream = stream;
    let mut line = String::new();
    loop {
        line.clear();
        let n = match reader.read_line(&mut line) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 || n > MAX_REQUEST {
            break;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(req) => sup.handle(&req),
            Err(e) => json!({ "id": Value::Null, "ok": false, "error": format!("request is not valid JSON: {e}") }),
        };
        let mut text = reply.to_string();
        text.push('\n');
        if stream.write_all(text.as_bytes()).and_then(|_| stream.flush()).is_err() {
            break;
        }
    }
}
fn get_str<'a>(req: &'a Value, key: &str) -> Result<&'a str, String> {
    req.get(key).and_then(Value::as_str).ok_or_else(|| format!("missing {key}"))
}
fn get_u64(req: &Value, key: &str) -> Result<u64, String> {
    req.get(key).and_then(Value::as_u64).ok_or_else(|| format!("{key} must be a non-negative integer"))
}
fn valid_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= NAME_MAX
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(format!("names may use letters, digit, dot, underscore and dash, up to {NAME_MAX} characters"))
    }
}
fn yakick_verdict(resp: &str) -> Result<(), String> {
    match Response::decode(resp) {
        Ok(r @ Response::Ok { .. }) if r.meta_map().get("rc").map(String::as_str) == Some("0") => Ok(()),
        Ok(Response::Ok { meta, .. }) => Err(format!("yakick failed in the guest ({meta})")),
        Ok(Response::Err { code, message }) => Err(format!(
            "cannot run yakick in the guest ({code} {message}); the guest toolbox is old: yamato stop, then run again"
        )),
        Err(e) => Err(format!("cannot parse the yaagent answer: {e}")),
    }
}
fn port_free(proto: &str, port: u16) -> Result<(), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let taken = if proto == "udp" { UdpSocket::bind(addr).is_err() } else { TcpListener::bind(addr).is_err() };
    if taken {
        return Err(format!("host port {proto}/{port} is already in use"));
    }
    Ok(())
}
fn sync_hostfwd(monitor: &Monitor, rules: &mut Vec<HostFwd>) -> Result<(), String> {
    *rules = yamato_core::qemu::parse_usernet(&monitor.hmp("info usernet", Duration::from_secs(10))?);
    Ok(())
}
fn same_rule(a: &HostFwd, b: &HostFwd) -> bool {
    a.proto == b.proto && a.host_port == b.host_port && a.guest_port == b.guest_port && a.describe() == b.describe()
}
impl Supervisor {
    fn stop(self: &Arc<Self>) {
        let pid = self.qemu_pid.load(Ordering::SeqCst);
        if pid <= 0 || self.exit_code.lock().unwrap().is_some() {
            return;
        }
        say(&format!("stopping QEMU (pid {pid})"));
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        let sup = Arc::clone(self);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(3));
            if sup.exit_code.lock().unwrap().is_none() {
                say("QEMU ignored SIGTERM, killing it");
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
        });
    }
    fn handle(self: &Arc<Self>, req: &Value) -> Value {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let op = req.get("op").and_then(Value::as_str).unwrap_or("");
        let result = match op {
            "status" => Ok(self.status()),
            "agent" => self.op_agent(req),
            "serial" => self.op_serial(req),
            "serial_wait" => self.op_serial_wait(req),
            "serial_send" => self.op_serial_send(req),
            "hmp" => get_str(req, "cmd")
                .and_then(|cmd| self.monitor.hmp(cmd, Duration::from_secs(30)))
                .map(|output| json!({ "output": output })),
            "qmp" => get_str(req, "cmd")
                .and_then(|cmd| self.monitor.execute(cmd, req.get("args").cloned().unwrap_or(Value::Null), Duration::from_secs(30)))
                .map(|result| json!({ "result": result })),
            "hostfwd_add" => self.op_hostfwd_add(req),
            "hostfwd_remove" => self.op_hostfwd_remove(req),
            "snapshot_save" => self.op_snapshot_save(req),
            "snapshot_load" => self.op_snapshot_load(req),
            "snapshot_del" => self.op_snapshot_del(req),
            "snapshot_list" => self.monitor.hmp("info snapshots", Duration::from_secs(30)).map(|snapshots| json!({ "snapshots": snapshots })),
            "reset" => self.monitor.execute("system_reset", Value::Null, Duration::from_secs(10)).map(|_| json!({})),
            "stop" => {
                self.stop();
                Ok(json!({ "stopping": true }))
            }
            other => Err(format!("unknown operation: {other}")),
        };
        match result {
            Ok(result) => json!({ "id": id, "ok": true, "result": result }),
            Err(error) => json!({ "id": id, "ok": false, "error": error }),
        }
    }
    fn status(&self) -> Value {
        let (_, total) = self.serial.tail(0);
        json!({
            "running": self.exit_code.lock().unwrap().is_none(),
            "exit_code": *self.exit_code.lock().unwrap(),
            "qemu_pid": self.qemu_pid.load(Ordering::SeqCst),
            "started_at": self.started_at,
            "uptime_secs": T0.get().map(|t| t.elapsed().as_secs()).unwrap_or(0),
            "arch": self.spec.arch,
            "serial_bytes": total,
            "serial_open": self.serial.is_open(),
            "agent_via": self.agent.preferred().map(Via::name),
            "qmp": self.monitor.is_connected(),
            "hostfwd": self.hostfwd.lock().unwrap().iter().map(|h| json!({
                "proto": h.proto, "host_port": h.host_port, "guest_port": h.guest_port,
                "guest_addr": h.guest_addr, "rule": h.describe(),
            })).collect::<Vec<_>>(),
            "cmdline": self.argv,
        })
    }
    fn op_agent(&self, req: &Value) -> Result<Value, String> {
        let line = get_str(req, "line")?;
        if line.contains(['\n', '\r']) {
            return Err("line must not contain a newline".into());
        }
        let timeout_ms = get_u64(req, "timeout_ms").unwrap_or(30_000).min(86_400_000);
        let fallback = req.get("fallback").and_then(Value::as_bool).unwrap_or(true);
        let only = match req.get("via").and_then(Value::as_str) {
            None | Some("auto") => None,
            Some("virtio-serial") => Some(Via::Vport),
            Some("tcp") => Some(Via::Tcp),
            Some("console") => Some(Via::Console),
            Some(other) => return Err(format!("via must be auto / virtio-serial / tcp / console, not {other}")),
        };
        let outcome = self.agent.request(&self.serial, line, Duration::from_millis(timeout_ms), fallback, only);
        self.report_lane_trouble();
        let (resp, via) = outcome?;
        Ok(json!({ "line": resp, "via": via.name() }))
    }
    fn report_lane_trouble(&self) {
        let mut pending = self.lane_notes.lock().unwrap();
        pending.1.extend(self.agent.take_notes());
        if pending.1.is_empty() || pending.0.is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
            return;
        }
        pending.0 = Some(Instant::now());
        let mut counts: Vec<(String, usize)> = vec![];
        for note in std::mem::take(&mut pending.1) {
            match counts.iter_mut().find(|(seen, _)| *seen == note) {
                Some((_, n)) => *n += 1,
                None => counts.push((note, 1)),
            }
        }
        let total: usize = counts.iter().map(|(_, n)| n).sum();
        let said: Vec<String> = counts.iter().map(|(note, n)| format!("{note} ×{n}")).collect();
        say(&format!(
            "agent requests failed {total} times: {} | {}",
            said.join("; "),
            host_picture(self.qemu_pid.load(Ordering::SeqCst))
        ));
    }
    fn op_serial(&self, req: &Value) -> Result<Value, String> {
        let tail = get_u64(req, "tail").unwrap_or(65536).min(4 << 20) as usize;
        let (data, total) = self.serial.tail(tail);
        Ok(json!({ "data": String::from_utf8_lossy(&data), "total": total, "open": self.serial.is_open() }))
    }
    fn op_serial_wait(&self, req: &Value) -> Result<Value, String> {
        let pattern = get_str(req, "pattern")?.as_bytes().to_vec();
        let deadline = Instant::now() + Duration::from_millis(get_u64(req, "timeout_ms").unwrap_or(30_000).min(3_600_000));
        let (tap, rx) = self.serial.add_tap();
        let mut buf = self.serial.find_in_history(&pattern).unwrap_or_default();
        let mut found = !buf.is_empty();
        while !found && Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(chunk) => {
                    buf.extend_from_slice(&chunk);
                    if find(&buf, &pattern).is_some() {
                        found = true;
                    } else if buf.len() > (1 << 20) {
                        let keep = 65536;
                        buf.drain(..buf.len() - keep);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        self.serial.remove_tap(tap);
        Ok(json!({ "found": found, "open": self.serial.is_open() }))
    }
    fn op_serial_send(&self, req: &Value) -> Result<Value, String> {
        let data = match (req.get("data").and_then(Value::as_str), req.get("data_b64").and_then(Value::as_str)) {
            (Some(s), _) => s.as_bytes().to_vec(),
            (None, Some(b)) => {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD.decode(b).map_err(|e| format!("invalid data_b64: {e}"))?
            }
            (None, None) => return Err("data or data_b64 is missing".into()),
        };
        self.serial.write(&data).map_err(|e| format!("serial write failed: {e}"))?;
        Ok(json!({ "bytes": data.len() }))
    }
    fn op_hostfwd_add(&self, req: &Value) -> Result<Value, String> {
        let proto = match req.get("proto").and_then(Value::as_str) {
            None => "tcp",
            Some(p) if p == "tcp" || p == "udp" => p,
            Some(p) => return Err(format!("proto must be tcp or udp, not {p}")),
        };
        let host_port = get_u64(req, "host_port")? as u16;
        let guest_port = get_u64(req, "guest_port")? as u16;
        let guest_addr = req.get("guest_addr").and_then(Value::as_str).map(str::to_string);
        let rule = HostFwd { proto: proto.into(), host_port, guest_port, guest_addr };
        let mut rules = self.hostfwd.lock().unwrap();
        if rules.iter().any(|h| h.proto == rule.proto && h.host_port == rule.host_port) {
            return Err(format!("{}:{} is already forwarded", rule.proto, rule.host_port));
        }
        port_free(&rule.proto, rule.host_port)?;
        let out = self.monitor.hmp(&rule.hmp_add(), Duration::from_secs(10))?;
        if !out.trim().is_empty() {
            return Err(format!("QEMU did not add the forward: {}", out.trim()));
        }
        sync_hostfwd(&self.monitor, &mut rules)?;
        if !rules.iter().any(|h| same_rule(h, &rule)) {
            return Err(format!("QEMU does not list the forward: {}", rule.describe()));
        }
        say(&format!("port forward added: {}", rule.describe()));
        Ok(json!({ "rule": rule.describe() }))
    }
    fn op_hostfwd_remove(&self, req: &Value) -> Result<Value, String> {
        let proto = match req.get("proto").and_then(Value::as_str) {
            None => "tcp",
            Some(p) if p == "tcp" || p == "udp" => p,
            Some(p) => return Err(format!("proto must be tcp or udp, not {p}")),
        };
        let host_port = get_u64(req, "host_port")? as u16;
        let cmd = HostFwd { proto: proto.into(), host_port, guest_port: 1, guest_addr: None }.hmp_remove();
        let mut rules = self.hostfwd.lock().unwrap();
        let said = match self.monitor.hmp(&cmd, Duration::from_secs(10)) {
            Ok(out) => out.trim().to_string(),
            Err(e) => e,
        };
        sync_hostfwd(&self.monitor, &mut rules)?;
        if rules.iter().any(|h| h.proto == proto && h.host_port == host_port) {
            return Err(format!("QEMU did not remove the forward: {said}"));
        }
        say(&format!("port forward removed: {proto} 127.0.0.1:{host_port}"));
        Ok(json!({}))
    }
    fn op_snapshot_save(&self, req: &Value) -> Result<Value, String> {
        let name = get_str(req, "name")?;
        valid_name(name)?;
        self.monitor.hmp(&format!("savevm {name}"), Duration::from_secs(300))?;
        let snapshots = self.monitor.hmp("info snapshots", Duration::from_secs(30))?;
        if !snapshots.contains(name) {
            return Err(format!("{name} is missing from info snapshots after saving: {}", snapshots.trim()));
        }
        say(&format!("snapshot saved: {name}"));
        Ok(json!({ "name": name, "snapshots": snapshots }))
    }
    fn op_snapshot_load(&self, req: &Value) -> Result<Value, String> {
        let name = get_str(req, "name")?;
        valid_name(name)?;
        self.agent.forget();
        let result = self.monitor.hmp(&format!("loadvm {name}"), Duration::from_secs(300));
        let status = self.monitor.hmp("info status", Duration::from_secs(30)).unwrap_or_default();
        if status.contains("paused") {
            let _ = self.monitor.hmp("cont", Duration::from_secs(30));
        }
        result?;
        let started = Instant::now();
        let revived = self.revive_clock();
        say(&format!("snapshot restored {name}: timers {}", match &revived {
            Ok(via) => format!("revived via {via} in {} ms", started.elapsed().as_millis()),
            Err(w) => format!("not revived: {w}"),
        }));
        Ok(match revived {
            Err(w) => json!({ "name": name, "warning": w }),
            Ok(_) => json!({ "name": name }),
        })
    }
    fn revive_clock(&self) -> Result<&'static str, String> {
        let line = Request::run("/yamato/bin/yakick", "/", &[], 20_000).encode();
        for (via, budget) in [(Via::Tcp, Duration::from_secs(3)), (Via::Console, Duration::from_secs(1))] {
            if let Ok((resp, used)) = self.agent.request(&self.serial, &line, budget, false, Some(via)) {
                return yakick_verdict(&resp).map(|_| used.name());
            }
        }
        let (resp, via) = self.agent.request(&self.serial, &line, Duration::from_secs(30), false, None)?;
        yakick_verdict(&resp).map(|_| via.name())
    }
    fn op_snapshot_del(&self, req: &Value) -> Result<Value, String> {
        let name = get_str(req, "name")?;
        valid_name(name)?;
        self.monitor.hmp(&format!("delvm {name}"), Duration::from_secs(300))?;
        let snapshots = self.monitor.hmp("info snapshots", Duration::from_secs(30))?;
        if snapshots.contains(name) {
            return Err(format!("QEMU did not delete the snapshot {name}: {}", snapshots.trim()));
        }
        say(&format!("snapshot deleted: {name}"));
        Ok(json!({ "name": name }))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    fn reply(r: Response, nonce: &str) -> String {
        let tag = base64::engine::general_purpose::STANDARD.encode(format!("{}{nonce}", yamato_core::agent::NONCE_PREFIX));
        format!("{} {tag}\n", r.encode())
    }
    #[test]
    fn the_host_picture_separates_a_starved_qemu_from_a_busy_one() {
        let gone = host_picture(i32::MAX);
        assert!(gone.starts_with("host load"), "{gone}");
        assert!(!gone.contains("QEMU"), "{gone}");
        let me = host_picture(std::process::id() as i32);
        assert!(me.contains("QEMU used"), "{me}");
    }
    #[test]
    fn a_zero_exit_means_the_timer_came_back() {
        let ok = Response::Ok { data: vec![], meta: "rc=0 timed_out=0 duration_ms=5 signal=".into() };
        assert_eq!(yakick_verdict(&reply(ok, "0a1b2c3d")), Ok(()));
    }
    #[test]
    fn anything_else_is_reported_with_its_reason() {
        let failed = Response::Ok { data: vec![], meta: "rc=127 timed_out=0 duration_ms=3 signal=".into() };
        assert!(yakick_verdict(&reply(failed, "0a1b2c3d")).unwrap_err().contains("rc=127"));
        let err = Response::Err { code: 400, message: "bad base64".into() };
        assert!(yakick_verdict(&reply(err, "0a1b2c3d")).unwrap_err().contains("yamato stop"));
        assert!(yakick_verdict("garbage").unwrap_err().contains("cannot parse"));
    }
    #[test]
    fn snapshot_names_are_checked_before_they_reach_the_monitor() {
        assert_eq!(valid_name("clean-1.2_x"), Ok(()));
        for bad in ["", "a b", "x;reboot", &"n".repeat(NAME_MAX + 1)] {
            assert!(valid_name(bad).is_err(), "{bad:?}");
        }
    }
}
