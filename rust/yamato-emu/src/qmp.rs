use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;
use serde_json::{json, Value};
enum Failure {
    Io(io::Error),
    Qemu(String),
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Io(e) => write!(f, "{e}"),
            Failure::Qemu(msg) => write!(f, "{msg}"),
        }
    }
}
impl From<Failure> for String {
    fn from(f: Failure) -> Self {
        f.to_string()
    }
}
pub struct Monitor {
    path: PathBuf,
    sock: Mutex<Option<(UnixStream, BufReader<UnixStream>)>>,
}
impl Monitor {
    pub fn new(path: &Path) -> Self {
        Self { path: path.to_path_buf(), sock: Mutex::new(None) }
    }
    pub fn connect(&self) -> Result<(), String> {
        let mut guard = self.sock.lock().unwrap();
        if guard.is_some() {
            return Ok(());
        }
        let sock = UnixStream::connect(&self.path).map_err(|e| format!("cannot connect to QMP {}: {e}", self.path.display()))?;
        let reader = sock.try_clone().map_err(|e| e.to_string())?;
        let mut conn = (sock, BufReader::new(reader));
        set_timeouts(&mut conn.0, Duration::from_secs(10))?;
        read_json(&mut conn)?;
        send(&mut conn, "qmp_capabilities", &Value::Null, Duration::from_secs(10))?;
        *guard = Some(conn);
        Ok(())
    }
    pub fn is_connected(&self) -> bool {
        self.sock.lock().unwrap().is_some()
    }
    pub fn execute(&self, cmd: &str, args: Value, timeout: Duration) -> Result<Value, String> {
        self.connect()?;
        let mut guard = self.sock.lock().unwrap();
        let conn = match guard.as_mut() {
            Some(c) => c,
            None => return Err("QMP is not connected".into()),
        };
        match send(conn, cmd, &args, timeout) {
            Ok(v) => Ok(v),
            Err(Failure::Io(e)) => {
                *guard = None;
                Err(format!("QMP error: {e}"))
            }
            Err(Failure::Qemu(msg)) => Err(format!("QEMU rejected {cmd}: {msg}")),
        }
    }
    pub fn hmp(&self, cmd: &str, timeout: Duration) -> Result<String, String> {
        let v = self.execute("human-monitor-command", json!({ "command-line": cmd }), timeout)?;
        let text = v.as_str().ok_or_else(|| "human-monitor-command returned no text".to_string())?;
        match text.lines().map(str::trim_start).find(|l| l.starts_with("Error:")) {
            Some(err) => Err(format!("QEMU: {}", err.trim_start_matches("Error:").trim())),
            None => Ok(text.to_string()),
        }
    }
}
fn set_timeouts(sock: &UnixStream, timeout: Duration) -> Result<(), Failure> {
    sock.set_read_timeout(Some(timeout)).map_err(Failure::Io)?;
    sock.set_write_timeout(Some(timeout)).map_err(Failure::Io)?;
    Ok(())
}
fn read_json(conn: &mut (UnixStream, BufReader<UnixStream>)) -> Result<Value, Failure> {
    let mut line = String::new();
    let n = conn.1.read_line(&mut line).map_err(Failure::Io)?;
    if n == 0 {
        return Err(Failure::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "QMP connection closed")));
    }
    line.trim_end_matches(['\r', '\n']).parse().map_err(|_| Failure::Io(io::Error::new(io::ErrorKind::InvalidData, "QMP did not return JSON")))
}
fn send(conn: &mut (UnixStream, BufReader<UnixStream>), cmd: &str, args: &Value, timeout: Duration) -> Result<Value, Failure> {
    set_timeouts(&conn.0, timeout)?;
    let payload = if args.is_null() {
        json!({ "execute": cmd })
    } else {
        json!({ "execute": cmd, "arguments": args })
    };
    conn.0.write_all(payload.to_string().as_bytes()).map_err(Failure::Io)?;
    conn.0.write_all(b"\n").map_err(Failure::Io)?;
    conn.0.flush().map_err(Failure::Io)?;
    loop {
        let v = read_json(conn)?;
        if let Some(err) = v.get("error") {
            return Err(Failure::Qemu(err.to_string()));
        }
        if let Some(ret) = v.get("return") {
            let _ = set_timeouts(&conn.0, Duration::from_secs(10));
            return Ok(ret.clone());
        }
    }
}
