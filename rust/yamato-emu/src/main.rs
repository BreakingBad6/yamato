mod agentlink;
mod console;
mod qmp;
mod serial;
mod supervisor;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;
fn usage() -> i32 {
    eprintln!(
        "usage:
  yamato-emu run --spec <spec.json>
  yamato-emu console [--sock <console.sock>] [--escape 0x1d] [--no-raw]
  yamato-emu ctl --sock <ctl.sock> '<json request>'
  yamato-emu --version"
    );
    2
}
fn die(msg: impl std::fmt::Display) -> i32 {
    eprintln!("yamato-emu: {msg}");
    1
}
fn spec_arg(args: &[String]) -> Option<&str> {
    match args {
        [flag, path] if flag == "--spec" => Some(path.as_str()),
        [path] if !path.starts_with('-') => Some(path.as_str()),
        _ => None,
    }
}
fn parse_byte(s: &str) -> io::Result<u8> {
    let s = s.trim();
    let n = if let Some(h) = s.strip_prefix("0x") {
        u8::from_str_radix(h, 16)
    } else {
        s.parse::<u8>()
    };
    n.map_err(|_| invalid(format!("bad escape key: {s} (e.g. 0x1d)")))
}
fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}
fn console_cmd(args: &[String]) -> io::Result<()> {
    let mut sock: Option<&str> = None;
    let mut escape = console::DEFAULT_ESCAPE;
    let mut raw = true;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sock" if i + 1 < args.len() => {
                sock = Some(&args[i + 1]);
                i += 2;
            }
            "--escape" if i + 1 < args.len() => {
                escape = parse_byte(&args[i + 1])?;
                i += 2;
            }
            "--no-raw" => {
                raw = false;
                i += 1;
            }
            other => return Err(invalid(format!("unknown argument: {other}"))),
        }
    }
    let sock = sock.ok_or_else(|| invalid("--sock is missing"))?;
    if raw {
        eprintln!("attached to the console, Ctrl-] to leave");
    }
    console::attach(Path::new(sock), escape, raw)
}
fn ctl_cmd(args: &[String]) -> io::Result<i32> {
    let mut sock: Option<&str> = None;
    let mut body: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sock" if i + 1 < args.len() => {
                sock = Some(&args[i + 1]);
                i += 2;
            }
            other => {
                body = Some(other);
                i += 1;
            }
        }
    }
    let sock = sock.ok_or_else(|| invalid("--sock is missing"))?;
    let body = body.ok_or_else(|| invalid("a request (one JSON object) is missing"))?;
    let mut stream = UnixStream::connect(sock).map_err(|e| invalid(format!("cannot connect to {sock}: {e} (supervisor not running?)")))?;
    stream.set_write_timeout(Some(Duration::from_secs(120)))?;
    let mut text = body.to_string();
    text.push('\n');
    stream.write_all(text.as_bytes())?;
    let mut resp = String::new();
    BufReader::new(stream).read_line(&mut resp)?;
    print!("{resp}");
    Ok(if resp.contains("\"ok\":false") || resp.contains("\"ok\": false") { 1 } else { 0 })
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = match args.get(1).map(String::as_str) {
        Some("run") => match spec_arg(&args[2..]) {
            Some(spec) => supervisor::run(spec),
            None => usage(),
        },
        Some("console") => console_cmd(&args[2..]).err().map_or(0, |e| die(e)),
        Some("ctl") => ctl_cmd(&args[2..]).unwrap_or_else(|e| die(e)),
        Some("--version") | Some("-V") => {
            println!("yamato-emu {}", env!("CARGO_PKG_VERSION"));
            0
        }
        _ => usage(),
    };
    std::process::exit(code);
}
