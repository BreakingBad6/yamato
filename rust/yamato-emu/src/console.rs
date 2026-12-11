use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
pub const DEFAULT_ESCAPE: u8 = 0x1d;
struct RawGuard(libc::termios);
impl Drop for RawGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(0, libc::TCSADRAIN, &self.0);
        }
    }
}
fn enter_raw_mode() -> io::Result<RawGuard> {
    if unsafe { libc::isatty(0) } != 1 {
        return Err(io::Error::new(io::ErrorKind::NotFound, "stdin is not a terminal"));
    }
    let mut t = unsafe { std::mem::zeroed::<libc::termios>() };
    if unsafe { libc::tcgetattr(0, &mut t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let saved = RawGuard(t);
    t.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG | libc::IEXTEN);
    t.c_iflag &= !(libc::IXON | libc::IXOFF | libc::ICRNL | libc::INLCR | libc::IGNCR | libc::BRKINT | libc::PARMRK | libc::ISTRIP);
    t.c_oflag &= !libc::OPOST;
    t.c_cc[libc::VMIN] = 1;
    t.c_cc[libc::VTIME] = 0;
    if unsafe { libc::tcsetattr(0, libc::TCSADRAIN, &t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(saved)
}
pub fn attach(sock: &Path, escape: u8, want_raw: bool) -> io::Result<()> {
    let mut stream = UnixStream::connect(sock)?;
    let mut out = io::stdout().lock();
    let raw = if want_raw { Some(enter_raw_mode()?) } else { None };
    let result = pump(&mut stream, &mut out, escape);
    drop(raw);
    result
}
fn pump(stream: &mut UnixStream, out: &mut impl Write, escape: u8) -> io::Result<()> {
    let quit = Arc::new(AtomicBool::new(false));
    let mut input = stream.try_clone()?;
    let input_quit = Arc::clone(&quit);
    let sender = std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        let mut buf = [0u8; 4096];
        loop {
            let Ok(n) = stdin.read(&mut buf) else { break };
            if n == 0 {
                break;
            }
            if n == 1 && buf[0] == escape {
                input_quit.store(true, Ordering::SeqCst);
                break;
            }
            if input.write_all(&buf[..n]).is_err() {
                break;
            }
        }
    });
    let mut buf = [0u8; 16384];
    let result = loop {
        if quit.load(Ordering::SeqCst) {
            break Ok(());
        }
        stream.set_read_timeout(Some(Duration::from_millis(100)))?;
        match stream.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                out.write_all(&buf[..n])?;
                out.flush()?;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {}
            Err(e) => break Err(e),
        }
    };
    drop(sender);
    result
}
