use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
const SCROLLBACK: usize = 4 << 20;
struct State {
    scroll: VecDeque<u8>,
    total: u64,
    file: Option<File>,
    clients: Vec<(u64, SyncSender<Arc<[u8]>>)>,
    taps: Vec<(u64, SyncSender<Box<[u8]>>)>,
    closed: bool,
    next_id: u64,
}
pub struct SerialHub {
    state: Mutex<State>,
    writer: Mutex<UnixStream>,
}
impl SerialHub {
    pub fn spawn(stream: UnixStream, log: Option<File>) -> Arc<Self> {
        let mut reader = stream.try_clone().expect("dup serial socket");
        let hub = Arc::new(Self {
            state: Mutex::new(State {
                scroll: VecDeque::new(),
                total: 0,
                file: log,
                clients: vec![],
                taps: vec![],
                closed: false,
                next_id: 1,
            }),
            writer: Mutex::new(stream),
        });
        let sink = Arc::clone(&hub);
        std::thread::Builder::new()
            .name("serial".into())
            .spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => sink.ingest(&buf[..n]),
                    }
                }
                sink.mark_closed();
            })
            .expect("spawn serial reader");
        hub
    }
    pub fn ingest(&self, chunk: &[u8]) {
        let mut st = self.state.lock().unwrap();
        if let Some(f) = st.file.as_mut() {
            let _ = f.write_all(chunk);
        }
        st.total += chunk.len() as u64;
        st.scroll.extend(chunk.iter().copied());
        while st.scroll.len() > SCROLLBACK {
            st.scroll.pop_front();
        }
        let piece: Arc<[u8]> = Arc::from(chunk);
        let piece2: Arc<[u8]> = Arc::clone(&piece);
        st.clients.retain(|(_, tx)| {
            !matches!(tx.try_send(Arc::clone(&piece2)), Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)))
        });
        st.taps.retain(|(_, tx)| {
            !matches!(tx.try_send(Box::from(chunk)), Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)))
        });
    }
    pub fn mark_closed(&self) {
        let mut st = self.state.lock().unwrap();
        st.closed = true;
        st.clients.clear();
        st.taps.clear();
        if let Some(f) = st.file.as_mut() {
            let _ = f.flush();
        }
    }
    pub fn is_open(&self) -> bool {
        !self.state.lock().unwrap().closed
    }
    pub fn tail(&self, n: usize) -> (Vec<u8>, u64) {
        let st = self.state.lock().unwrap();
        let skip = st.scroll.len().saturating_sub(n);
        (st.scroll.iter().skip(skip).copied().collect(), st.total)
    }
    pub fn find_in_history(&self, pattern: &[u8]) -> Option<Vec<u8>> {
        let st = self.state.lock().unwrap();
        let hay: Vec<u8> = st.scroll.iter().copied().collect();
        find(&hay, pattern).map(|i| hay[i..].to_vec())
    }
    pub fn write(&self, data: &[u8]) -> std::io::Result<()> {
        let mut w = self.writer.lock().unwrap();
        w.write_all(data)
    }
    pub fn add_client(&self, replay: usize) -> (u64, Receiver<Arc<[u8]>>, Vec<u8>) {
        let (tx, rx) = sync_channel(256);
        let mut st = self.state.lock().unwrap();
        let id = st.next_id;
        st.next_id += 1;
        let skip = st.scroll.len().saturating_sub(replay);
        let history: Vec<u8> = st.scroll.iter().skip(skip).copied().collect();
        if !st.closed {
            st.clients.push((id, tx));
        }
        (id, rx, history)
    }
    pub fn remove_client(&self, id: u64) {
        self.state.lock().unwrap().clients.retain(|(i, _)| *i != id);
    }
    pub fn add_tap(&self) -> (u64, Receiver<Box<[u8]>>) {
        let (tx, rx) = sync_channel(4096);
        let mut st = self.state.lock().unwrap();
        let id = st.next_id;
        st.next_id += 1;
        if !st.closed {
            st.taps.push((id, tx));
        }
        (id, rx)
    }
    pub fn remove_tap(&self, id: u64) {
        self.state.lock().unwrap().taps.retain(|(i, _)| *i != id);
    }
}
pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
