use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::UNIX_EPOCH;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFBLK: u32 = 0o060000;
pub const S_IFIFO: u32 = 0o010000;
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    File(Vec<u8>),
    Dir,
    Symlink(String),
    Char { major: u32, minor: u32 },
    Block { major: u32, minor: u32 },
    Fifo,
}
impl Node {
    pub fn console() -> Self {
        Node::Char { major: 5, minor: 1 }
    }
    fn type_bits(&self) -> u32 {
        match self {
            Node::File(_) => S_IFREG,
            Node::Dir => S_IFDIR,
            Node::Symlink(_) => S_IFLNK,
            Node::Char { .. } => S_IFCHR,
            Node::Block { .. } => S_IFBLK,
            Node::Fifo => S_IFIFO,
        }
    }
    fn rdev(&self) -> (u32, u32) {
        match self {
            Node::Char { major, minor } | Node::Block { major, minor } => (*major, *minor),
            _ => (0, 0),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u32,
    pub node: Node,
}
impl Entry {
    pub fn new(path: impl Into<String>, mode: u32, node: Node) -> Self {
        Self { path: path.into(), mode: mode & 0o7777, uid: 0, gid: 0, mtime: 0, node }
    }
    fn data(&self) -> &[u8] {
        match &self.node {
            Node::File(d) => d,
            Node::Symlink(t) => t.as_bytes(),
            _ => &[],
        }
    }
}
fn normalize(path: &str) -> String {
    path.split('/').filter(|c| !c.is_empty() && *c != ".").collect::<Vec<_>>().join("/")
}
fn pad4(out: &mut Vec<u8>) {
    while out.len() % 4 != 0 {
        out.push(0);
    }
}
fn push_entry(out: &mut Vec<u8>, ino: u32, e: &Entry) {
    let path = normalize(&e.path);
    let name = path.as_bytes();
    let data = e.data();
    let (rmaj, rmin) = e.node.rdev();
    let mode = e.node.type_bits() | (e.mode & 0o7777);
    let fields = [
        ino,
        mode,
        e.uid,
        e.gid,
        1,
        e.mtime,
        data.len() as u32,
        0,
        0,
        rmaj,
        rmin,
        (name.len() + 1) as u32,
        0,
    ];
    out.extend_from_slice(b"070701");
    for f in fields {
        out.extend_from_slice(format!("{f:08x}").as_bytes());
    }
    out.extend_from_slice(name);
    out.push(0);
    pad4(out);
    out.extend_from_slice(data);
    pad4(out);
}
pub fn build(entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut seen: Vec<String> = vec![];
    let mut ino: u32 = 100;
    for e in entries {
        let path = normalize(&e.path);
        if path.is_empty() || path == "TRAILER!!!" {
            continue;
        }
        let mut missing = vec![];
        let mut rest = path.as_str();
        while let Some(i) = rest.rfind('/') {
            rest = &rest[..i];
            if !seen.iter().any(|s| s == rest) {
                missing.push(rest.to_string());
            }
        }
        for dir in missing.into_iter().rev() {
            push_entry(&mut out, ino, &Entry::new(&dir, 0o755, Node::Dir));
            ino += 1;
            seen.push(dir);
        }
        push_entry(&mut out, ino, e);
        ino += 1;
        if matches!(e.node, Node::Dir) {
            seen.push(path);
        }
    }
    push_entry(&mut out, 0, &Entry::new("TRAILER!!!", 0, Node::File(vec![])));
    while out.len() % 512 != 0 {
        out.push(0);
    }
    out
}
pub fn pack_dir(root: &Path, prefix: &str, uid: u32, gid: u32) -> io::Result<Vec<u8>> {
    let mut entries = vec![];
    walk(root, "", &mut entries)?;
    let prefix = normalize(prefix);
    entries.insert(0, Entry::new(prefix.clone(), 0o755, Node::Dir));
    for e in entries.iter_mut().skip(1) {
        e.uid = uid;
        e.gid = gid;
        if !prefix.is_empty() {
            e.path = format!("{prefix}/{}", e.path);
        }
    }
    Ok(build(&entries))
}
fn walk(dir: &Path, rel: &str, out: &mut Vec<Entry>) -> io::Result<()> {
    let mut names: Vec<_> = fs::read_dir(dir)?.map(|e| e.map(|e| e.file_name())).collect::<Result<_, _>>()?;
    names.sort();
    for name in names {
        let full = dir.join(&name);
        let name = name.to_string_lossy().into_owned();
        let path = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
        let meta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let mtime = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs() as u32).unwrap_or(0);
        let perm = meta.permissions().mode() & 0o7777;
        let node = if meta.is_dir() {
            Node::Dir
        } else if meta.file_type().is_symlink() {
            Node::Symlink(fs::read_link(&full)?.to_string_lossy().into_owned())
        } else if meta.is_file() {
            Node::File(fs::read(&full)?)
        } else if meta.file_type().is_fifo() {
            Node::Fifo
        } else if meta.file_type().is_char_device() {
            let (maj, min) = decode_rdev(meta.rdev());
            Node::Char { major: maj, minor: min }
        } else if meta.file_type().is_block_device() {
            let (maj, min) = decode_rdev(meta.rdev());
            Node::Block { major: maj, minor: min }
        } else {
            continue;
        };
        let is_dir = matches!(node, Node::Dir);
        out.push(Entry { path: path.clone(), mode: perm, uid: 0, gid: 0, mtime, node });
        if is_dir {
            walk(&full, &path, out)?;
        }
    }
    Ok(())
}
fn decode_rdev(rdev: u64) -> (u32, u32) {
    let major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfffu64);
    let minor = (rdev & 0xff) | ((rdev >> 12) & !0xffu64);
    (major as u32, minor as u32)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn read_archive(cpio: &[u8]) -> Vec<(String, u32, u32, Vec<u8>, (u32, u32))> {
        let mut out = vec![];
        let mut pos = 0;
        loop {
            assert_eq!(&cpio[pos..pos + 6], b"070701", "entry must start with the magic (offset {pos})");
            assert_eq!(pos % 4, 0, "entries must be 4-byte aligned (offset {pos})");
            let field = |i: usize| u32::from_str_radix(std::str::from_utf8(&cpio[pos + 6 + i * 8..pos + 6 + (i + 1) * 8]).unwrap(), 16).unwrap();
            let mode = field(1);
            let mtime = field(5);
            let size = field(6) as usize;
            let name_size = field(11) as usize;
            let rdev = (field(9), field(10));
            let name = String::from_utf8_lossy(&cpio[pos + 110..pos + 110 + name_size - 1]).into_owned();
            let data_start = (pos + 110 + name_size + 3) & !3;
            let data = cpio[data_start..data_start + size].to_vec();
            pos = (data_start + size + 3) & !3;
            if name == "TRAILER!!!" {
                break;
            }
            out.push((name, mode, mtime, data, rdev));
        }
        out
    }
    #[test]
    fn builds_device_node_without_root() {
        let cpio = build(&[Entry::new("dev/console", 0o600, Node::console())]);
        let entries = read_archive(&cpio);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, "dev");
        assert_eq!(entries[0].1, S_IFDIR | 0o755);
        assert_eq!(entries[1].0, "dev/console");
        assert_eq!(entries[1].1, S_IFCHR | 0o600);
        assert_eq!(entries[1].4, (5, 1));
        assert_eq!(cpio.len() % 512, 0);
    }
    #[test]
    fn parents_are_emitted_once_and_in_order() {
        let cpio = build(&[
            Entry::new("/yamato.ro/bin/busybox", 0o755, Node::File(b"bb".to_vec())),
            Entry::new("yamato.ro/lib/x.so", 0o644, Node::Symlink("../y.so".into())),
            Entry::new("yamato.ro/bin/ls", 0o755, Node::File(vec![])),
        ]);
        let names: Vec<_> = read_archive(&cpio).into_iter().map(|e| e.0).collect();
        assert_eq!(names, ["yamato.ro", "yamato.ro/bin", "yamato.ro/bin/busybox", "yamato.ro/lib", "yamato.ro/lib/x.so", "yamato.ro/bin/ls"]);
    }
    #[test]
    fn file_data_and_symlink_target_are_stored() {
        let cpio = build(&[
            Entry::new("init", 0o755, Node::File(vec![0, 1, 2, 3, 4, 5])),
            Entry::new("sh", 0o777, Node::Symlink("busybox".into())),
        ]);
        let e = read_archive(&cpio);
        assert_eq!(e[0].3, vec![0, 1, 2, 3, 4, 5]);
        assert_eq!(e[0].1, S_IFREG | 0o755);
        assert_eq!(e[1].1, S_IFLNK | 0o777);
        assert_eq!(e[1].3, b"busybox");
    }
    #[test]
    fn pack_dir_follows_the_tree_and_prefixes_paths() {
        let dir = std::env::temp_dir().join(format!("yamato-cpio-test-{}", std::process::id()));
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::write(dir.join("bin/tool"), b"hello").unwrap();
        fs::write(dir.join("top"), b"x").unwrap();
        let cpio = pack_dir(&dir, "yamato.ro", 0, 0).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        let e = read_archive(&cpio);
        let names: Vec<_> = e.iter().map(|e| e.0.as_str()).collect();
        assert!(names.contains(&"yamato.ro"), "{names:?}");
        assert!(names.contains(&"yamato.ro/bin"), "{names:?}");
        assert!(names.contains(&"yamato.ro/bin/tool"), "{names:?}");
        assert!(names.contains(&"yamato.ro/top"), "{names:?}");
        let tool = e.iter().find(|e| e.0 == "yamato.ro/bin/tool").unwrap();
        assert_eq!(tool.3, b"hello");
    }
    #[test]
    fn rdev_decoding_matches_kernel_encoding() {
        assert_eq!(decode_rdev((5 << 8) | 1), (5, 1));
        assert_eq!(decode_rdev((90 << 8) | 7), (90, 7));
    }
}
