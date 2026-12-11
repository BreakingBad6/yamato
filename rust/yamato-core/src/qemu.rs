use serde::{Deserialize, Serialize};
pub const AGENT_PORT_NAME: &str = "yamato";
pub const DEFAULT_GUEST_ADDR: &str = "10.0.2.15";
const MAX_SOCK_LEN: usize = 100;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFwd {
    pub proto: String,
    pub host_port: u16,
    pub guest_port: u16,
    #[serde(default)]
    pub guest_addr: Option<String>,
}
impl HostFwd {
    pub fn new(proto: &str, host_port: u16, guest_port: u16) -> Self {
        Self { proto: proto.into(), host_port, guest_port, guest_addr: None }
    }
    fn validate(&self) -> Result<(), String> {
        if self.proto != "tcp" && self.proto != "udp" {
            return Err(format!("hostfwd proto must be tcp or udp, not {}", self.proto));
        }
        if self.host_port == 0 || self.guest_port == 0 {
            return Err(format!("hostfwd port must not be 0: {self:?}"));
        }
        Ok(())
    }
    fn target(&self) -> String {
        format!(
            "{}:127.0.0.1:{}-{}:{}",
            self.proto,
            self.host_port,
            self.guest_addr.as_deref().unwrap_or(DEFAULT_GUEST_ADDR),
            self.guest_port
        )
    }
    pub fn hmp_add(&self) -> String {
        format!("hostfwd_add {}", self.target())
    }
    pub fn hmp_remove(&self) -> String {
        format!("hostfwd_remove {}:127.0.0.1:{}", self.proto, self.host_port)
    }
    pub fn describe(&self) -> String {
        format!(
            "{} 127.0.0.1:{} -> {}:{}",
            self.proto,
            self.host_port,
            self.guest_addr.as_deref().unwrap_or(DEFAULT_GUEST_ADDR),
            self.guest_port
        )
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineSpec {
    pub arch: String,
    #[serde(default)]
    pub qemu: String,
    pub kernel: String,
    pub initramfs: String,
    #[serde(default)]
    pub disks: Vec<String>,
    #[serde(default)]
    pub share: Option<String>,
    #[serde(default)]
    pub cmdline: Vec<String>,
    #[serde(default = "default_mem")]
    pub mem_mb: u32,
    #[serde(default = "default_smp")]
    pub smp: u32,
    #[serde(default)]
    pub cpu: Option<String>,
    #[serde(default = "default_nics")]
    pub nics: u32,
    #[serde(default = "default_true")]
    pub net_restrict: bool,
    #[serde(default)]
    pub hostfwd: Vec<HostFwd>,
    #[serde(default)]
    pub gdb_port: Option<u16>,
    pub serial_socket: String,
    #[serde(default)]
    pub serial_log: Option<String>,
    pub qmp_socket: String,
    #[serde(default)]
    pub agent_socket: Option<String>,
    #[serde(default)]
    pub pid_file: Option<String>,
    #[serde(default)]
    pub extra: Vec<String>,
}
fn default_mem() -> u32 {
    256
}
fn default_smp() -> u32 {
    1
}
fn default_nics() -> u32 {
    1
}
fn default_true() -> bool {
    true
}
pub fn parse_usernet(text: &str) -> Vec<HostFwd> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some(open) = line.find('[') else { continue };
        let Some(close) = line[open..].find(']').map(|i| open + i) else { continue };
        if &line[open + 1..close] != "HOST_FORWARD" {
            continue;
        }
        let proto = line[..open].to_ascii_lowercase();
        let f: Vec<&str> = line[close + 1..].split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let (Ok(host_port), Ok(guest_port)) = (f[2].parse(), f[4].parse()) else { continue };
        let guest_addr = (f[3] != DEFAULT_GUEST_ADDR).then(|| f[3].to_string());
        out.push(HostFwd { proto, host_port, guest_port, guest_addr });
    }
    out
}
struct Board {
    qemu: &'static str,
    machine: &'static str,
    cpu: &'static str,
    console: &'static str,
    bus: &'static str,
}
fn board(arch: &str) -> Result<Board, String> {
    match arch {
        "mipsel" => Ok(Board { qemu: "qemu-system-mipsel", machine: "malta", cpu: "24Kf", console: "ttyS0", bus: "pci" }),
        "mipseb" => Ok(Board { qemu: "qemu-system-mips", machine: "malta", cpu: "24Kf", console: "ttyS0", bus: "pci" }),
        "armel" => Ok(Board { qemu: "qemu-system-arm", machine: "virt", cpu: "cortex-a15", console: "ttyAMA0", bus: "device" }),
        other => Err(format!("arch not supported by yamato: {other} (mipsel / mipseb / armel only)")),
    }
}
fn check_path(what: &str, path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err(format!("the {what} path is empty"));
    }
    if path.contains(',') {
        return Err(format!("the {what} path contains a comma, which QEMU's option string cannot hold: {path}"));
    }
    Ok(())
}
fn check_socket(what: &str, path: &str) -> Result<(), String> {
    check_path(what, path)?;
    if path.len() > MAX_SOCK_LEN {
        return Err(format!("the {what} unix socket path is too long ({} bytes, limit {MAX_SOCK_LEN}): {path}", path.len()));
    }
    Ok(())
}
pub fn build_command(spec: &MachineSpec) -> Result<Vec<String>, String> {
    let b = board(&spec.arch)?;
    if spec.mem_mb < 32 {
        return Err(format!("not enough memory: {} MB", spec.mem_mb));
    }
    if spec.smp == 0 {
        return Err("smp must be at least 1".into());
    }
    if spec.nics == 0 || spec.nics > 8 {
        return Err(format!("bad nic count: {}", spec.nics));
    }
    for h in &spec.hostfwd {
        h.validate()?;
    }
    let seen = std::collections::HashSet::<(String, u16)>::from_iter(spec.hostfwd.iter().map(|h| (h.proto.clone(), h.host_port)));
    if seen.len() != spec.hostfwd.len() {
        return Err("hostfwd repeats a host port".into());
    }
    check_path("kernel", &spec.kernel)?;
    check_path("initramfs", &spec.initramfs)?;
    for (i, d) in spec.disks.iter().enumerate() {
        check_path(&format!("disks[{i}]"), d)?;
    }
    if let Some(s) = &spec.share {
        check_path("share", s)?;
    }
    check_socket("serial_socket", &spec.serial_socket)?;
    check_socket("qmp_socket", &spec.qmp_socket)?;
    if let Some(s) = &spec.agent_socket {
        check_socket("agent_socket", s)?;
    }
    let mut a: Vec<String> = Vec::new();
    macro_rules! add {
        ($($x:expr),* $(,)?) => { $( a.push($x.to_string()); )* };
    }
    let qemu = if spec.qemu.is_empty() { b.qemu.to_string() } else { spec.qemu.clone() };
    add!(qemu);
    add!("-M", b.machine);
    add!("-m", format!("{}M", spec.mem_mb));
    add!("-smp", spec.smp);
    add!("-cpu", spec.cpu.clone().unwrap_or_else(|| b.cpu.to_string()));
    add!("-kernel", &spec.kernel);
    add!("-initrd", &spec.initramfs);
    let mut cmdline = vec![format!("console={}", b.console), "rdinit=/init".to_string()];
    cmdline.extend(spec.cmdline.iter().cloned());
    add!("-append", cmdline.join(" "));
    add!("-nodefaults", "-display", "none");
    add!("-rtc", "clock=rt");
    for (i, disk) in spec.disks.iter().enumerate() {
        add!("-drive", format!("file={disk},if=none,id=disk{i},format=qcow2"));
        add!("-device", format!("virtio-blk-{},drive=disk{i},serial=yamato-disk{i}", b.bus));
    }
    if let Some(share) = &spec.share {
        add!("-drive", format!("file={share},if=none,id=share,format=raw,readonly=on"));
        add!("-device", format!("virtio-blk-{},drive=share,serial=yamato-share", b.bus));
    }
    for nic in 0..spec.nics {
        let mut nd = format!("user,id=net{nic},restrict={}", if spec.net_restrict { "on" } else { "off" });
        if nic == 0 {
            for h in &spec.hostfwd {
                nd.push_str(&format!(",hostfwd={}", h.target()));
            }
        }
        add!("-netdev", nd);
        add!("-device", format!("virtio-net-{},netdev=net{nic}", b.bus));
    }
    add!("-chardev", format!("socket,id=ser0,path={},server=on,wait=on", spec.serial_socket));
    add!("-serial", "chardev:ser0");
    add!("-qmp", format!("unix:{},server=on,wait=off", spec.qmp_socket));
    if let Some(p) = &spec.agent_socket {
        add!("-chardev", format!("socket,id=agent0,path={p},server=on,wait=off"));
        add!("-device", format!("virtio-serial-{},id=vser0", b.bus));
        add!("-device", format!("virtserialport,chardev=agent0,name={AGENT_PORT_NAME},id=agentport0"));
    }
    if let Some(port) = spec.gdb_port {
        add!("-gdb", format!("tcp:127.0.0.1:{port}"));
    }
    if let Some(pf) = &spec.pid_file {
        check_path("pid_file", pf)?;
        add!("-pidfile", pf);
    }
    a.extend(spec.extra.iter().cloned());
    Ok(a)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn spec(arch: &str) -> MachineSpec {
        MachineSpec {
            arch: arch.into(),
            qemu: String::new(),
            kernel: "/k/vmlinux".into(),
            initramfs: "/k/initrd".into(),
            disks: vec!["/p/disk.qcow2".into()],
            share: Some("/p/share.ext2".into()),
            cmdline: vec!["root=/dev/vda".into()],
            mem_mb: 256,
            smp: 1,
            cpu: None,
            nics: 1,
            net_restrict: true,
            hostfwd: vec![HostFwd::new("tcp", 31350, 31350), HostFwd::new("tcp", 8080, 80)],
            gdb_port: Some(1234),
            serial_socket: "/p/state/serial.sock".into(),
            serial_log: None,
            qmp_socket: "/p/state/qmp.sock".into(),
            agent_socket: Some("/p/state/agent.sock".into()),
            pid_file: Some("/p/state/qemu.pid".into()),
            extra: vec![],
        }
    }
    fn arg<'a>(a: &'a [String], flag: &str) -> &'a str {
        a.iter().position(|x| x == flag).and_then(|i| a.get(i + 1)).map(String::as_str).unwrap_or_else(|| panic!("missing {flag}"))
    }
    #[test]
    fn parse_usernet_reads_rules() {
        let text = "Hub -1 (net0):\n\
             Protocol[State]    FD  Source Address  Port   Dest. Address  Port RecvQ SendQ\n\
             TCP[HOST_FORWARD]  14       127.0.0.1  8080     192.168.1.1    80     0     0\n\
             UDP[HOST_FORWARD]  15       127.0.0.1    53        10.0.2.15    67     0     0\n\
             TCP[HOST_FORWARD]  16       127.0.0.1 38235        10.0.2.15 31350     0     0\n\
             TCP[20]            17       10.0.2.15 45678       93.184.216.34    80     0     0\n";
        let rules = parse_usernet(text);
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0], HostFwd { proto: "tcp".into(), host_port: 8080, guest_port: 80, guest_addr: Some("192.168.1.1".into()) });
        assert_eq!(rules[1], HostFwd::new("udp", 53, 67));
        assert_eq!(rules[2], HostFwd::new("tcp", 38235, 31350));
        assert!(parse_usernet("Hub 0 (net0):\n").is_empty());
        assert!(parse_usernet("").is_empty());
    }
    #[test]
    fn mipsel_uses_malta_and_pci_devices() {
        let a = build_command(&spec("mipsel")).unwrap();
        assert_eq!(a[0], "qemu-system-mipsel");
        assert_eq!(arg(&a, "-M"), "malta");
        assert_eq!(arg(&a, "-cpu"), "24Kf");
        assert!(arg(&a, "-append").starts_with("console=ttyS0 rdinit=/init root=/dev/vda"));
        assert!(a.contains(&"virtio-blk-pci,drive=disk0,serial=yamato-disk0".to_string()));
        assert!(a.contains(&"virtio-serial-pci,id=vser0".to_string()));
    }
    #[test]
    fn mipseb_uses_big_endian_binary() {
        let a = build_command(&spec("mipseb")).unwrap();
        assert_eq!(a[0], "qemu-system-mips");
    }
    #[test]
    fn armel_uses_virt_and_mmio_devices() {
        let a = build_command(&spec("armel")).unwrap();
        assert_eq!(a[0], "qemu-system-arm");
        assert_eq!(arg(&a, "-M"), "virt");
        assert_eq!(arg(&a, "-cpu"), "cortex-a15");
        assert!(arg(&a, "-append").starts_with("console=ttyAMA0 "));
        assert!(a.contains(&"virtio-blk-device,drive=disk0,serial=yamato-disk0".to_string()));
        assert!(a.contains(&"file=/p/share.ext2,if=none,id=share,format=raw,readonly=on".to_string()));
        assert!(a.contains(&"virtio-blk-device,drive=share,serial=yamato-share".to_string()));
        assert!(a.contains(&"virtio-serial-device,id=vser0".to_string()));
    }
    #[test]
    fn hostfwd_rules_target_the_default_guest_address() {
        let a = build_command(&spec("mipsel")).unwrap();
        let nd = arg(&a, "-netdev");
        assert!(nd.starts_with("user,id=net0,restrict=on,"), "{nd}");
        assert!(nd.contains(",hostfwd=tcp:127.0.0.1:31350-10.0.2.15:31350"), "{nd}");
        assert!(nd.contains(",hostfwd=tcp:127.0.0.1:8080-10.0.2.15:80"), "{nd}");
    }
    #[test]
    fn the_rtc_follows_the_monotonic_clock() {
        for arch in ["mipsel", "mipseb", "armel"] {
            assert_eq!(arg(&build_command(&spec(arch)).unwrap(), "-rtc"), "clock=rt");
        }
    }
    #[test]
    fn serial_waits_for_the_supervisor() {
        let a = build_command(&spec("armel")).unwrap();
        assert_eq!(arg(&a, "-chardev"), "socket,id=ser0,path=/p/state/serial.sock,server=on,wait=on");
        assert_eq!(arg(&a, "-qmp"), "unix:/p/state/qmp.sock,server=on,wait=off");
        assert_eq!(arg(&a, "-gdb"), "tcp:127.0.0.1:1234");
    }
    #[test]
    fn optional_parts_can_be_left_out() {
        let mut s = spec("mipsel");
        s.share = None;
        s.agent_socket = None;
        s.gdb_port = None;
        s.pid_file = None;
        s.disks.clear();
        let a = build_command(&s).unwrap();
        assert!(!a.iter().any(|x| x == "-gdb" || x == "-pidfile" || x.contains("id=share,")));
        assert!(!a.contains(&"virtserialport,chardev=agent0,name=yamato,id=agentport0".to_string()));
    }
    #[test]
    fn rejects_bad_input_with_a_reason() {
        let mut s = spec("aarch64");
        assert!(build_command(&s).unwrap_err().contains("aarch64"));
        s = spec("mipsel");
        s.disks = vec!["/tmp/a,b/qcow2".into()];
        assert!(build_command(&s).unwrap_err().contains("comma"));
        s = spec("mipsel");
        s.hostfwd = vec![HostFwd::new("sctp", 1, 2)];
        assert!(build_command(&s).unwrap_err().contains("sctp"));
        s = spec("mipsel");
        s.hostfwd = vec![HostFwd::new("tcp", 80, 80), HostFwd::new("udp", 80, 80)];
        assert!(build_command(&s).is_ok());
        s = spec("mipsel");
        s.serial_socket = format!("/p/{}.sock", "x".repeat(120));
        assert!(build_command(&s).unwrap_err().contains("too long"));
    }
    #[test]
    fn hmp_rules_roundtrip() {
        let h = HostFwd::new("tcp", 8080, 80);
        assert_eq!(h.hmp_add(), "hostfwd_add tcp:127.0.0.1:8080-10.0.2.15:80");
        assert_eq!(h.hmp_remove(), "hostfwd_remove tcp:127.0.0.1:8080");
        assert_eq!(h.describe(), "tcp 127.0.0.1:8080 -> 10.0.2.15:80");
        let custom = HostFwd { guest_addr: Some("192.168.0.1".into()), ..h };
        assert_eq!(custom.hmp_add(), "hostfwd_add tcp:127.0.0.1:8080-192.168.0.1:80");
    }
    #[test]
    fn spec_json_accepts_a_minimal_document() {
        let s: MachineSpec = serde_json::from_str(
            r#"{"arch":"armel","kernel":"/k","initramfs":"/i","serial_socket":"/s","qmp_socket":"/q"}"#,
        )
        .unwrap();
        assert_eq!(s.mem_mb, 256);
        assert_eq!(s.smp, 1);
        assert!(s.net_restrict);
        assert_eq!(s.cmdline, Vec::<String>::new());
    }
}
