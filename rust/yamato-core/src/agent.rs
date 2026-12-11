use std::collections::BTreeMap;
use std::fmt;
use std::sync::LazyLock;
use base64::alphabet::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine as _;
pub const MAX_LINE: usize = 96 * 1024 * 1024;
static B64: LazyLock<GeneralPurpose> = LazyLock::new(|| {
    GeneralPurpose::new(
        &STANDARD,
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
    )
});
pub const NONCE_PREFIX: &str = "#yamato-nonce=";
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub op: String,
    pub args: Vec<Vec<u8>>,
}
impl Request {
    pub fn new(op: impl Into<String>, args: Vec<Vec<u8>>) -> Self {
        Self { op: op.into(), args }
    }
    pub fn ping() -> Self {
        Self::new("PING", vec![])
    }
    pub fn with_nonce(&self, nonce: &str) -> String {
        let mut s = self.encode();
        s.push(' ');
        s.push_str(&B64.encode(format!("{NONCE_PREFIX}{nonce}").as_bytes()));
        s
    }
    pub fn run(
        cmd: impl AsRef<[u8]>,
        cwd: impl AsRef<[u8]>,
        env: &[(String, String)],
        timeout_ms: u32,
    ) -> Self {
        let mut envs = Vec::new();
        for (k, v) in env {
            envs.extend_from_slice(k.as_bytes());
            envs.push(b'=');
            envs.extend_from_slice(v.as_bytes());
            envs.push(b'\n');
        }
        Self::new(
            "RUN",
            vec![
                timeout_ms.to_string().into_bytes(),
                cmd.as_ref().to_vec(),
                cwd.as_ref().to_vec(),
                envs,
            ],
        )
    }
    pub fn encode(&self) -> String {
        let mut s = String::from(&self.op);
        for a in &self.args {
            s.push(' ');
            s.push_str(&B64.encode(a));
        }
        s
    }
    pub fn decode(line: &str) -> Result<Request, ProtocolError> {
        let line = line.trim_end_matches(['\r', '\n']);
        if line.len() > MAX_LINE {
            return Err(ProtocolError(format!("request exceeds {} bytes", MAX_LINE)));
        }
        let mut fields = line.split(' ');
        let op = fields.next().unwrap_or("");
        if op.is_empty() {
            return Err(ProtocolError("empty request".into()));
        }
        let mut args = vec![];
        for f in fields {
            args.push(decode_field(f, "argument")?);
        }
        Ok(Request { op: op.to_string(), args })
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    Ok { data: Vec<u8>, meta: String },
    Err { code: i32, message: String },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError(pub String);
impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ProtocolError {}
fn decode_field(field: &str, what: &str) -> Result<Vec<u8>, ProtocolError> {
    B64.decode(field).map_err(|e| ProtocolError(format!("{what} is not valid base64: {e}")))
}
pub fn parse_meta(meta: &str) -> BTreeMap<String, String> {
    meta.split(' ')
        .filter(|kv| !kv.is_empty())
        .map(|kv| match kv.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (kv.to_string(), String::new()),
        })
        .collect()
}
pub fn response_nonce(line: &str) -> Option<String> {
    let last = line.trim_end_matches(['\r', '\n']).split(' ').next_back()?;
    let text = String::from_utf8(B64.decode(last).ok()?).ok()?;
    text.strip_prefix(NONCE_PREFIX).map(str::to_string)
}
impl Response {
    pub fn decode(line: &str) -> Result<Response, ProtocolError> {
        let line = line.trim_end_matches(['\r', '\n']);
        if line.len() > MAX_LINE {
            return Err(ProtocolError(format!("response exceeds {} bytes", MAX_LINE)));
        }
        let mut fields = line.split(' ');
        let kind = fields.next().unwrap_or("");
        match kind {
            "OK" => {
                let data = match fields.next() {
                    Some(f) if !f.is_empty() => decode_field(f, "data")?,
                    _ => Vec::new(),
                };
                let meta = match fields.next() {
                    Some(f) if !f.is_empty() => String::from_utf8(decode_field(f, "meta")?)
                        .map_err(|_| ProtocolError("meta is not UTF-8".into()))?,
                    _ => String::new(),
                };
                Ok(Response::Ok { data, meta })
            }
            "ERR" => {
                let code = fields
                    .next()
                    .and_then(|f| f.parse::<i32>().ok())
                    .ok_or_else(|| ProtocolError(format!("ERR response without a numeric code: {line}")))?;
                let message = match fields.next() {
                    Some(f) if !f.is_empty() => String::from_utf8_lossy(&decode_field(f, "message")?).into_owned(),
                    _ => String::new(),
                };
                Ok(Response::Err { code, message })
            }
            _ => Err(ProtocolError(format!("unknown response: {line}"))),
        }
    }
    pub fn encode(&self) -> String {
        match self {
            Response::Ok { data, meta } => {
                format!("OK {} {}", B64.encode(data), B64.encode(meta.as_bytes()))
            }
            Response::Err { code, message } => {
                format!("ERR {} {}", code, B64.encode(message.as_bytes()))
            }
        }
    }
    pub fn meta_map(&self) -> BTreeMap<String, String> {
        match self {
            Response::Ok { meta, .. } => parse_meta(meta),
            Response::Err { .. } => BTreeMap::new(),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn b64(s: &str) -> String {
        B64.encode(s.as_bytes())
    }
    #[test]
    fn request_roundtrip_with_binary_args() {
        let req = Request::new("PUT", vec![b"/tmp/x".to_vec(), b"755".to_vec(), vec![0, 10, 255, 13, 10]]);
        let line = req.encode();
        assert!(!line.contains('\n'));
        assert!(line.starts_with("PUT L3RtcC94 NzU1 "), "{line}");
    }
    #[test]
    fn request_decodes_back() {
        let req = Request::new("PUT", vec![b"/tmp/a b".to_vec(), b"755".to_vec(), vec![0, 255, 10]]);
        assert_eq!(Request::decode(&req.encode()).unwrap(), req);
        assert_eq!(Request::decode(&format!("{}\r\n", req.encode())).unwrap(), req);
        assert!(Request::decode("").is_err());
        assert!(Request::decode("RUN @@@@").is_err());
    }
    #[test]
    fn run_request_lays_out_env_one_per_line() {
        let req = Request::run("echo hi", "/tmp", &[("A".into(), "1".into()), ("B".into(), "x y".into())], 1500);
        assert_eq!(req.op, "RUN");
        assert_eq!(req.args[0], b"1500");
        assert_eq!(req.args[1], b"echo hi");
        assert_eq!(req.args[2], b"/tmp");
        assert_eq!(req.args[3], b"A=1\nB=x y\n");
    }
    #[test]
    fn decode_ok_with_data_and_meta() {
        let line = format!("OK {} {}", b64("hello\n"), b64("rc=0 timed_out=0 duration_ms=12 signal="));
        let r = Response::decode(&line).unwrap();
        match &r {
            Response::Ok { data, meta } => {
                assert_eq!(data, b"hello\n");
                assert_eq!(meta, "rc=0 timed_out=0 duration_ms=12 signal=");
            }
            _ => panic!("should be Ok"),
        }
        let m = r.meta_map();
        assert_eq!(m["rc"], "0");
        assert_eq!(m["timed_out"], "0");
        assert_eq!(m["signal"], "");
        assert!(m.contains_key("duration_ms"));
    }
    #[test]
    fn decode_ok_with_empty_data_has_two_spaces() {
        let r = Response::decode(&format!("OK  {}", b64("uptime=42"))).unwrap();
        assert_eq!(r, Response::Ok { data: vec![], meta: "uptime=42".into() });
    }
    #[test]
    fn decode_ok_with_everything_empty() {
        assert_eq!(Response::decode("OK  \n").unwrap(), Response::Ok { data: vec![], meta: String::new() });
    }
    #[test]
    fn decode_err() {
        let line = format!("ERR 404 {}", b64("/no/such/file: No such file or directory"));
        assert_eq!(
            Response::decode(&line).unwrap(),
            Response::Err { code: 404, message: "/no/such/file: No such file or directory".into() }
        );
        assert!(Response::decode("ERR x AAA").is_err());
        assert!(Response::decode("ERR").is_err());
    }
    #[test]
    fn decode_rejects_garbage() {
        assert!(Response::decode("").is_err());
        assert!(Response::decode("WHAT").is_err());
        assert!(Response::decode("OK @@@@ AAA").is_err());
    }
    #[test]
    fn encode_decode_are_inverse() {
        for r in [
            Response::Ok { data: vec![0, 255, 10, 13], meta: "a=1".into() },
            Response::Ok { data: vec![], meta: String::new() },
            Response::Err { code: 500, message: "boom".into() },
        ] {
            assert_eq!(Response::decode(&r.encode()).unwrap(), r);
        }
    }
    #[test]
    fn encode_matches_what_the_c_side_writes() {
        assert_eq!(B64.encode(b""), "");
        assert_eq!(B64.encode(b"a"), "YQ==");
        assert_eq!(B64.encode(b"ab"), "YWI=");
        assert_eq!(B64.encode(b"abc"), "YWJj");
    }
    #[test]
    fn nonce_rides_on_the_last_field_and_comes_back() {
        let line = Request::new("LS", vec![b"/var".to_vec()]).with_nonce("0a1b2c3d");
        let decoded = Request::decode(&line).unwrap();
        assert_eq!(decoded.args.last().unwrap(), b"#yamato-nonce=0a1b2c3d");
        let reply = format!("OK {} {}", b64("data"), B64.encode(b"#yamato-nonce=0a1b2c3d"));
        assert_eq!(response_nonce(&reply).as_deref(), Some("0a1b2c3d"));
        assert_eq!(response_nonce(&format!("{reply}\n")).as_deref(), Some("0a1b2c3d"));
    }
    #[test]
    fn nonce_on_ok_with_empty_data_and_on_err() {
        let tag = B64.encode(b"#yamato-nonce=deadbeef");
        let ok = format!("OK  {} {}", b64("uptime=1"), tag);
        assert_eq!(response_nonce(&ok).as_deref(), Some("deadbeef"));
        assert_eq!(Response::decode(&ok).unwrap(), Response::Ok { data: vec![], meta: "uptime=1".into() });
        let err = format!("ERR 404 {} {}", b64("nope"), tag);
        assert_eq!(response_nonce(&err).as_deref(), Some("deadbeef"));
        assert_eq!(Response::decode(&err).unwrap(), Response::Err { code: 404, message: "nope".into() });
    }
    #[test]
    fn responses_without_a_nonce_have_none() {
        assert_eq!(response_nonce(&format!("OK {} {}", b64("x"), b64("rc=0"))), None);
        assert_eq!(response_nonce("OK  \n"), None);
        assert_eq!(response_nonce("ERR 400 AAAA"), None);
        assert_eq!(response_nonce(""), None);
    }
    #[test]
    fn meta_without_value_keeps_the_key() {
        let m = parse_meta("rc=0 flag");
        assert_eq!(m["rc"], "0");
        assert_eq!(m["flag"], "");
    }
}
