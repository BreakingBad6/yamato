use std::fs;
use std::path::Path;
use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};
use yamato_core::agent::{Request, Response};
use yamato_core::cpio::{self, Entry, Node};
use yamato_core::{elf, qemu};
fn elf_dict(py: Python<'_>, e: &elf::ElfInfo, path: Option<&str>, size: Option<u64>) -> PyObject {
    let d = PyDict::new(py);
    let _ = d.set_item("class", e.class);
    let _ = d.set_item("data", e.data);
    let _ = d.set_item("osabi", e.osabi);
    let _ = d.set_item("type", e.etype);
    let _ = d.set_item("machine", e.machine);
    let _ = d.set_item("entry", e.entry);
    let _ = d.set_item("flags", e.flags);
    let _ = d.set_item("interp", e.interp.clone());
    let _ = d.set_item("needed", e.needed.clone());
    let _ = d.set_item("soname", e.soname.clone());
    let _ = d.set_item("sections", e.sections);
    let _ = d.set_item("load_align", e.load_align);
    let _ = d.set_item("arch", e.arch_name());
    let _ = d.set_item("supported", e.arch().is_some());
    let _ = d.set_item("float_abi", e.float_abi());
    let _ = d.set_item("desc", e.describe());
    if let Some(p) = path {
        let _ = d.set_item("path", p);
    }
    if let Some(s) = size {
        let _ = d.set_item("size", s);
    }
    d.into()
}
#[pyfunction]
#[pyo3(name = "elf_info")]
fn elf_info(py: Python<'_>, path: &str) -> PyResult<PyObject> {
    let e = elf::ElfInfo::from_file(Path::new(path)).map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(elf_dict(py, &e, None, None))
}
#[pyfunction]
#[pyo3(name = "scan_elfs")]
fn scan_elfs(py: Python<'_>, root: &str) -> PyResult<Vec<PyObject>> {
    let mut found = vec![];
    elf::scan_dir(Path::new(root), &mut found).map_err(|e| PyOSError::new_err(format!("{root}: {e}")))?;
    Ok(found.iter().map(|(p, size, e)| elf_dict(py, e, Some(p), Some(*size))).collect())
}
#[pyfunction]
#[pyo3(name = "elf_fix_sections")]
fn elf_fix_sections(src: &str, dst: &str) -> PyResult<bool> {
    let data = fs::read(src).map_err(|e| PyOSError::new_err(format!("{src}: {e}")))?;
    let Some(fixed) = elf::rebuild_sections(&data) else {
        return Ok(false);
    };
    fs::write(dst, fixed).map_err(|e| PyOSError::new_err(format!("{dst}: {e}")))?;
    Ok(true)
}
#[pyfunction]
#[pyo3(name = "cpio_pack_dir")]
fn cpio_pack_dir<'py>(py: Python<'py>, root: &str, prefix: &str, uid: u32, gid: u32) -> PyResult<Bound<'py, PyBytes>> {
    let data = cpio::pack_dir(Path::new(root), prefix, uid, gid).map_err(PyOSError::new_err)?;
    Ok(PyBytes::new(py, &data))
}
fn opt_item<'a>(d: &Bound<'a, PyDict>, key: &str) -> PyResult<Option<Bound<'a, PyAny>>> {
    Ok(match d.get_item(key)? {
        Some(v) if !v.is_none() => Some(v),
        _ => None,
    })
}
fn opt_u32(d: &Bound<'_, PyDict>, key: &str) -> PyResult<Option<u32>> {
    opt_item(d, key)?
        .map(|v| v.extract::<u32>().map_err(|_| PyValueError::new_err(format!("{key} must be a non-negative integer"))))
        .transpose()
}
fn opt_bytes(d: &Bound<'_, PyDict>, key: &str) -> PyResult<Option<Vec<u8>>> {
    match opt_item(d, key)? {
        None => Ok(None),
        Some(v) => Ok(Some(
            v.extract::<Vec<u8>>().or_else(|_| v.extract::<String>().map(|s| s.into_bytes()))?,
        )),
    }
}
fn req_str(d: &Bound<'_, PyDict>, key: &str) -> PyResult<String> {
    match opt_item(d, key)? {
        None => Err(PyValueError::new_err(format!("cpio entry is missing {key}"))),
        Some(v) => v.extract::<String>().map_err(|_| PyValueError::new_err(format!("{key} must be a string"))),
    }
}
#[pyfunction]
#[pyo3(name = "cpio_build")]
fn cpio_build<'py>(py: Python<'py>, entries: &Bound<'py, PyList>) -> PyResult<Bound<'py, PyBytes>> {
    let mut list = Vec::with_capacity(entries.len());
    for item in entries.iter() {
        let d = item.downcast::<PyDict>().map_err(|_| PyValueError::new_err("a cpio entry must be a dict"))?;
        let path = req_str(d, "path")?;
        let kind: String = match opt_item(d, "kind")? {
            None => "file".into(),
            Some(v) => v.extract().map_err(|_| PyValueError::new_err("kind must be a string"))?,
        };
        let major = || opt_u32(d, "major");
        let minor = || opt_u32(d, "minor");
        let node = match kind.as_str() {
            "file" => Node::File(opt_bytes(d, "data")?.unwrap_or_default()),
            "dir" => Node::Dir,
            "symlink" => Node::Symlink(req_str(d, "target")?),
            "char" => Node::Char { major: major()?.unwrap_or(0), minor: minor()?.unwrap_or(0) },
            "block" => Node::Block { major: major()?.unwrap_or(0), minor: minor()?.unwrap_or(0) },
            "fifo" => Node::Fifo,
            other => return Err(PyValueError::new_err(format!("unknown cpio entry kind: {other}"))),
        };
        let mut e = Entry::new(path, opt_u32(d, "mode")?.unwrap_or(0o644), node);
        e.uid = opt_u32(d, "uid")?.unwrap_or(0);
        e.gid = opt_u32(d, "gid")?.unwrap_or(0);
        e.mtime = opt_u32(d, "mtime")?.unwrap_or(0);
        list.push(e);
    }
    Ok(PyBytes::new(py, &cpio::build(&list)))
}
#[pyfunction]
#[pyo3(name = "cpio_join")]
fn cpio_join<'py>(py: Python<'py>, parts: Vec<Vec<u8>>) -> PyResult<Bound<'py, PyBytes>> {
    let mut out = vec![];
    for p in &parts {
        out.extend_from_slice(p);
    }
    Ok(PyBytes::new(py, &out))
}
fn response_dict(py: Python<'_>, r: &Response) -> PyObject {
    let d = PyDict::new(py);
    match r {
        Response::Ok { data, meta } => {
            let _ = d.set_item("ok", true);
            let _ = d.set_item("data", PyBytes::new(py, data));
            let _ = d.set_item("meta", meta.clone());
        }
        Response::Err { code, message } => {
            let _ = d.set_item("ok", false);
            let _ = d.set_item("code", code);
            let _ = d.set_item("message", message.clone());
        }
    }
    d.into()
}
#[pyfunction]
#[pyo3(name = "agent_encode")]
fn agent_encode(op: &str, args: Vec<Vec<u8>>) -> PyResult<String> {
    if op.is_empty() || !op.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') {
        return Err(PyValueError::new_err(format!("invalid operation name: {op}")));
    }
    Ok(Request::new(op, args).encode())
}
#[pyfunction]
#[pyo3(name = "agent_decode")]
fn agent_decode(py: Python<'_>, line: &str) -> PyResult<PyObject> {
    let r = Response::decode(line).map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(response_dict(py, &r))
}
#[pyfunction]
#[pyo3(name = "agent_decode_request")]
fn agent_decode_request(py: Python<'_>, line: &str) -> PyResult<PyObject> {
    let r = Request::decode(line).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let d = PyDict::new(py);
    let _ = d.set_item("op", r.op);
    let _ = d.set_item("args", r.args);
    Ok(d.into())
}
#[pyfunction]
#[pyo3(name = "agent_parse_meta")]
fn agent_parse_meta(py: Python<'_>, meta: &str) -> PyResult<PyObject> {
    let d = PyDict::new(py);
    for (k, v) in yamato_core::agent::parse_meta(meta) {
        d.set_item(k, v)?;
    }
    Ok(d.into())
}
#[pyfunction]
#[pyo3(name = "qemu_command")]
fn qemu_command(spec: &Bound<'_, PyAny>) -> PyResult<Vec<String>> {
    let spec: qemu::MachineSpec = serde_json::from_value(to_json(spec)?)
        .map_err(|e| PyValueError::new_err(format!("invalid MachineSpec: {e}")))?;
    qemu::build_command(&spec).map_err(PyValueError::new_err)
}
fn to_json(v: &Bound<'_, PyAny>) -> PyResult<serde_json::Value> {
    let text: String = v.py().import("json")?.call_method1("dumps", (v,))?.extract()?;
    serde_json::from_str(&text).map_err(|e| PyValueError::new_err(e.to_string()))
}
#[pyfunction]
#[pyo3(name = "qemu_spec_template")]
fn qemu_spec_template(arch: &str) -> PyResult<String> {
    if !matches!(arch, "mipsel" | "mipseb" | "armel") {
        return Err(PyValueError::new_err(format!("unsupported arch: {arch}")));
    }
    let spec = qemu::MachineSpec {
        arch: arch.into(),
        qemu: String::new(),
        kernel: String::new(),
        initramfs: String::new(),
        disks: vec![],
        share: None,
        cmdline: vec![],
        mem_mb: 256,
        smp: 1,
        cpu: None,
        nics: 1,
        net_restrict: true,
        hostfwd: vec![],
        gdb_port: None,
        serial_socket: String::new(),
        serial_log: None,
        qmp_socket: String::new(),
        agent_socket: None,
        pid_file: None,
        extra: vec![],
    };
    serde_json::to_string_pretty(&spec).map_err(|e| PyValueError::new_err(e.to_string()))
}
#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_function(wrap_pyfunction!(elf_info, m)?)?;
    m.add_function(wrap_pyfunction!(scan_elfs, m)?)?;
    m.add_function(wrap_pyfunction!(elf_fix_sections, m)?)?;
    m.add_function(wrap_pyfunction!(cpio_pack_dir, m)?)?;
    m.add_function(wrap_pyfunction!(cpio_build, m)?)?;
    m.add_function(wrap_pyfunction!(cpio_join, m)?)?;
    m.add_function(wrap_pyfunction!(agent_encode, m)?)?;
    m.add_function(wrap_pyfunction!(agent_decode, m)?)?;
    m.add_function(wrap_pyfunction!(agent_decode_request, m)?)?;
    m.add_function(wrap_pyfunction!(agent_parse_meta, m)?)?;
    m.add_function(wrap_pyfunction!(qemu_command, m)?)?;
    m.add_function(wrap_pyfunction!(qemu_spec_template, m)?)?;
    Ok(())
}
