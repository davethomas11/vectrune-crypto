//! Vectrune native ABI for cryptographic operations and field encryption.

mod primitives;

use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{
    ffi::c_void,
    io::{BufRead, BufReader, Read, Write},
    panic::catch_unwind,
    process::{Child, Command, Stdio},
    ptr, slice,
    sync::mpsc,
    thread::{self, JoinHandle},
    time::Duration,
};

const MAX_FRAME: usize = 1024 * 1024;
const ABI_INPUT_LIMIT: usize = 8 * MAX_FRAME;
const WORKER: &str = include_str!("../python/worker.py");
const ACTIONS: &[&str] = &[
    "crypto.encrypt",
    "crypto.decrypt",
    "crypto.sha256",
    "crypto.random_token",
    "crypto.hmac_sha256",
    "crypto.verify_hmac_sha256",
];

#[repr(C)]
pub struct Buffer {
    data: *mut u8,
    len: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    cryptographer: Option<Map<String, Value>>,
    crypto: Option<primitives::Settings>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    action: String,
    input: Value,
    version: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Execution {
    action: String,
    input: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    ok: bool,
    result: Option<Value>,
}

enum Instance {
    Discovery,
    Cryptographer(Option<Worker>),
    Crypto(primitives::Primitives),
}

enum ExchangeError {
    InvalidRequest,
    Unavailable,
}

struct Worker {
    child: Child,
    input: Option<mpsc::Sender<Vec<u8>>>,
    output: mpsc::Receiver<Reply>,
    io: Option<JoinHandle<()>>,
    timeout: Duration,
}

impl Worker {
    fn start(mut settings: Map<String, Value>) -> Result<Self, ()> {
        let python = settings.remove("python");
        let python = match &python {
            None => "python3",
            Some(Value::String(path)) if !path.is_empty() => path,
            _ => return Err(()),
        };
        let timeout_ms = match settings.remove("worker_timeout_ms") {
            None => 20_000,
            Some(value) => value
                .as_u64()
                .filter(|value| (1000..=60_000).contains(value))
                .ok_or(())?,
        };
        let mut child = Command::new(python)
            .args(["-I", "-u", "-c", WORKER])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| ())?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let mut stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
        let (input, requests) = mpsc::channel::<Vec<u8>>();
        let (replies, output) = mpsc::channel();
        let io = thread::Builder::new()
            .name("vectrune-crypto-io".into())
            .spawn(move || {
                for request in requests {
                    if stdin.write_all(&request).is_err()
                        || stdin.write_all(b"\n").is_err()
                        || stdin.flush().is_err()
                    {
                        break;
                    }
                    let mut line = Vec::new();
                    let read = (&mut stdout)
                        .take((MAX_FRAME + 1) as u64)
                        .read_until(b'\n', &mut line);
                    if read.is_err() || line.len() > MAX_FRAME || line.last() != Some(&b'\n') {
                        break;
                    }
                    let Ok(reply) = serde_json::from_slice(&line) else {
                        break;
                    };
                    if replies.send(reply).is_err() {
                        break;
                    }
                }
            });
        let io = match io {
            Ok(io) => io,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(());
            }
        };
        let worker = Self {
            child,
            input: Some(input),
            output,
            io: Some(io),
            timeout: Duration::from_millis(timeout_ms),
        };
        let init = worker.exchange(&Value::Object(settings)).map_err(|_| ())?;
        if init.ok && init.result.is_none() {
            Ok(worker)
        } else {
            Err(())
        }
    }

    fn exchange(&self, request: &Value) -> Result<Reply, ExchangeError> {
        let bytes = serde_json::to_vec(request).map_err(|_| ExchangeError::InvalidRequest)?;
        if bytes.len() >= MAX_FRAME {
            return Err(ExchangeError::InvalidRequest);
        }
        self.input
            .as_ref()
            .ok_or(ExchangeError::Unavailable)?
            .send(bytes)
            .map_err(|_| ExchangeError::Unavailable)?;
        self.output
            .recv_timeout(self.timeout)
            .map_err(|_| ExchangeError::Unavailable)
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        drop(self.input.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(io) = self.io.take() {
            let _ = io.join();
        }
    }
}

impl Instance {
    fn create(config: Config) -> Result<Self, ()> {
        match (config.cryptographer, config.crypto) {
            (None, None) => Ok(Self::Discovery),
            (Some(settings), None) => Ok(Self::Cryptographer(Some(Worker::start(settings)?))),
            (None, Some(settings)) => Ok(Self::Crypto(primitives::Primitives::new(settings)?)),
            (Some(_), Some(_)) => Err(()),
        }
    }

    fn execute(&mut self, execution: Execution) -> Option<Value> {
        let action = execution.action.as_str();
        if !ACTIONS.contains(&action) {
            return None;
        }
        let result = match self {
            Self::Crypto(primitives) => primitives.execute(action, &execution.input),
            Self::Cryptographer(worker) => {
                let operation = match action {
                    "crypto.encrypt" => "encrypt",
                    "crypto.decrypt" => "decrypt",
                    _ => return Some(json!({"outcome": "failed"})),
                };
                if !execution.input.is_object() {
                    return Some(json!({"outcome": "failed"}));
                }
                let input = json!({"operation": operation, "payload": execution.input});
                match worker.as_ref().map(|worker| worker.exchange(&input)) {
                    Some(Ok(Reply {
                        ok: true,
                        result: Some(result),
                    })) if result.is_object() => Some(result),
                    None
                    | Some(
                        Ok(Reply {
                            ok: false,
                            result: None,
                        })
                        | Err(ExchangeError::InvalidRequest),
                    ) => None,
                    _ => {
                        // A timeout or protocol failure invalidates the worker.
                        *worker = None;
                        None
                    }
                }
            }
            Self::Discovery => None,
        };
        Some(match result {
            Some(result) => json!({"outcome": "acknowledged", "result": result}),
            None => json!({"outcome": "failed"}),
        })
    }

    fn invoke(&mut self, request: Request) -> Option<Value> {
        if request.version != 1 {
            return None;
        }
        match request.action.as_str() {
            "extension.describe" if request.input.is_null() => Some(json!({
                "version": 1, "owner": "crypto", "sections": ["Cryptographer", "Crypto"],
                "actions": ACTIONS, "execution": 1
            })),
            "extension.execute" => self.execute(serde_json::from_value(request.input).ok()?),
            _ => None,
        }
    }
}

unsafe fn input<'a>(data: *const u8, len: usize) -> Option<&'a [u8]> {
    if data.is_null() || len > ABI_INPUT_LIMIT {
        return None;
    }
    Some(slice::from_raw_parts(data, len))
}

unsafe fn reply(out: *mut Buffer, value: Value) {
    let bytes = value.to_string().into_bytes().into_boxed_slice();
    let len = bytes.len();
    *out = Buffer {
        data: Box::into_raw(bytes).cast(),
        len,
    };
}

#[no_mangle]
pub extern "C" fn vectrune_extension_abi_version() -> u32 {
    1
}

/// # Safety
/// The pointers and buffer length must satisfy the Vectrune extension ABI.
#[no_mangle]
pub unsafe extern "C" fn vectrune_extension_create(
    data: *const u8,
    len: usize,
    instance: *mut *mut c_void,
    out: *mut Buffer,
) -> i32 {
    if instance.is_null() || out.is_null() {
        return 1;
    }
    *instance = ptr::null_mut();
    match catch_unwind(|| {
        let config: Config = serde_json::from_slice(input(data, len)?).ok()?;
        Instance::create(config).ok()
    }) {
        Ok(Some(value)) => {
            *instance = Box::into_raw(Box::new(value)).cast();
            reply(out, Value::Null);
            0
        }
        _ => {
            reply(
                out,
                json!({"error":"invalid crypto configuration, key file, or Python worker"}),
            );
            1
        }
    }
}

/// # Safety
/// The pointers, buffer length and instance lifetime must satisfy the extension ABI.
#[no_mangle]
pub unsafe extern "C" fn vectrune_extension_invoke(
    instance: *mut c_void,
    data: *const u8,
    len: usize,
    out: *mut Buffer,
) -> i32 {
    if instance.is_null() || out.is_null() {
        return 1;
    }
    match catch_unwind(|| {
        let request = serde_json::from_slice(input(data, len)?).ok()?;
        (&mut *instance.cast::<Instance>()).invoke(request)
    }) {
        Ok(Some(value)) => {
            reply(out, value);
            0
        }
        _ => {
            reply(out, json!({"error":"invalid crypto request"}));
            1
        }
    }
}

/// # Safety
/// The buffer must have been returned by this library and released once.
#[no_mangle]
pub unsafe extern "C" fn vectrune_extension_free(out: Buffer) {
    if !out.data.is_null() {
        drop(Box::from_raw(ptr::slice_from_raw_parts_mut(
            out.data, out.len,
        )));
    }
}

/// # Safety
/// The instance must have been created by this library and be inactive.
#[no_mangle]
pub unsafe extern "C" fn vectrune_extension_destroy(instance: *mut c_void) {
    if !instance.is_null() {
        drop(Box::from_raw(instance.cast::<Instance>()));
    }
}
