//! BIT Desktop — Rune UI (`ui-rune/`).
//!
//! Spawns `bit_core.exe` inside a Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)
//! with a 32-byte OS CSPRNG bearer token (`BCryptGenRandom`), stores the provider API key
//! exclusively in Windows Credential Manager (`cred.rs`), talks to `bit_core` over `127.0.0.1`
//! with incremental SSE streaming + real Cancel, and renders a floating liquid-glass sidebar
//! matching Android `E:\bit` (`BitGlassStyle.kt`, `GlassSurface.kt`, `Color.kt`, `Shape.kt`).

mod cred;
mod json_lite;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use json_lite::{escape_json, parse_json};
use rune::tok::type_;
use rune::{
    App, AppSpec, BackdropBlur, Color, Cx, El, Key, KeyEvent, ScrollSpec, TextEdit, TextStyle, Tx,
    Waker, col, el, oklch, oklcha, row, text, text_input,
};

const SIDEBAR_W: f32 = 256.0;
const SESSION_ID: &str = "default";

// Exact BIT Android palette tokens from E:\bit\app\src\main\java\com\bit\ui\theme\Color.kt
const BG_BASE: u32 = 0x120F0E;
const BG_SURFACE: u32 = 0x181715;
const BG_SURFACE_ALT: u32 = 0x211E1A;
const BORDER_HAIR: u32 = 0x2A2520;
const TEXT_PRI: u32 = 0xEDE9E2;
const TEXT_SEC: u32 = 0xB8B3A8;
const TEXT_MUTED: u32 = 0x8F8B81;
const ACCENT: u32 = 0xE4A65A;
const ON_ACCENT: u32 = 0x2B1A06;
const SUCCESS: u32 = 0x9BCF6B;
const DANGER: u32 = 0xD96B5C;

// Exact Android glass tokens from BitGlassStyle.kt, GlassSurface.kt (LiquidGlassTokens), Shape.kt.
const GLASS_BLUR_SIGMA: f32 = 24.0;      // LiquidGlassTokens.SheetBlurRadius = 24.dp
const GLASS_TINT_ALPHA: u8 = 0x14;       // LiquidGlassTokens.TintAlphaDark = 0.08f (20/255)
const GLASS_FALLBACK_ALPHA: f32 = 1.0;   // 100% opaque solid fallback (Phase 1 requirement)
const GLASS_RIM_TOP_ALPHA: u8 = 0x2E;    // LiquidGlassTokens.RimHighlightAlphaStart = 0.18f
const GLASS_RIM_BOT_ALPHA: u8 = 0x0D;    // LiquidGlassTokens.RimHighlightAlphaEnd = 0.05f
const GLASS_EDGE_ALPHA: u8 = 0x26;       // BitGlassStyle.glassEdge = Color(0x26FFFFFF)
const GLASS_RADIUS: f32 = 16.0;          // BitShapes.large = 16.dp

fn hex(rgb: u32, a: f32) -> Color {
    let r = ((rgb >> 16) & 0xFF) as u8;
    let g = ((rgb >> 8) & 0xFF) as u8;
    let b = (rgb & 0xFF) as u8;
    let a_u8 = (a.clamp(0.0, 1.0) * 255.0).round() as u8;
    Color::srgba_u8(r, g, b, a_u8)
}

// ── Windows Job Object (kill-on-close) & BCryptGenRandom CSPRNG ─────────────────────────────

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    type Handle = *mut c_void;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(security_attrs: *const c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            info_class: u32,
            info: *const c_void,
            info_len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(
            alg: *mut c_void,
            buffer: *mut u8,
            buffer_len: u32,
            flags: u32,
        ) -> i32;
    }

    pub struct KillOnCloseJob(Handle);

    unsafe impl Send for KillOnCloseJob {}
    unsafe impl Sync for KillOnCloseJob {}

    impl KillOnCloseJob {
        pub fn new() -> Result<Self, String> {
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() {
                return Err(format!("CreateJobObjectW failed: {}", std::io::Error::last_os_error()));
            }
            let mut info = JobObjectExtendedLimitInformation::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = unsafe {
                SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                unsafe { CloseHandle(job) };
                return Err(format!("SetInformationJobObject failed: {err}"));
            }
            Ok(Self(job))
        }

        pub fn assign(&self, child: &Child) -> Result<(), String> {
            let proc_handle = child.as_raw_handle().cast::<c_void>();
            let ok = unsafe { AssignProcessToJobObject(self.0, proc_handle) };
            if ok == 0 {
                return Err(format!(
                    "AssignProcessToJobObject failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(())
        }
    }

    impl Drop for KillOnCloseJob {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
                self.0 = std::ptr::null_mut();
            }
        }
    }

    pub fn os_random_hex_token() -> Result<String, String> {
        let mut bytes = [0u8; 32];
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(format!("BCryptGenRandom failed with NTSTATUS 0x{status:08x}"));
        }
        let mut out = String::with_capacity(64);
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        Ok(out)
    }
}

// ── Non-secret UI prefs (base_url, model only — NEVER the API key) ──────────────────────────

fn prefs_path() -> PathBuf {
    let dir = std::env::var_os("BIT_DATA_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("BITDesktop")))
        .unwrap_or_else(|| PathBuf::from("."));
    dir.join("ui_settings.json")
}

fn load_prefs() -> (String, String) {
    let Ok(raw) = fs::read_to_string(prefs_path()) else {
        return (String::new(), String::new());
    };
    let Some(v) = parse_json(&raw) else {
        return (String::new(), String::new());
    };
    let base = v.get("base_url").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let model = v.get("model").and_then(|x| x.as_str()).unwrap_or("").to_string();
    (base, model)
}

fn save_prefs(base_url: &str, model: &str) -> Result<(), String> {
    let path = prefs_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir: {e}"))?;
    }
    let body = format!(
        "{{\"base_url\":\"{}\",\"model\":\"{}\"}}",
        escape_json(base_url),
        escape_json(model)
    );
    fs::write(&path, body).map_err(|e| format!("write settings: {e}"))
}

// ── Localhost HTTP client to bit_core ───────────────────────────────────────────────────────

#[derive(Clone)]
struct CoreConn {
    port: u16,
    token: String,
    _job: Arc<win::KillOnCloseJob>,
    child: Arc<Mutex<Option<Child>>>,
}

impl std::fmt::Debug for CoreConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreConn").field("port", &self.port).finish()
    }
}

impl Drop for CoreConn {
    fn drop(&mut self) {
        let _ = core_request(self.port, &self.token, "POST", "/shutdown", "");
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut c) = guard.take() {
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    if matches!(c.try_wait(), Ok(Some(_))) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

fn core_request(
    port: u16,
    token: &str,
    method: &str,
    path: &str,
    body: &str,
) -> Result<(u16, String), String> {
    let mut s = TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| format!("connect 127.0.0.1:{port}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).map_err(|e| format!("send: {e}"))?;
    s.flush().ok();

    let mut raw = String::new();
    s.read_to_string(&mut raw).map_err(|e| format!("read: {e}"))?;
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, resp_body.to_string()))
}

#[cfg(test)]
fn extract_json_token(data: &str) -> Option<String> {
    let v = parse_json(data)?;
    v.get("token").and_then(|t| t.as_str()).map(|s| s.to_string())
}

#[derive(Clone, Debug)]
struct ChatMsg {
    role: String,
    text: String,
    incomplete: bool,
    reason: String,
}

fn parse_sessions(body: &str, session_id: &str) -> Vec<ChatMsg> {
    let Some(root) = parse_json(body) else {
        return Vec::new();
    };
    let Some(sessions) = root.get("sessions").and_then(|s| s.as_arr()) else {
        return Vec::new();
    };
    let Some(sess) = sessions
        .iter()
        .find(|s| s.get("id").and_then(|i| i.as_str()) == Some(session_id))
    else {
        return Vec::new();
    };
    let Some(msgs) = sess.get("messages").and_then(|m| m.as_arr()) else {
        return Vec::new();
    };
    msgs.iter()
        .map(|m| {
            let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("assistant").to_string();
            let text = m.get("text").and_then(|t| t.as_str()).unwrap_or("").to_string();
            let st = m.get("status").and_then(|s| s.as_str()).unwrap_or("complete");
            let reason = m.get("reason").and_then(|r| r.as_str()).unwrap_or("done").to_string();
            ChatMsg {
                role,
                text,
                incomplete: st != "complete",
                reason,
            }
        })
        .collect()
}

// ── App state & background events ───────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Chat,
    Settings,
}

enum CoreEvent {
    Ready { conn: CoreConn, has_key: bool, history: Vec<ChatMsg>, config_note: String },
    Delta(String),
    ChatDone { complete: bool, reason: String },
    ConfigApplied { has_key: bool, note: String },
    Error(String),
}

struct State {
    tab: Tab,
    glass: bool,
    status: String,
    port: Option<u16>,
    has_key: bool,
    settings_note: String,
    messages: Vec<ChatMsg>,
    composer: TextEdit,
    base_url_input: TextEdit,
    model_input: TextEdit,
    api_key_input: TextEdit,
    conn: Option<CoreConn>,
    rx: Option<Receiver<CoreEvent>>,
    waker: Option<Waker>,
    is_streaming: bool,
    headless_scene: bool,
}

impl Default for State {
    fn default() -> Self {
        let (base_url, model) = load_prefs();
        Self {
            tab: Tab::Chat,
            glass: true,
            status: "Starting bit_core...".to_string(),
            port: None,
            has_key: false,
            settings_note: "API key is stored only in Windows Credential Manager.".to_string(),
            messages: Vec::new(),
            composer: TextEdit::new(""),
            base_url_input: TextEdit::new(&base_url),
            model_input: TextEdit::new(&model),
            api_key_input: TextEdit::new(""),
            conn: None,
            rx: None,
            waker: None,
            is_streaming: false,
            headless_scene: false,
        }
    }
}

fn find_core_exe() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        let candidates = [
            exe.parent().map(|p| p.join("bit_core.exe")),
            exe.parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .map(|p| p.join("bit_core.exe")),
        ];
        for c in candidates.into_iter().flatten() {
            if c.exists() {
                return Some(c);
            }
        }
    }
    let fallback = PathBuf::from(r"D:\Bit-Desktop\bit_core.exe");
    fallback.exists().then_some(fallback)
}

fn push_config_to_core(port: u16, token: &str, base_url: &str, model: &str, api_key: Option<&str>) -> Result<bool, String> {
    let body = match api_key {
        Some(k) => format!(
            "{{\"base_url\":\"{}\",\"model\":\"{}\",\"api_key\":\"{}\"}}",
            escape_json(base_url),
            escape_json(model),
            escape_json(k)
        ),
        None => format!(
            "{{\"base_url\":\"{}\",\"model\":\"{}\"}}",
            escape_json(base_url),
            escape_json(model)
        ),
    };
    let (status, resp) = core_request(port, token, "POST", "/config", &body)?;
    if status != 200 {
        return Err(format!("POST /config returned HTTP {status}: {resp}"));
    }
    let has_key = parse_json(&resp)
        .and_then(|v| v.get("has_key").and_then(|b| b.as_bool()))
        .unwrap_or(false);
    Ok(has_key)
}

fn setup(s: &mut State, waker: Waker) {
    s.waker = Some(waker.clone());
    if s.headless_scene {
        return;
    }
    let (tx, rx) = mpsc::channel::<CoreEvent>();
    s.rx = Some(rx);
    let (saved_base, saved_model) = load_prefs();

    thread::spawn(move || {
        let Some(exe) = find_core_exe() else {
            let _ = tx.send(CoreEvent::Error("bit_core.exe not found".to_string()));
            waker();
            return;
        };
        let job = match win::KillOnCloseJob::new() {
            Ok(j) => Arc::new(j),
            Err(e) => {
                let _ = tx.send(CoreEvent::Error(e));
                waker();
                return;
            }
        };
        let token = match win::os_random_hex_token() {
            Ok(t) => t,
            Err(e) => {
                let _ = tx.send(CoreEvent::Error(e));
                waker();
                return;
            }
        };
        let mut child = match Command::new(&exe)
            .env("BIT_CORE_TOKEN", &token)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                let _ = tx.send(CoreEvent::Error(format!("spawn {}: {e}", exe.display())));
                waker();
                return;
            }
        };
        if let Err(e) = job.assign(&child) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = tx.send(CoreEvent::Error(e));
            waker();
            return;
        }

        let ready_line = child.stdout.take().and_then(|stdout| {
            let mut r = BufReader::new(stdout);
            let mut buf = String::new();
            r.read_line(&mut buf).ok()?;
            Some(buf)
        });
        let Some(port) = ready_line.as_deref().and_then(|l| {
            l.split_whitespace()
                .find_map(|p| p.strip_prefix("port="))
                .and_then(|v| v.parse::<u16>().ok())
        }) else {
            let _ = child.kill();
            let _ = child.wait();
            let _ = tx.send(CoreEvent::Error(format!("bad ready line: {ready_line:?}")));
            waker();
            return;
        };

        let conn = CoreConn {
            port,
            token: token.clone(),
            _job: job,
            child: Arc::new(Mutex::new(Some(child))),
        };

        // Explicit test hook to verify Windows Job Object kills bit_core on process crash.
        if std::env::var_os("BIT_RUNE_CRASH_AFTER_READY").is_some() {
            let _ = tx.send(CoreEvent::Ready {
                conn,
                has_key: false,
                history: Vec::new(),
                config_note: String::new(),
            });
            waker();
            thread::sleep(Duration::from_millis(300));
            std::process::abort();
        }

        // Load API key from Windows Credential Manager (never from files or CLI args).
        let (has_key, config_note) = match cred::load_api_key() {
            Ok(key_opt) => {
                let present = key_opt.as_deref().is_some_and(|k| !k.is_empty());
                if !saved_base.is_empty() || !saved_model.is_empty() || present {
                    match push_config_to_core(port, &token, &saved_base, &saved_model, key_opt.as_deref()) {
                        Ok(hk) => (hk, if hk { "Key loaded from Windows Credential Manager.".into() } else { "No API key stored.".into() }),
                        Err(e) => (present, format!("Config sync warning: {e}")),
                    }
                } else {
                    (false, "Configure Base URL, Model, and API Key in Settings.".into())
                }
            }
            Err(e) => (false, format!("Credential Manager error: {e}")),
        };

        // Reload persisted chat history from core's append-only JSONL event log.
        let history = match core_request(port, &token, "GET", "/sessions", "") {
            Ok((200, body)) => parse_sessions(&body, SESSION_ID),
            _ => Vec::new(),
        };

        let _ = tx.send(CoreEvent::Ready { conn, has_key, history, config_note });
        waker();
    });
}

fn poll(s: &mut State, _now: f64, _tx: &mut Tx) -> bool {
    let mut changed = false;
    let mut events = Vec::new();
    if let Some(rx) = &s.rx {
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }
    }
    for ev in events {
        changed = true;
        match ev {
            CoreEvent::Ready { conn, has_key, history, config_note } => {
                s.port = Some(conn.port);
                s.has_key = has_key;
                s.settings_note = config_note;
                let count = history.len();
                s.messages = history;
                s.status = format!(
                    "Ready · 127.0.0.1:{} · {count} messages loaded",
                    conn.port
                );
                s.conn = Some(conn);
            }
            CoreEvent::Delta(tok) => {
                if let Some(last) = s.messages.last_mut() {
                    if last.role == "assistant" {
                        last.text.push_str(&tok);
                    }
                }
            }
            CoreEvent::ChatDone { complete, reason } => {
                s.is_streaming = false;
                if let Some(last) = s.messages.last_mut() {
                    if last.role == "assistant" {
                        last.incomplete = !complete;
                        last.reason = reason.clone();
                    }
                }
                s.status = if complete {
                    "Done · saved to session log".to_string()
                } else {
                    format!("Incomplete ({reason}) · saved to session log")
                };
            }
            CoreEvent::ConfigApplied { has_key, note } => {
                s.has_key = has_key;
                s.settings_note = note;
            }
            CoreEvent::Error(e) => {
                s.is_streaming = false;
                s.status = format!("Error: {e}");
            }
        }
    }
    changed
}

fn send_chat(s: &mut State) {
    let prompt = s.composer.text.trim().to_string();
    if prompt.is_empty() || s.is_streaming {
        return;
    }
    let (Some(conn), Some(waker)) = (s.conn.clone(), s.waker.clone()) else {
        s.status = "bit_core is not ready yet".to_string();
        return;
    };
    s.composer.replace_text("");
    s.messages.push(ChatMsg {
        role: "user".to_string(),
        text: prompt.clone(),
        incomplete: false,
        reason: "done".to_string(),
    });
    s.messages.push(ChatMsg {
        role: "assistant".to_string(),
        text: String::new(),
        incomplete: false,
        reason: "streaming".to_string(),
    });
    s.is_streaming = true;
    s.status = "Streaming from provider via bit_core...".to_string();

    let (tx, rx) = mpsc::channel::<CoreEvent>();
    s.rx = Some(rx);

    thread::spawn(move || {
        let res = (|| -> Result<(bool, String), String> {
            let mut stream = TcpStream::connect(("127.0.0.1", conn.port))
                .map_err(|e| format!("connect: {e}"))?;
            stream.set_read_timeout(Some(Duration::from_secs(120))).ok();
            let body = format!(
                "{{\"session\":\"{}\",\"message\":\"{}\"}}",
                escape_json(SESSION_ID),
                escape_json(&prompt)
            );
            let req = format!(
                "POST /chat HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                conn.port, conn.token, body.len()
            );
            stream.write_all(req.as_bytes()).map_err(|e| format!("send: {e}"))?;
            stream.flush().ok();

            let mut reader = BufReader::new(stream);
            let mut status_line = String::new();
            reader.read_line(&mut status_line).map_err(|e| format!("read status: {e}"))?;
            if !status_line.contains(" 200 ") {
                return Err(format!("POST /chat failed: {}", status_line.trim()));
            }
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).map_err(|e| format!("read header: {e}"))?;
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }

            let mut complete = false;
            let mut reason = "interrupted".to_string();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).map_err(|e| format!("read sse: {e}"))?;
                if n == 0 {
                    break;
                }
                let trimmed = line.trim();
                if let Some(data) = trimmed.strip_prefix("data: ") {
                    if data == "[DONE]" {
                        break;
                    }
                    if let Some(v) = parse_json(data) {
                        if v.get("done").and_then(|d| d.as_bool()) == Some(true) {
                            complete = v.get("status").and_then(|s| s.as_str()) == Some("complete");
                            reason = v.get("reason").and_then(|r| r.as_str()).unwrap_or("interrupted").to_string();
                        } else if let Some(tok) = v.get("token").and_then(|t| t.as_str()) {
                            let _ = tx.send(CoreEvent::Delta(tok.to_string()));
                            waker();
                        }
                    }
                }
            }
            Ok((complete, reason))
        })();

        match res {
            Ok((complete, reason)) => {
                let _ = tx.send(CoreEvent::ChatDone { complete, reason });
            }
            Err(e) => {
                let _ = tx.send(CoreEvent::ChatDone { complete: false, reason: e });
            }
        }
        waker();
    });
}

fn cancel_chat(s: &mut State) {
    let Some(conn) = s.conn.clone() else {
        return;
    };
    s.status = "Cancelling upstream request...".to_string();
    thread::spawn(move || {
        let _ = core_request(conn.port, &conn.token, "POST", "/cancel", "");
    });
}

fn save_settings(s: &mut State) {
    let base = s.base_url_input.text.trim().to_string();
    let model = s.model_input.text.trim().to_string();
    let new_key = s.api_key_input.text.trim().to_string();
    // Wipe in-memory field immediately so secrets don't linger in UI state.
    s.api_key_input.replace_text("");

    if let Err(e) = save_prefs(&base, &model) {
        s.settings_note = format!("Failed to save settings: {e}");
        return;
    }

    let key_to_send = if !new_key.is_empty() {
        if let Err(e) = cred::save_api_key(&new_key) {
            s.settings_note = format!("Credential Manager write failed: {e}");
            return;
        }
        Some(new_key)
    } else {
        cred::load_api_key().ok().flatten()
    };

    let (Some(conn), Some(waker)) = (s.conn.clone(), s.waker.clone()) else {
        s.has_key = key_to_send.as_deref().is_some_and(|k| !k.is_empty());
        s.settings_note = "Saved locally; will sync once bit_core is ready.".to_string();
        return;
    };
    let (tx, rx) = mpsc::channel::<CoreEvent>();
    s.rx = Some(rx);
    thread::spawn(move || {
        let ev = match push_config_to_core(conn.port, &conn.token, &base, &model, key_to_send.as_deref()) {
            Ok(hk) => CoreEvent::ConfigApplied {
                has_key: hk,
                note: if hk {
                    "Saved. API key stored in Windows Credential Manager.".to_string()
                } else {
                    "Saved (no API key stored).".to_string()
                },
            },
            Err(e) => CoreEvent::ConfigApplied {
                has_key: false,
                note: format!("Failed to apply config to bit_core: {e}"),
            },
        };
        let _ = tx.send(ev);
        waker();
    });
}

fn delete_key(s: &mut State) {
    s.api_key_input.replace_text("");
    if let Err(e) = cred::delete_api_key() {
        s.settings_note = format!("Credential Manager delete failed: {e}");
        return;
    }
    let base = s.base_url_input.text.trim().to_string();
    let model = s.model_input.text.trim().to_string();
    let (Some(conn), Some(waker)) = (s.conn.clone(), s.waker.clone()) else {
        s.has_key = false;
        s.settings_note = "API key deleted from Windows Credential Manager.".to_string();
        return;
    };
    let (tx, rx) = mpsc::channel::<CoreEvent>();
    s.rx = Some(rx);
    thread::spawn(move || {
        let ev = match push_config_to_core(conn.port, &conn.token, &base, &model, Some("")) {
            Ok(_) => CoreEvent::ConfigApplied {
                has_key: false,
                note: "API key deleted from Windows Credential Manager and core memory.".to_string(),
            },
            Err(e) => CoreEvent::ConfigApplied {
                has_key: false,
                note: format!("Deleted from Credential Manager; core sync warning: {e}"),
            },
        };
        let _ = tx.send(ev);
        waker();
    });
}

// ── UI views ────────────────────────────────────────────────────────────────────────────────

fn bg_backdrop_strip(i: usize) -> El {
    let hues = [38.0, 130.0, 28.0, 52.0, 165.0, 18.0];
    let hue = hues[i % hues.len()];
    let bar_a = oklch(0.72, 0.16, hue);
    let bar_b = oklch(0.55, 0.14, (hue + 28.0) % 360.0);
    el().w_full().h(54.0).radius(12.0).gradient(bar_a, bar_b)
}

fn sidebar_item(label: &str, active: bool, target: Tab) -> El {
    let fill = if active { hex(ACCENT, 0.22) } else { Color::TRANSPARENT };
    let border = if active { hex(ACCENT, 0.40) } else { Color::TRANSPARENT };
    let fg = if active { hex(ACCENT, 1.0) } else { hex(TEXT_PRI, 0.92) };
    row()
        .w_full()
        .role("button")
        .hit()
        .px(12.0)
        .py(8.0)
        .radius(8.0)
        .fill(fill)
        .border(1.0, border)
        .on_press(move |s: &mut State| s.tab = target)
        .child(
            text(label)
                .font(TextStyle::new(13.5, if active { 600.0 } else { 500.0 }))
                .color(fg),
        )
}

fn msg_card(m: &ChatMsg) -> El {
    let is_user = m.role == "user";
    let card_fill = if is_user { hex(BG_SURFACE_ALT, 1.0) } else { hex(BG_SURFACE, 1.0) };
    let role_label = if is_user { "YOU" } else { "ASSISTANT" };
    let role_color = if is_user { hex(ACCENT, 1.0) } else { hex(SUCCESS, 1.0) };

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .center_y()
        .gap(8.0)
        .child(text(role_label).font(TextStyle::new(11.0, 700.0)).color(role_color));

    if m.incomplete {
        header = header.child(
            el().px(8.0)
                .py(2.0)
                .radius(8.0)
                .fill(hex(DANGER, 0.18))
                .border(1.0, hex(DANGER, 0.55))
                .child(
                    text(format!("INCOMPLETE · {}", m.reason))
                        .font(TextStyle::new(10.5, 650.0))
                        .color(hex(DANGER, 1.0)),
                ),
        );
    }

    let body_text = if m.text.is_empty() && !is_user {
        "..."
    } else {
        m.text.as_str()
    };

    col()
        .w_full()
        .min_w(0.0)
        .padding(14.0)
        .gap(6.0)
        .radius(12.0)
        .fill(card_fill)
        .border(1.0, hex(BORDER_HAIR, 1.0))
        .child(header)
        .child(
            text(body_text)
                .w_full()
                .wrap()
                .font(TextStyle::new(14.5, 450.0))
                .color(hex(TEXT_PRI, 1.0)),
        )
}

fn chat_view(s: &State) -> El {
    let header = row()
        .w_full()
        .min_w(0.0)
        .center_y()
        .gap(10.0)
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("BIT · Chat")
                        .font(TextStyle::new(17.0, 650.0))
                        .color(hex(TEXT_PRI, 1.0)),
                )
                .child(
                    text(&s.status)
                        .wrap()
                        .font(TextStyle::new(12.0, 500.0))
                        .color(hex(TEXT_MUTED, 1.0)),
                ),
        )
        .child(
            el().px(10.0)
                .py(4.0)
                .radius(12.0)
                .fill(if s.is_streaming { hex(ACCENT, 0.2) } else { hex(SUCCESS, 0.16) })
                .border(1.0, if s.is_streaming { hex(ACCENT, 0.55) } else { hex(SUCCESS, 0.5) })
                .child(
                    text(if s.is_streaming { "STREAMING" } else { "READY" })
                        .font(TextStyle::new(11.0, 650.0))
                        .color(if s.is_streaming { hex(ACCENT, 1.0) } else { hex(SUCCESS, 1.0) }),
                ),
        );

    let msg_list = if s.messages.is_empty() {
        col()
            .w_full()
            .padding(24.0)
            .gap(6.0)
            .radius(12.0)
            .fill(hex(BG_SURFACE, 1.0))
            .border(1.0, hex(BORDER_HAIR, 1.0))
            .child(
                text("No messages yet")
                    .font(TextStyle::new(14.5, 600.0))
                    .color(hex(TEXT_PRI, 1.0)),
            )
            .child(
                text("Configure your OpenAI-compatible Base URL, Model, and API Key in Settings, then send a message.")
                    .wrap()
                    .font(type_::BODY)
                    .color(hex(TEXT_SEC, 1.0)),
            )
    } else {
        col().w_full().min_w(0.0).gap(10.0).children(s.messages.iter().map(msg_card))
    };

    let history_scroll = col()
        .key("chat-scroll")
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .instant_changes()
        .scroll(ScrollSpec { stick_bottom: true })
        .child(msg_list);

    let input_box = text_input(&s.composer, TextStyle::new(14.0, 450.0))
        .key("chat-composer")
        .label("Message")
        .single_line()
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .color(hex(TEXT_PRI, 1.0))
        .placeholder("Message BIT...", hex(TEXT_MUTED, 1.0))
        .on_edit(|s: &mut State| &mut s.composer)
        .on_submit(|s: &mut State, _tx: &mut Tx| send_chat(s));

    let action_btn = if s.is_streaming {
        el().key("btn-cancel")
            .role("button")
            .hit()
            .px(16.0)
            .py(9.0)
            .radius(8.0)
            .fill(hex(DANGER, 0.9))
            .on_press(|s: &mut State| cancel_chat(s))
            .child(text("Cancel").font(TextStyle::new(13.0, 650.0)).color(Color::WHITE))
    } else {
        el().key("btn-send")
            .role("button")
            .hit()
            .px(16.0)
            .py(9.0)
            .radius(8.0)
            .fill(hex(ACCENT, 1.0))
            .on_press(|s: &mut State| send_chat(s))
            .child(text("Send").font(TextStyle::new(13.0, 650.0)).color(hex(ON_ACCENT, 1.0)))
    };

    let composer_bar = row()
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(10.0)
        .radius(12.0)
        .fill(hex(BG_SURFACE_ALT, 1.0))
        .border(1.0, hex(BORDER_HAIR, 1.0))
        .center_y()
        .child(input_box)
        .child(action_btn);

    col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .pl(SIDEBAR_W + 24.0)
        .pr(24.0)
        .py(20.0)
        .gap(14.0)
        .child(header)
        .child(history_scroll)
        .child(composer_bar)
}

fn settings_field(
    label: &str,
    hint: &str,
    edit: &TextEdit,
    key: &'static str,
    secure: bool,
    lens: impl for<'a> Fn(&'a mut State) -> &'a mut TextEdit + 'static,
) -> El {
    let mut input = text_input(edit, TextStyle::new(14.0, 450.0))
        .key(key)
        .label(label)
        .single_line()
        .w_full()
        .color(hex(TEXT_PRI, 1.0))
        .placeholder(hint, hex(TEXT_MUTED, 1.0))
        .on_edit(lens);
    if secure {
        input = input.secure();
    }
    col()
        .w_full()
        .gap(6.0)
        .child(text(label).font(TextStyle::new(12.5, 600.0)).color(hex(TEXT_SEC, 1.0)))
        .child(
            el().w_full()
                .px(12.0)
                .py(10.0)
                .radius(8.0)
                .fill(hex(BG_SURFACE_ALT, 1.0))
                .border(1.0, hex(BORDER_HAIR, 1.0))
                .child(input),
        )
}

fn settings_view(s: &State) -> El {
    let key_badge = el()
        .px(10.0)
        .py(4.0)
        .radius(10.0)
        .fill(if s.has_key { hex(SUCCESS, 0.16) } else { hex(BG_SURFACE_ALT, 1.0) })
        .border(1.0, if s.has_key { hex(SUCCESS, 0.5) } else { hex(BORDER_HAIR, 1.0) })
        .child(
            text(if s.has_key { "KEY STORED (WinCred)" } else { "NO KEY STORED" })
                .font(TextStyle::new(11.0, 650.0))
                .color(if s.has_key { hex(SUCCESS, 1.0) } else { hex(TEXT_MUTED, 1.0) }),
        );

    let card = col()
        .w_full()
        .min_w(0.0)
        .padding(20.0)
        .gap(16.0)
        .radius(GLASS_RADIUS)
        .fill(hex(BG_SURFACE, 1.0))
        .border(1.0, hex(BORDER_HAIR, 1.0))
        .child(
            row()
                .w_full()
                .center_y()
                .gap(10.0)
                .child(
                    text("OpenAI-Compatible Provider")
                        .grow(1.0)
                        .font(TextStyle::new(16.0, 650.0))
                        .color(hex(TEXT_PRI, 1.0)),
                )
                .child(key_badge),
        )
        .child(settings_field(
            "Base URL",
            "https://api.openai.com/v1",
            &s.base_url_input,
            "settings-base-url",
            false,
            |s| &mut s.base_url_input,
        ))
        .child(settings_field(
            "Model",
            "gpt-4o-mini",
            &s.model_input,
            "settings-model",
            false,
            |s| &mut s.model_input,
        ))
        .child(settings_field(
            "API Key (Windows Credential Manager)",
            "Enter new key (leave blank to keep stored key)",
            &s.api_key_input,
            "settings-api-key",
            true,
            |s| &mut s.api_key_input,
        ))
        .child(
            row()
                .gap(10.0)
                .child(
                    el().key("btn-save-settings")
                        .role("button")
                        .hit()
                        .px(16.0)
                        .py(9.0)
                        .radius(8.0)
                        .fill(hex(ACCENT, 1.0))
                        .on_press(|s: &mut State| save_settings(s))
                        .child(text("Save & Apply").font(TextStyle::new(13.0, 650.0)).color(hex(ON_ACCENT, 1.0))),
                )
                .child(
                    el().key("btn-delete-key")
                        .role("button")
                        .hit()
                        .px(16.0)
                        .py(9.0)
                        .radius(8.0)
                        .fill(hex(BG_SURFACE_ALT, 1.0))
                        .border(1.0, hex(DANGER, 0.55))
                        .on_press(|s: &mut State| delete_key(s))
                        .child(text("Delete Key").font(TextStyle::new(13.0, 600.0)).color(hex(DANGER, 1.0))),
                )
                .child(
                    el().key("btn-glass")
                        .role("button")
                        .hit()
                        .px(14.0)
                        .py(9.0)
                        .radius(8.0)
                        .fill(hex(BG_SURFACE_ALT, 1.0))
                        .border(1.0, hex(BORDER_HAIR, 1.0))
                        .on_press(|s: &mut State| s.glass = !s.glass)
                        .child(
                            text(if s.glass { "Glass: ON" } else { "Glass: OFF (Solid 100%)" })
                                .font(TextStyle::new(13.0, 600.0))
                                .color(hex(TEXT_PRI, 1.0)),
                        ),
                ),
        )
        .child(
            text(&s.settings_note)
                .wrap()
                .font(TextStyle::new(12.0, 500.0))
                .color(hex(TEXT_SEC, 1.0)),
        );

    col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .pl(SIDEBAR_W + 24.0)
        .pr(24.0)
        .py(20.0)
        .gap(14.0)
        .child(text("Settings").font(TextStyle::new(17.0, 650.0)).color(hex(TEXT_PRI, 1.0)))
        .child(card)
        .child(
            text("Note: Blood's pure-Blood TLS stack is TLS 1.3 only (pre-alpha, unaudited). Remote http:// is blocked; loopback http:// is allowed for local providers and automated tests.")
                .wrap()
                .font(TextStyle::new(12.0, 450.0))
                .color(hex(TEXT_MUTED, 1.0)),
        )
}

fn view(s: &State, _cx: &mut Cx<State>) -> El {
    // High-contrast shapes behind the floating sidebar so blur is clearly visible.
    let accent_orb_1 = el()
        .pin(Some(-40.0), Some(30.0), None, None)
        .size(320.0, 320.0)
        .radius(160.0)
        .fill(oklcha(0.74, 0.17, 68.0, 0.58));
    let accent_orb_2 = el()
        .pin(Some(40.0), Some(260.0), None, None)
        .size(290.0, 290.0)
        .radius(145.0)
        .fill(oklcha(0.72, 0.16, 132.0, 0.48));
    let accent_orb_3 = el()
        .pin(Some(-20.0), Some(470.0), None, None)
        .size(260.0, 260.0)
        .radius(130.0)
        .fill(oklcha(0.68, 0.18, 28.0, 0.48));

    let under_strips = col()
        .pin(Some(18.0), Some(18.0), None, None)
        .w(SIDEBAR_W - 24.0)
        .gap(12.0)
        .children((0..9).map(bg_backdrop_strip));

    let main_panel = match s.tab {
        Tab::Chat => chat_view(s),
        Tab::Settings => settings_view(s),
    };

    let sidebar_base = col()
        .key("glass-sidebar")
        .pin(Some(12.0), Some(12.0), None, Some(12.0))
        .w(SIDEBAR_W - 12.0)
        .padding(14.0)
        .gap(8.0)
        .radius(GLASS_RADIUS);

    let sidebar_styled = if s.glass {
        let blur = BackdropBlur::new(GLASS_BLUR_SIGMA)
            .saturate(1.55)
            .contrast(1.06)
            .brightness(0.62);
        sidebar_base
            .backdrop_blur(blur)
            .fill(Color::srgba_u8(0xFF, 0xFF, 0xFF, GLASS_TINT_ALPHA))
            .border_gradient(
                1.0,
                Color::srgba_u8(0xFF, 0xFF, 0xFF, GLASS_RIM_TOP_ALPHA),
                Color::srgba_u8(0xFF, 0xFF, 0xFF, GLASS_RIM_BOT_ALPHA),
            )
    } else {
        sidebar_base
            .backdrop_blur(BackdropBlur::new(0.0))
            .fill(hex(BG_SURFACE, GLASS_FALLBACK_ALPHA))
            .border(1.0, Color::srgba_u8(0xFF, 0xFF, 0xFF, GLASS_EDGE_ALPHA))
    };

    let sidebar = sidebar_styled
        .child(
            row()
                .gap(10.0)
                .center_y()
                .pb(4.0)
                .child(
                    el().size(30.0, 30.0)
                        .radius(8.0)
                        .fill(hex(ACCENT, 1.0))
                        .center()
                        .child(text("B").font(TextStyle::new(15.0, 700.0)).color(hex(ON_ACCENT, 1.0))),
                )
                .child(
                    col()
                        .gap(1.0)
                        .child(text("BIT Desktop").font(TextStyle::new(15.5, 650.0)).color(hex(TEXT_PRI, 1.0)))
                        .child(
                            text(if s.glass { "Android Glass (σ24)" } else { "Solid Fallback (100%)" })
                                .font(TextStyle::new(11.0, 500.0))
                                .color(hex(TEXT_SEC, 0.9)),
                        ),
                ),
        )
        .child(sidebar_item("Chat", s.tab == Tab::Chat, Tab::Chat))
        .child(sidebar_item("Settings", s.tab == Tab::Settings, Tab::Settings))
        .child(
            el().key("sidebar-glass-toggle")
                .role("button")
                .hit()
                .w_full()
                .px(12.0)
                .py(7.0)
                .radius(8.0)
                .fill(hex(BG_BASE, 0.35))
                .border(1.0, Color::srgba_u8(0xFF, 0xFF, 0xFF, 0x1E))
                .on_press(|s: &mut State| s.glass = !s.glass)
                .child(
                    text(if s.glass { "Liquid Glass: ON" } else { "Liquid Glass: OFF" })
                        .font(TextStyle::new(12.0, 550.0))
                        .color(hex(TEXT_SEC, 1.0)),
                ),
        )
        .child(el().grow(1.0))
        .child(
            col()
                .key("sidebar-footer")
                .w_full()
                .padding(12.0)
                .gap(3.0)
                .radius(12.0)
                .fill(hex(BG_BASE, 0.72))
                .border(1.0, Color::srgba_u8(0xFF, 0xFF, 0xFF, 0x24))
                .child(text("Core Transport").font(TextStyle::new(11.0, 650.0)).color(hex(ACCENT, 1.0)))
                .child(
                    text(match s.port {
                        Some(p) => format!("127.0.0.1:{p}"),
                        None => "connecting...".to_string(),
                    })
                    .font(TextStyle::new(12.0, 500.0))
                    .color(hex(TEXT_PRI, 1.0)),
                )
                .child(
                    text("WinCred · Job Object · SSE")
                        .wrap()
                        .font(TextStyle::new(10.5, 400.0))
                        .color(hex(TEXT_SEC, 0.88)),
                ),
        );

    el().w_full()
        .h_full()
        .fill(hex(BG_BASE, 1.0))
        .child(accent_orb_1)
        .child(accent_orb_2)
        .child(accent_orb_3)
        .child(under_strips)
        .child(main_panel)
        .child(sidebar)
}

fn any_input_focused(s: &State) -> bool {
    s.composer.focused || s.base_url_input.focused || s.model_input.focused || s.api_key_input.focused
}

fn on_key(s: &mut State, ev: &KeyEvent, _tx: &mut Tx) -> bool {
    if any_input_focused(s) {
        return false;
    }
    match &ev.key {
        Key::Text(t) if t.eq_ignore_ascii_case("g") => {
            s.glass = !s.glass;
            true
        }
        _ => false,
    }
}

fn seed_snapshot(s: &mut State, glass: bool, tab: Tab) {
    s.headless_scene = true;
    s.glass = glass;
    s.tab = tab;
    s.port = Some(54999);
    s.has_key = true;
    s.status = "Ready · 127.0.0.1:54999 · 4 messages loaded".to_string();
    s.base_url_input = TextEdit::new("https://api.openai.com/v1");
    s.model_input = TextEdit::new("gpt-4o-mini");
    s.messages = vec![
        ChatMsg {
            role: "user".into(),
            text: "Remember code 7741.".into(),
            incomplete: false,
            reason: "done".into(),
        },
        ChatMsg {
            role: "assistant".into(),
            text: "Got it — I'll remember 7741.".into(),
            incomplete: false,
            reason: "done".into(),
        },
        ChatMsg {
            role: "user".into(),
            text: "Write a long poem about Windows 11.".into(),
            incomplete: false,
            reason: "done".into(),
        },
        ChatMsg {
            role: "assistant".into(),
            text: "Across the frosted glass of dawn,".into(),
            incomplete: true,
            reason: "cancelled".into(),
        },
    ];
}

fn main() {
    App::new(AppSpec::<State> {
        setup: Some(setup),
        poll: Some(poll),
        on_key: Some(on_key),
        scenes: &[
            ("glass", |s| seed_snapshot(s, true, Tab::Chat)),
            ("solid", |s| seed_snapshot(s, false, Tab::Chat)),
            ("settings", |s| seed_snapshot(s, true, Tab::Settings)),
        ],
        ..AppSpec::new("BIT Desktop · Rune UI", (1120.0, 720.0), State::default, view)
    })
    .prewarm_effects(true)
    .run();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcrypt_token_is_64_lowercase_hex_and_distinct() {
        let t1 = win::os_random_hex_token().expect("BCryptGenRandom token 1");
        let t2 = win::os_random_hex_token().expect("BCryptGenRandom token 2");
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert_ne!(t1, t2);
        assert!(t1.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }

    #[test]
    fn kill_on_close_job_object_creates_cleanly() {
        let _job = win::KillOnCloseJob::new().expect("CreateJobObjectW + SetInformationJobObject");
    }

    #[test]
    fn extract_json_token_handles_escapes() {
        assert_eq!(extract_json_token(r#"{"token":"BIT \"hi\"\n"}"#).as_deref(), Some("BIT \"hi\"\n"));
        assert_eq!(extract_json_token(r#"{"other":"x"}"#), None);
    }

    #[test]
    fn parse_sessions_marks_incomplete_messages() {
        let raw = r#"{"sessions":[{"id":"default","messages":[{"role":"user","text":"hi","status":"complete","reason":"done"},{"role":"assistant","text":"partial","status":"incomplete","reason":"interrupted"}]}]}"#;
        let msgs = parse_sessions(raw, "default");
        assert_eq!(msgs.len(), 2);
        assert!(!msgs[0].incomplete);
        assert!(msgs[1].incomplete);
        assert_eq!(msgs[1].reason, "interrupted");
    }

    #[test]
    fn solid_fallback_is_100_percent_opaque() {
        assert_eq!(GLASS_FALLBACK_ALPHA, 1.0);
    }
}
