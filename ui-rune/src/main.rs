//! BIT Desktop — Rune UI (`ui-rune/`).
//!
//! Spawns `bit_core.exe` inside a Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)
//! with a 32-byte OS CSPRNG bearer token (`BCryptGenRandom`), consumes incremental SSE
//! token frames over `127.0.0.1`, and renders a floating liquid-glass sidebar matching
//! Android `E:\bit` (`BitGlassStyle.kt`, `GlassSurface.kt`, `Color.kt`, `Shape.kt`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rune::tok::type_;
use rune::{
    App, AppSpec, BackdropBlur, Color, Cx, El, Key, KeyEvent, ScrollSpec, TextStyle, Tx, Waker,
    col, el, oklch, oklcha, row, text,
};

const SIDEBAR_W: f32 = 256.0;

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

// Exact Android glass tokens from BitGlassStyle.kt, GlassSurface.kt (LiquidGlassTokens), Shape.kt.
const GLASS_BLUR_SIGMA: f32 = 24.0;      // LiquidGlassTokens.SheetBlurRadius = 24.dp
const GLASS_TINT_ALPHA: u8 = 0x14;       // LiquidGlassTokens.TintAlphaDark = 0.08f (20/255)
const GLASS_FALLBACK_ALPHA: f32 = 0.89;  // LiquidGlassTokens.FallbackAlphaDark = 0.89f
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

    /// Owns an anonymous Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    /// When the parent process exits, crashes (`abort()`), or is killed from Task Manager,
    /// Windows closes this handle and terminates every assigned child process (`bit_core.exe`).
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
        let _ = send_shutdown(self.port, &self.token);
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

enum CoreEvent {
    Ready { conn: CoreConn },
    Token(String, u128),
    StreamDone { count: usize, total_ms: u128 },
    Error(String),
}

struct State {
    glass: bool,
    status: String,
    port: Option<u16>,
    streamed: String,
    token_events: Vec<(u128, String)>,
    conn: Option<CoreConn>,
    rx: Option<Receiver<CoreEvent>>,
    waker: Option<Waker>,
    is_streaming: bool,
    headless_scene: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            glass: true,
            status: "Starting bit_core...".to_string(),
            port: None,
            streamed: String::new(),
            token_events: Vec::new(),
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

fn send_shutdown(port: u16, token: &str) -> std::io::Result<()> {
    let mut s = TcpStream::connect(("127.0.0.1", port))?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    let req = format!(
        "POST /shutdown HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes())?;
    let mut discard = [0u8; 256];
    let _ = s.read(&mut discard);
    Ok(())
}

fn extract_json_token(data: &str) -> Option<String> {
    let key = "\"token\":\"";
    let start = data.find(key)? + key.len();
    let rest = &data[start..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

fn stream_from_core(port: u16, token: String, tx: mpsc::Sender<CoreEvent>, waker: Waker) {
    thread::spawn(move || {
        let start = Instant::now();
        let res = (|| -> Result<(usize, u128), String> {
            let mut stream = TcpStream::connect(("127.0.0.1", port))
                .map_err(|e| format!("connect 127.0.0.1:{port}: {e}"))?;
            stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
            let req = format!(
                "POST /stream HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).map_err(|e| format!("send: {e}"))?;
            stream.flush().ok();

            let mut reader = BufReader::new(stream);
            let mut status_line = String::new();
            reader.read_line(&mut status_line).map_err(|e| format!("read status: {e}"))?;
            if !status_line.contains(" 200 ") {
                return Err(format!("unexpected status: {}", status_line.trim()));
            }
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).map_err(|e| format!("read header: {e}"))?;
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }

            let mut count = 0usize;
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
                    if let Some(tok) = extract_json_token(data) {
                        count += 1;
                        let ms = start.elapsed().as_millis();
                        let _ = tx.send(CoreEvent::Token(tok, ms));
                        waker();
                    }
                }
            }
            Ok((count, start.elapsed().as_millis()))
        })();

        match res {
            Ok((count, total_ms)) => {
                let _ = tx.send(CoreEvent::StreamDone { count, total_ms });
            }
            Err(e) => {
                let _ = tx.send(CoreEvent::Error(e));
            }
        }
        waker();
    });
}

fn setup(s: &mut State, waker: Waker) {
    s.waker = Some(waker.clone());
    if s.headless_scene {
        return;
    }
    let (tx, rx) = mpsc::channel::<CoreEvent>();
    s.rx = Some(rx);
    s.is_streaming = true;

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
        let _ = tx.send(CoreEvent::Ready { conn });
        waker();

        // Explicit test hook to verify Windows Job Object kills bit_core on process crash.
        if std::env::var_os("BIT_RUNE_CRASH_AFTER_READY").is_some() {
            thread::sleep(Duration::from_millis(300));
            std::process::abort();
        }

        stream_from_core(port, token, tx, waker);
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
            CoreEvent::Ready { conn } => {
                s.port = Some(conn.port);
                s.status = format!("Streaming from 127.0.0.1:{} (Job Object active)", conn.port);
                s.conn = Some(conn);
                s.is_streaming = true;
            }
            CoreEvent::Token(tok, ms) => {
                s.streamed.push_str(&tok);
                s.token_events.push((ms, tok));
            }
            CoreEvent::StreamDone { count, total_ms } => {
                s.is_streaming = false;
                s.status = format!("Done · {count} tokens in {total_ms} ms · Job Object active");
            }
            CoreEvent::Error(e) => {
                s.is_streaming = false;
                s.status = format!("Error: {e}");
            }
        }
    }
    changed
}

fn restart_stream(s: &mut State) {
    let (Some(conn), Some(waker)) = (s.conn.as_ref(), s.waker.as_ref()) else {
        return;
    };
    let (tx, rx) = mpsc::channel::<CoreEvent>();
    s.rx = Some(rx);
    s.streamed.clear();
    s.token_events.clear();
    s.is_streaming = true;
    s.status = format!("Streaming from 127.0.0.1:{} (Job Object active)", conn.port);
    stream_from_core(conn.port, conn.token.clone(), tx, waker.clone());
}

fn bg_backdrop_strip(i: usize) -> El {
    let hues = [38.0, 130.0, 28.0, 52.0, 165.0, 18.0];
    let hue = hues[i % hues.len()];
    let bar_a = oklch(0.72, 0.16, hue);
    let bar_b = oklch(0.55, 0.14, (hue + 28.0) % 360.0);
    let title = match i % 4 {
        0 => "Agent Tool Run · read_file",
        1 => "Streaming SSE · 127.0.0.1",
        2 => "Windows PowerShell · git status",
        _ => "Diff Preview · core/server.blood",
    };

    row()
        .w_full()
        .gap(12.0)
        .padding(14.0)
        .radius(12.0)
        .fill(hex(BG_SURFACE, 1.0))
        .border(1.0, hex(BORDER_HAIR, 1.0))
        .center_y()
        .child(el().size(84.0, 52.0).radius(12.0).gradient(bar_a, bar_b))
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(4.0)
                .child(text(title).wrap().font(TextStyle::new(14.0, 600.0)).color(hex(TEXT_PRI, 1.0)))
                .child(
                    text("Vibrant card extends beneath the floating glass sidebar to verify real GPU backdrop blur.")
                        .wrap()
                        .font(type_::BODY)
                        .color(hex(TEXT_MUTED, 1.0)),
                ),
        )
}

fn sidebar_item(label: &str, active: bool) -> El {
    let fill = if active { hex(ACCENT, 0.22) } else { Color::TRANSPARENT };
    let border = if active { hex(ACCENT, 0.40) } else { Color::TRANSPARENT };
    let fg = if active { hex(ACCENT, 1.0) } else { hex(TEXT_PRI, 0.92) };
    row()
        .w_full()
        .px(12.0)
        .py(8.0)
        .radius(8.0)
        .fill(fill)
        .border(1.0, border)
        .child(
            text(label)
                .font(TextStyle::new(13.5, if active { 600.0 } else { 500.0 }))
                .color(fg),
        )
}

fn view(s: &State, _cx: &mut Cx<State>) -> El {
    // High-contrast shapes behind the floating sidebar so blur matches & is clearly observable.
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

    let live_card = col()
        .key("live-card")
        .w_full()
        .min_w(0.0)
        .padding(18.0)
        .gap(10.0)
        .radius(GLASS_RADIUS)
        .fill(hex(BG_SURFACE, 1.0))
        .border(1.0, hex(BORDER_HAIR, 1.0))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .center_y()
                .gap(10.0)
                .child(
                    text("BIT · Live Stream from bit_core (Blood 0.0.28)")
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .wrap()
                        .font(TextStyle::new(15.0, 600.0))
                        .color(hex(TEXT_PRI, 1.0)),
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
                ),
        )
        .child(
            text(&s.status)
                .w_full()
                .wrap()
                .font(TextStyle::new(12.0, 500.0))
                .color(hex(TEXT_MUTED, 1.0)),
        )
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .padding(14.0)
                .radius(12.0)
                .fill(hex(BG_SURFACE_ALT, 1.0))
                .border(1.0, hex(BORDER_HAIR, 1.0))
                .child(
                    text(if s.streamed.is_empty() {
                        "Waiting for first SSE token over 127.0.0.1..."
                    } else {
                        &s.streamed
                    })
                    .w_full()
                    .wrap()
                    .font(TextStyle::new(15.5, 500.0))
                    .color(hex(TEXT_PRI, 1.0)),
                ),
        );

    let timeline_rows = s.token_events.iter().enumerate().map(|(i, (ms, tok))| {
        row()
            .w_full()
            .gap(12.0)
            .py(2.0)
            .child(
                text(format!("#{i:02}  +{ms:>4} ms"))
                    .w(110.0)
                    .font(TextStyle::new(12.0, 500.0))
                    .color(hex(ACCENT, 1.0)),
            )
            .child(
                text(format!("{tok:?}"))
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .wrap()
                    .font(TextStyle::new(12.0, 400.0))
                    .color(hex(TEXT_SEC, 1.0)),
            )
    });

    let timeline_card = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(3.0)
        .radius(12.0)
        .fill(hex(BG_SURFACE, 1.0))
        .border(1.0, hex(BORDER_HAIR, 1.0))
        .child(text("Per-token arrival timestamps").font(TextStyle::new(13.0, 600.0)).color(hex(TEXT_PRI, 1.0)))
        .children(timeline_rows);

    let controls = row()
        .gap(10.0)
        .child(
            el().key("btn-replay")
                .role("button")
                .hit()
                .px(14.0)
                .py(8.0)
                .radius(8.0)
                .fill(hex(ACCENT, 1.0))
                .on_press(|s: &mut State| restart_stream(s))
                .child(text("Replay Stream").font(TextStyle::new(12.5, 650.0)).color(hex(ON_ACCENT, 1.0))),
        )
        .child(
            el().key("btn-glass")
                .role("button")
                .hit()
                .px(14.0)
                .py(8.0)
                .radius(8.0)
                .fill(hex(BG_SURFACE_ALT, 1.0))
                .border(1.0, hex(BORDER_HAIR, 1.0))
                .on_press(|s: &mut State| s.glass = !s.glass)
                .child(
                    text(if s.glass { "Glass: ON (press G)" } else { "Glass: OFF (press G)" })
                        .font(TextStyle::new(12.5, 600.0))
                        .color(hex(TEXT_PRI, 1.0)),
                ),
        );

    let right_col = col()
        .w_full()
        .min_w(0.0)
        .pl(SIDEBAR_W + 20.0)
        .pr(20.0)
        .py(20.0)
        .gap(14.0)
        .child(live_card)
        .child(controls)
        .child(timeline_card);

    let under_sidebar_cards = col()
        .w_full()
        .min_w(0.0)
        .px(16.0)
        .pb(20.0)
        .gap(12.0)
        .children((0..8).map(bg_backdrop_strip));

    let content_scroll = col()
        .key("content-scroll")
        .w_full()
        .h_full()
        .instant_changes()
        .scroll(ScrollSpec { stick_bottom: false })
        .child(right_col)
        .child(under_sidebar_cards);

    // Floating liquid-glass sidebar matched directly to Android E:\bit:
    //   BitGlassStyle.kt -> glassEdge = Color(0x26FFFFFF), 1.dp
    //   GlassSurface.kt  -> SheetBlurRadius = 24.dp, TintAlphaDark = 0.08f,
    //                       FallbackAlphaDark = 0.89f, Rim = 0.18f -> 0.05f white
    //   Shape.kt         -> BitShapes.large = 16.dp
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
                            text(if s.glass { "Android Glass Match (σ24)" } else { "Solid Fallback (89%)" })
                                .font(TextStyle::new(11.0, 500.0))
                                .color(hex(TEXT_SEC, 0.9)),
                        ),
                ),
        )
        .child(sidebar_item("Chat", true))
        .child(sidebar_item("Models", false))
        .child(sidebar_item("Workspace", false))
        .child(sidebar_item("Memory", false))
        .child(sidebar_item("Settings", false))
        .child(el().grow(1.0))
        .child(
            col()
                .key("sidebar-footer")
                .w_full()
                .padding(12.0)
                .gap(3.0)
                .radius(12.0)
                .fill(hex(BG_BASE, 0.56))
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
                    text("CSPRNG · Job Object · SSE")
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
        .child(content_scroll)
        .child(sidebar)
}

fn on_key(s: &mut State, ev: &KeyEvent, _tx: &mut Tx) -> bool {
    match &ev.key {
        Key::Text(t) if t.eq_ignore_ascii_case("g") => {
            s.glass = !s.glass;
            true
        }
        Key::Text(t) if t.eq_ignore_ascii_case("r") => {
            restart_stream(s);
            true
        }
        _ => false,
    }
}

fn seed_snapshot(s: &mut State, glass: bool) {
    s.headless_scene = true;
    s.glass = glass;
    s.port = Some(54999);
    s.is_streaming = false;
    s.status = "Done · 11 tokens in 1284 ms · Job Object active".to_string();
    s.streamed = "BIT Desktop core is streaming incrementally from Blood 0.0.28 over 127.0.0.1.".to_string();
    s.token_events = vec![
        (12, "BIT ".into()),
        (134, "Desktop ".into()),
        (256, "core ".into()),
        (378, "is ".into()),
        (501, "streaming ".into()),
        (623, "incrementally ".into()),
    ];
}

fn main() {
    App::new(AppSpec::<State> {
        setup: Some(setup),
        poll: Some(poll),
        on_key: Some(on_key),
        scenes: &[
            ("glass", |s| seed_snapshot(s, true)),
            ("solid", |s| seed_snapshot(s, false)),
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
}
