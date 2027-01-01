//! BIT Desktop — Rune spike (`ui-rune/`).
//!
//! Spawns `bit_core.exe` on `127.0.0.1` with a random per-launch bearer token,
//! consumes incremental SSE token frames over `std::net::TcpStream`, and renders
//! a floating sidebar with Rune's built-in `El::backdrop_blur` liquid glass over
//! rich app content scrolling directly behind it.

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

const SIDEBAR_W: f32 = 264.0;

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

fn hex(rgb: u32, a: f32) -> Color {
    let r = ((rgb >> 16) & 0xFF) as u8;
    let g = ((rgb >> 8) & 0xFF) as u8;
    let b = (rgb & 0xFF) as u8;
    let a_u8 = (a.clamp(0.0, 1.0) * 255.0).round() as u8;
    Color::srgba_u8(r, g, b, a_u8)
}

#[derive(Clone, Debug)]
struct CoreConn {
    port: u16,
    token: String,
    child: Arc<Mutex<Option<Child>>>,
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

fn make_random_token() -> String {
    // Mix OS entropy sources via std::collections::hash_map::RandomState (SipHash keyed by OS RNG)
    // to produce a 64-hex-char per-launch token with zero extra dependencies.
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut out = String::with_capacity(64);
    for i in 0u64..4 {
        let s = RandomState::new();
        let mut h = s.build_hasher();
        h.write_u64(i);
        h.write_u64(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos() as u64);
        out.push_str(&format!("{:016x}", h.finish()));
    }
    out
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
            // Skip HTTP headers until blank line.
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).map_err(|e| format!("read header: {e}"))?;
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }

            // Read chunked SSE stream line-by-line (handles chunk size hex lines cleanly).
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
        let token = make_random_token();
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
            let _ = tx.send(CoreEvent::Error(format!(
                "bad ready line: {:?}",
                ready_line
            )));
            waker();
            return;
        };

        let conn = CoreConn {
            port,
            token: token.clone(),
            child: Arc::new(Mutex::new(Some(child))),
        };
        let _ = tx.send(CoreEvent::Ready { conn });
        waker();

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
                s.status = format!("Streaming from 127.0.0.1:{}", conn.port);
                s.conn = Some(conn);
                s.is_streaming = true;
            }
            CoreEvent::Token(tok, ms) => {
                s.streamed.push_str(&tok);
                s.token_events.push((ms, tok));
            }
            CoreEvent::StreamDone { count, total_ms } => {
                s.is_streaming = false;
                s.status = format!("Done · {count} tokens in {total_ms} ms");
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
    s.status = format!("Streaming from 127.0.0.1:{}", conn.port);
    stream_from_core(conn.port, conn.token.clone(), tx, waker.clone());
}

fn bg_backdrop_strip(i: usize) -> El {
    // Rich, high-contrast BIT-themed cards flowing underneath the translucent left sidebar
    // so Rune's `El::backdrop_blur` visibly blurs real app content behind the glass.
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
        .padding(16.0)
        .radius(14.0)
        .fill(hex(BG_SURFACE, 1.0))
        .border(1.0, hex(BORDER_HAIR, 1.0))
        .center_y()
        .child(
            el().size(88.0, 56.0)
                .radius(12.0)
                .gradient(bar_a, bar_b),
        )
        .child(
            col()
                .grow(1.0)
                .gap(4.0)
                .child(text(title).font(TextStyle::new(14.0, 600.0)).color(hex(TEXT_PRI, 1.0)))
                .child(
                    text("Vibrant card extends beneath the floating glass sidebar to prove real GPU backdrop blur.")
                        .font(type_::BODY)
                        .color(hex(TEXT_MUTED, 1.0)),
                ),
        )
}

fn sidebar_item(label: &str, active: bool) -> El {
    let fill = if active { hex(ACCENT, 0.22) } else { Color::TRANSPARENT };
    let border = if active { hex(ACCENT, 0.5) } else { Color::TRANSPARENT };
    let fg = if active { hex(ACCENT, 1.0) } else { hex(TEXT_PRI, 0.9) };
    row()
        .w_full()
        .px(12.0)
        .py(9.0)
        .radius(8.0)
        .fill(fill)
        .border(1.0, border)
        .child(text(label).font(TextStyle::new(13.5, if active { 600.0 } else { 500.0 })).color(fg))
}

fn view(s: &State, _cx: &mut Cx<State>) -> El {
    // Full-window content layer (starts at x = 0 so bright app content extends BEHIND the glass sidebar).
    let accent_orb_1 = el()
        .pin(Some(-40.0), Some(40.0), None, None)
        .size(340.0, 340.0)
        .radius(170.0)
        .fill(oklcha(0.74, 0.17, 68.0, 0.55));
    let accent_orb_2 = el()
        .pin(Some(40.0), Some(280.0), None, None)
        .size(300.0, 300.0)
        .radius(150.0)
        .fill(oklcha(0.72, 0.16, 132.0, 0.45));
    let accent_orb_3 = el()
        .pin(Some(-20.0), Some(500.0), None, None)
        .size(260.0, 260.0)
        .radius(130.0)
        .fill(oklcha(0.68, 0.18, 28.0, 0.45));

    let live_card = col()
        .key("live-card")
        .w_full()
        .padding(20.0)
        .gap(10.0)
        .radius(16.0)
        .fill(hex(BG_SURFACE, 1.0))
        .border(1.0, hex(BORDER_HAIR, 1.0))
        .child(
            row()
                .w_full()
                .center_y()
                .gap(10.0)
                .child(
                    text("BIT · Live Stream from bit_core (Blood 0.0.28)")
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
        .child(text(&s.status).font(TextStyle::new(12.0, 500.0)).color(hex(TEXT_MUTED, 1.0)))
        .child(
            col()
                .w_full()
                .padding(16.0)
                .radius(12.0)
                .fill(hex(BG_SURFACE_ALT, 1.0))
                .border(1.0, hex(BORDER_HAIR, 1.0))
                .child(
                    text(if s.streamed.is_empty() {
                        "Waiting for first SSE token over 127.0.0.1..."
                    } else {
                        &s.streamed
                    })
                    .font(TextStyle::new(16.0, 500.0))
                    .color(hex(TEXT_PRI, 1.0)),
                ),
        );

    let timeline_rows = s.token_events.iter().enumerate().map(|(i, (ms, tok))| {
        row()
            .w_full()
            .gap(12.0)
            .py(3.0)
            .child(
                text(format!("#{i:02}  +{ms:>4} ms"))
                    .w(110.0)
                    .font(TextStyle::new(12.0, 500.0))
                    .color(hex(ACCENT, 1.0)),
            )
            .child(text(format!("{tok:?}")).font(TextStyle::new(12.0, 400.0)).color(hex(TEXT_SEC, 1.0)))
    });

    let timeline_card = col()
        .w_full()
        .padding(16.0)
        .gap(4.0)
        .radius(14.0)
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
        .pl(SIDEBAR_W + 24.0)
        .pr(24.0)
        .py(24.0)
        .gap(16.0)
        .child(live_card)
        .child(controls)
        .child(timeline_card);

    // Cards intentionally span full width starting at x = 0 so they flow DIRECTLY BEHIND the glass sidebar.
    let under_sidebar_cards = col()
        .w_full()
        .px(16.0)
        .pb(24.0)
        .gap(12.0)
        .children((0..10).map(bg_backdrop_strip));

    let content_scroll = col()
        .key("content-scroll")
        .w_full()
        .h_full()
        .scroll(ScrollSpec { stick_bottom: false })
        .child(right_col)
        .child(under_sidebar_cards);

    // Floating liquid-glass sidebar blurring the app content drawn behind it.
    let blur = if s.glass {
        BackdropBlur::new(22.0).saturate(1.7).contrast(1.08)
    } else {
        BackdropBlur::new(0.0)
    };
    let sidebar_fill = if s.glass {
        hex(BG_SURFACE, 0.46)
    } else {
        hex(BG_SURFACE, 1.0)
    };
    let sidebar = col()
        .key("glass-sidebar")
        .pin(Some(12.0), Some(12.0), None, Some(12.0))
        .w(SIDEBAR_W - 12.0)
        .padding(16.0)
        .gap(10.0)
        .radius(18.0)
        .backdrop_blur(blur)
        .fill(sidebar_fill)
        .border(1.0, hex(TEXT_PRI, 0.18))
        .child(
            row()
                .gap(10.0)
                .center_y()
                .pb(6.0)
                .child(
                    el().size(30.0, 30.0)
                        .radius(9.0)
                        .fill(hex(ACCENT, 1.0))
                        .center()
                        .child(text("B").font(TextStyle::new(15.0, 700.0)).color(hex(ON_ACCENT, 1.0))),
                )
                .child(
                    col()
                        .gap(1.0)
                        .child(text("BIT Desktop").font(TextStyle::new(16.0, 650.0)).color(hex(TEXT_PRI, 1.0)))
                        .child(
                            text(if s.glass { "Rune Liquid Glass" } else { "Solid Fallback" })
                                .font(TextStyle::new(11.0, 500.0))
                                .color(hex(TEXT_SEC, 0.85)),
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
                .w_full()
                .padding(12.0)
                .gap(4.0)
                .radius(12.0)
                .fill(hex(BG_BASE, 0.52))
                .border(1.0, hex(TEXT_PRI, 0.12))
                .child(text("Core Transport").font(TextStyle::new(11.0, 650.0)).color(hex(ACCENT, 1.0)))
                .child(
                    text(match s.port {
                        Some(p) => format!("127.0.0.1:{p}"),
                        None => "connecting...".to_string(),
                    })
                    .font(TextStyle::new(12.0, 500.0))
                    .color(hex(TEXT_PRI, 1.0)),
                )
                .child(text("Bearer token · SSE").font(TextStyle::new(11.0, 400.0)).color(hex(TEXT_SEC, 0.85))),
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
    s.status = "Done · 11 tokens in 1284 ms (snapshot preview)".to_string();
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
        ..AppSpec::new("BIT Desktop · Rune Glass Spike", (1120.0, 720.0), State::default, view)
    })
    .prewarm_effects(true)
    .run();
}
