# BIT Desktop

Native Windows 11 coding agent client for **BIT** (matching the Android app at `E:\bit`).

## Stack & Pinned Versions

- **Core (`core/`):** **Blood `0.0.28`** (`#905363dd`, pinned in [workspace.blood](workspace.blood)) — owns the agent loop, tools, sessions, permissions, and storage.
- **UI (`ui-rune/`):** **Rune** ([anomalyco/rune](https://github.com/anomalyco/rune), MIT License, pinned rev `a9c429fe8c2e4815d49437b196edeb5909c634c6` in [ui-rune/Cargo.toml](ui-rune/Cargo.toml)) — GPU-rendered Rust UI (`wgpu` DX12) with built-in `El::backdrop_blur` liquid glass matching Android `E:\bit`.
  *(Replaced the earlier Tauri + React plan and the paused `app/` pure-Blood UI prototype.)*
- **Workspace mode:** Windows PowerShell + Windows filesystem.
- **Windows toolchain:** LLVM `23.1.7` (`x86_64-pc-windows-msvc`), MSVC `14.44.35207`, Windows SDK `10.0.26100.0`, Rust `1.100.1`.

## Architecture

```
ui-rune/ (bit-rune-spike.exe) — Rune (DX12, MIT) + El::backdrop_blur liquid glass sidebar
        | HTTP + incremental SSE on 127.0.0.1 (32-byte BCryptGenRandom bearer token)
        | Windows Job Object (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
core/ (bit_core.exe)          — Blood 0.0.28 http server (Outcome.Pull incremental SSE)
```

- `bit_core.exe` binds strictly to `127.0.0.1` (`http.LOOPBACK`), requires a fresh 256-bit OS CSPRNG bearer token per launch (`BIT_CORE_TOKEN`, never logged), and serves `GET /health`, `POST /stream` (incremental SSE, ~120 ms cadence), and `POST /shutdown`.
- `bit-rune-spike.exe` assigns `bit_core.exe` to an anonymous Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so the OS kernel terminates `bit_core.exe` on window close, crash (`abort`), or Task Manager kill.
- Sidebar glass matches Android `E:\bit` (`BitGlassStyle.kt`, `GlassSurface.kt`, `Shape.kt`, `Color.kt`): `σ = 24 pt` blur, `White @ 0.08` crystal glaze, `0.18 -> 0.05` white gradient rim (`1 pt`), `16 pt` radius, and `89%` `#181715` solid fallback with `0x26FFFFFF` rim when glass is toggled OFF (`G`).

## Commands (Windows PowerShell)

```powershell
# Blood core
blood check
blood lint
blood test
blood build bit_core.main -o bit_core.exe

# Rune UI
cd ui-rune
cargo test
cargo build --release
.\target\release\bit-rune-spike.exe
```

## Status

- **Done (pre-Phase 1):**
  - Incremental SSE streaming from Blood `0.0.28` `bit_core.exe` over `127.0.0.1` with bearer auth.
  - Rune UI window with real DX12 in-window backdrop blur matching Android `E:\bit` liquid glass tokens.
  - Windows Job Object (`KILL_ON_JOB_CLOSE`), `BCryptGenRandom` CSPRNG token, wrapped text, visible sidebar footer.
- **Next (awaiting approval):** Phase 1 — OpenAI-compatible streaming chat with cancel and append-only session event log.
- **Later:** Phase 2 (Windows PowerShell + sandboxed Windows file tools with `allow` / `ask` / `deny`), Phase 3 (full 3-column layout, Bit Bot, keyboard navigation, reduced motion), local models, phone↔desktop pairing.
