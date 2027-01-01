# BIT Desktop

Native Windows 11 desktop client for **BIT** (matching the Android app at `E:\bit`), built **100% in Blood**.

## Pinned Toolchain

- **Blood:** `0.0.28` (`#905363dd`, pinned in [workspace.blood](workspace.blood))
- **Compiler backend:** LLVM `23.1.7` (`x86_64-pc-windows-msvc`), MSVC `14.44.35207`, Windows SDK `10.0.26100.0`
- **Workspace mode:** Windows PowerShell + Windows filesystem

> **Note on `hackrlabsinc/bloody-ui`:** `bloody-ui` pins Blood `0.0.26` (GPLv3) and breaks on `0.0.28` (`motion` lock mismatch). BIT Desktop uses Blood `0.0.28`'s built-in `ui` / `ui.app` directly (Direct3D 12 + DirectWrite + Windows 11 DWM Mica backdrop) to keep the pinned toolchain and Apache-2.0 compatibility.

## Architecture

```
app/ (bit_desktop.exe)  — Blood ui + ui.app (D3D12 + DirectWrite + DWM Mica glass sidebar)
        | HTTP + SSE on 127.0.0.1 (random per-launch bearer token)
core/ (bit_core.exe)    — Blood http server (owns agent loop, tools, sessions, storage)
```

- `core/` binds strictly to `127.0.0.1` (`http.LOOPBACK`), requires a 256-bit OS CSPRNG bearer token per launch (`BIT_CORE_TOKEN` env var or generated via `std.sys.Random.bytes(32)`), and never logs tokens or API keys.
- `app/` renders a translucent warm-ink sidebar over Windows 11 DWM Mica with a solid fallback toggle in **Settings**. Chat, code, and diff surfaces remain solid.
- Design tokens are copied from `E:\bit` (`Color.kt`, `Shape.kt`, `Spacing.kt`, `Typography.kt`).

## Commands (Windows PowerShell)

```powershell
# Check, lint, and test the entire workspace
blood check
blood lint
blood test

# Build binaries
blood build bit_core.main -o bit_core.exe
blood build bit_desktop.main -o bit_desktop.exe

# Run UI
.\bit_desktop.exe
```

## Phase Status

- **Phase 0 (current):** `bit_core` authenticated `127.0.0.1` HTTP/SSE server (`/health`, `/stream`, `/shutdown`) + `bit_desktop` native Windows 11 UI with DWM Mica glass sidebar and live token streaming.
- **Phase 1 (next):** OpenAI-compatible streaming client with cancel + append-only session event log.
- **Phase 2:** Windows PowerShell + Windows filesystem tools (`list`, `read`, `search`, `edit`, `run`) sandboxed to the active project folder with `allow` / `ask` / `deny` permissions.
- **Phase 3:** Full Android design parity (3-column layout with right diff/files panel, Bit Bot avatar, keyboard navigation, reduced motion).
