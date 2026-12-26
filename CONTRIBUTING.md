# Contributing to AllRuns

Thank you for helping improve **AllRuns**!

## Development Setup
- **Rust:** Stable toolchain (`edition = "2024"`, Rust 1.85+)
- **OS:** Windows 10 / 11 (x64) for live registry, Task Scheduler, WMI, and Authenticode tests.

## Quality Checks Before Opening a PR
```powershell
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

## Architecture Overview
- `crates/allruns-core`: Data model, `CreateProcess`-accurate command/path resolver, snapshot & diff engine, undo ledger, query parser, Critical Boot Guard.
- `crates/allruns-collect`: Read-only Windows ASEP collectors (WOW64 dual-view, `ServiceDll`, COM/XML Scheduled Tasks, WMI `root\subscription`, etc.) and reversible mutator.
- `crates/allruns-verify`: Parallel `WinVerifyTrust` (offline `WTD_CACHE_ONLY_URL_RETRIEVAL`) + Windows Catalog verification, PE metadata, SHA-256, risk heuristics, opt-in VirusTotal v3 client.
- `crates/allruns-cli`: Scriptable CLI (`--scan`, `--diff`, `--save-baseline`, JSON/CSV/table).
- `crates/allruns-ui`: Modular GPU-accelerated `egui`/`eframe` desktop app.

## Security & Safety Rules
1. Never introduce network calls during startup or normal scans (offline-first).
2. All mutations must record an atomic `UndoRecord` before touching registry/services/tasks/files.
3. Respect the Critical Boot Guard (`assess_boot_guard`).
4. Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `chore:`).

## License
All contributions are licensed under **GNU GPL-3.0-only**.
