# Contributing to AllRuns

Thank you for helping improve **AllRuns** (`com.hrshd1eux.allruns`)!

---

## Prerequisites & Local Setup

- **Rust:** Stable toolchain (`edition = "2024"`), with `clippy` and `rustfmt` components installed.
- **Windows x64 (primary target):** Windows 10/11 SDK (`rc.exe` in `PATH` or standard Windows Kits paths for Win32 PE icon/manifest embedding).
- **Linux (Ubuntu/Debian):**
  ```bash
  sudo apt-get update && sudo apt-get install -y \
    pkg-config libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev \
    libxkbcommon-dev libgtk-3-dev libgl1-mesa-dev
  ```
- **macOS:** Xcode Command Line Tools (`xcode-select --install`).

---

## Workspace Structure

Keep domain logic, collection, verification, CLI, and UI cleanly separated:

- `crates/allruns-core`: Pure data model (`AsepEntry`, `AsepCategory`), `CreateProcess` command/path & CLSID resolver, snapshot serialization (`json` + XML `.arn`), diff engine, undo ledger, filter query parser, and Critical Boot Guard (`boot_guard.rs`).
- `crates/allruns-collect`: Read-only ASEP collectors (one focused module per Windows category plus `cross_platform.rs` for Linux/macOS) and reversible mutation/undo execution (`mutate.rs`).
- `crates/allruns-verify`: `rayon`-parallel binary verification (`WinVerifyTrust`, `CryptCATAdmin*`, `OfflineCatalogIndex`, PE metadata/COFF arch/ImpHash, single-pass `SHA-256`/`MD5`/`SHA-1`, static heuristics, opt-in VirusTotal v3 client).
- `crates/allruns-cli`: Headless CLI (`allruns-cli`) sharing `allruns-core`, `allruns-collect`, and `allruns-verify`.
- `crates/allruns-ui`: Modular `egui`/`eframe` desktop application (`allruns`) with background worker channels (`WorkerMsg`) so the UI thread never blocks.

---

## Required Checks Before Opening a Pull Request

Every PR is tested across Windows x64, Linux x86_64, macOS arm64, and `cargo-deny`:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

---

## Non-Negotiable Engineering & Safety Invariants

1. **Zero Unsolicited Network Calls:** Never make outbound network requests on startup, during `--help`/`--version`, or during default scans. Default `WinVerifyTrust` calls must pass `WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE`. Online VirusTotal lookups and online CRL/OCSP checks must remain strictly opt-in.
2. **Read-Only Scanning:** Collection and `--scan` operations must never mutate the registry, tasks, services, WMI, or filesystem (including offline `RegLoadAppKeyW` handles).
3. **Atomic Undo Before Every Mutation:** Any enable, disable, cancel, or delete operation must serialize a complete `UndoRecord` to `undo_log.json` before modifying system state, preserve original service `Start` types, and edit multi-string/delimited registry lists (`BootExecute`, `AppInit_DLLs`, `SecurityProviders`, `LSA`) surgically at the item level.
4. **Respect the Critical Boot Guard:** Guarded boot/logon/driver entries (`assess_boot_guard`) must never be silently modified without explicit secondary confirmation.
5. **Never Block the UI Thread:** All registry/COM/WMI collection, Authenticode verification, hashing, shell icon extraction, VirusTotal queries, and online revocation checks must execute on background threads.
6. **Cross-Platform Hygiene:** Gate Windows-only Win32/COM/WMI dependencies and imports with `#[cfg(windows)]` so Linux and macOS CI builds pass with zero `-D warnings` errors.
7. **Deterministic Path & Unit Tests:** Add or update unit tests in `crates/*/tests/` for any new parser, resolver rule, collector format, or mutation format.

---

## Commit Convention & Automated Releases

This repository uses **[Conventional Commits](https://www.conventionalcommits.org/)** to drive `.github/workflows/version-bump.yml`:

| Prefix | Semver Bump | Example |
|---|---|---|
| `feat:` / `feat(scope):` | Minor (`0.x.0`) | `feat(collect): add Explorer ColumnHandlers collector` |
| `fix:` / `perf:` / `refactor:` | Patch (`0.0.x`) | `fix(verify): handle empty import table in ImpHash` |
| `BREAKING CHANGE:` or `type!:` | Major (`x.0.0`) | `feat!: bump snapshot schema to v2` |
| `docs:` / `ci:` / `chore:` / `test:` | No auto-bump | `docs: expand query syntax reference in README` |

---

## License

By contributing to AllRuns, you agree that your contributions are licensed under the **GNU General Public License v3.0 only** (`GPL-3.0-only`). See [LICENSE](LICENSE).
