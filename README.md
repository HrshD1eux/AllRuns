<p align="center">
  <img src="logo.svg" alt="AllRuns Logo" width="110" />
</p>

# AllRuns

**AllRuns** (`com.hrshd1eux.allruns`) is a fast, open-source (**GNU GPL-3.0-only**) Rust replacement for Microsoft Sysinternals Autoruns.

It inspects Windows Auto-Start Extension Points (ASEPs) in parallel, verifies embedded Authenticode and Windows Catalog signatures completely offline without freezing the UI, supports baseline JSON & XML `.arn` diffing, logs every mutation into an atomic undo ledger, and guards critical Windows boot/logon entries against accidental lockouts.

---

## Key Features

- **Parallel Scanning & Verification:** Multi-threaded registry/COM/WMI collection paired with `rayon`-parallel `WinVerifyTrust` (`WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE` by default) + `CryptCATAdmin*` Windows Catalog checks, Authenticode countersignature timestamps, COFF PE machine architecture checks, single-pass `SHA-256` / `MD5` / `SHA-1` (`BCrypt`) + PE `ImpHash`, and PE version metadata extraction.
- **Broad Windows ASEP Coverage:**
  - **Logon & Winlogon:** `Run`, `RunOnce`, `RunOnceEx`, Policies, Terminal Server, Startup folders (`.lnk` resolution), `Shell`, `Userinit`, `Notify` DLLs, `GPExtensions`
  - **Explorer:** `ShellExecuteHooks`, `Approved`, `BHO`, `ShellIconOverlayIdentifiers`, `AllFilesystemObjects` / `DesktopBackground` / `Folder` (`ColumnHandlers`, `PropertySheetHandlers`, `DragDropHandlers`) / `Drive` / `*\DragDropHandlers` / `CopyHookHandlers`, `ShellServiceObjectDelayLoad`, `SharedTaskScheduler`, `Protocols\Filter` & `Handler`, `URLSearchHooks`
  - **Scheduled Tasks:** COM `ITaskService` + `\Windows\System32\Tasks` XML fallback
  - **Services & Drivers:** Win32 Services (`ServiceDll` resolution for `svchost.exe`), Kernel/Filesystem Drivers (`\SystemRoot\` normalization)
  - **Codecs, Boot Execute & Hijacks:** `Drivers32`, Active Setup, DirectShow, `BootExecute`, `KnownDLLs`, `AppInit_DLLs`, `AppCertDlls`, `.NET COR_PROFILER`, `IFEO` (`Debugger`, `VerifierDlls`, `GlobalFlag` + `SilentProcessExit`)
  - **LSA, Network & Print:** Security/Authentication/Notification/`SubAuth` Packages, `NetworkProvider\Order`, `NetSh`, Winsock Catalogs (`Protocol_Catalog9` `WSAPROTOCOL_INFOW` decoding / `NameSpace_Catalog5` + `AutorunsDisabled`), Print Monitors & Print Processors
  - **WMI & BITS:** Permanent WMI Event Subscriptions (`root\subscription`: `__EventFilter`, `CommandLineEventConsumer`, `ActiveScriptEventConsumer`, `__FilterToConsumerBinding`) + undoable deletion; BITS Jobs (`IBackgroundCopyManager` / `GetNotifyCmdLine`) + undoable cancellation
  - **Office, Fonts & Gadgets:** Word, Excel, PowerPoint, Outlook, Access, Publisher, Visio, Project, OneNote, InfoPath + Click-to-Run add-ins + `Options\OPEN*` + `XLSTART`/`STARTUP` folders, Font Drivers, Sidebar Gadgets
- **Multi-User & Offline Forensics:** Switch between loaded or logged-off `HKEY_USERS\<SID>` profiles (`RegLoadAppKeyW`), or analyze offline/mounted Windows volumes (`SOFTWARE`/`SYSTEM`/`DEFAULT` + selectable user `NTUSER.DAT`, `Select\Current` ControlSet, reconstructed offline environment variables, embedded-null native `ntdll` key/value enumeration, offline `CatRoot` catalogs, and offline `Tasks` XML).
- **Live Process & `.arn` Interop:** Correlate entries against live running PIDs (`state:running`, Process Explorer jump), and import/export Sysinternals XML `.arn` snapshots alongside native JSON baselines (`Ctrl+D` / `--diff`).
- **Reversible Undo Ledger & Critical Boot Guard:** Surgical item-level edits inside `BootExecute`/`AppInit_DLLs`/`SecurityProviders`/`LSA` values, original Service `Start` type preservation, `AutorunsDisabled` compatibility, atomic undo history (`undo_log.json`), and secondary confirmation before touching critical OS boot/logon paths.
- **Offline-First & Opt-In Network Checks:** Zero network calls at startup or during default scans. VirusTotal v3 SHA-256 lookups (`Free4PerMin` / `PaidBurst`, 429 `Retry-After` backoff, `VT Check Visible` / `VT Check Unsigned`) and Online CRL/OCSP revocation rechecks (`--check-revocation` / per-entry `Recheck CRL/OCSP`) require explicit user opt-in.
- **Modern Desktop UI (`egui`) + Automation CLI (`allruns-cli`):** Dark/Light themes, collapsible `Group by Location` table headers, 16x16 shell file icons per row, virtualized table scrolling, context-aware `Jump to Entry` (`regedit`, `taskschd.msc`, Explorer, Definition XML/WMI modal), File Properties, Voidtools Everything integration, embedded `logo.svg` icon/UI branding, and JSON i18n (`locales/en.json`).

---

## Workspace Layout

- `crates/allruns-core`: Data model, `CreateProcess`-accurate path resolver, JSON & XML `.arn` snapshots, diff engine, undo ledger, query parser, Critical Boot Guard.
- `crates/allruns-collect`: Read-only Windows ASEP collectors (`ntdll` + Win32/COM/WMI/BITS), cross-platform `systemd`/XDG/`launchd` parsers (`cross_platform.rs`), and reversible mutator.
- `crates/allruns-verify`: Parallel Authenticode/Catalog verification (offline cache-only default + opt-in CRL/OCSP), PE COFF/version/ImpHash, single-pass `SHA-256`/`MD5`/`SHA-1`, heuristics, opt-in VirusTotal v3 client.
- `crates/allruns-cli`: Automation CLI (`--scan`, `--diff`, `--save-baseline`, `--full-hashes`, `--format table|json|csv|autorunsc-csv|autorunsc-xml`).
- `crates/allruns-ui`: Native `egui` desktop app (`allruns`).

---

## Quick Start (CLI)

```powershell
# Fast logon scan in table format
allruns-cli --scan --verify --category logon

# Export Sysinternals autorunsc-compatible CSV with MD5, SHA-1, SHA-256 & ImpHash
allruns-cli --scan --full-hashes --format autorunsc-csv > autoruns.csv

# Save a baseline snapshot (JSON or XML .arn)
allruns-cli --scan --verify --save-baseline baseline.json

# Compare current state against JSON or Sysinternals XML .arn baseline
allruns-cli --diff baseline.json --format table

# Filter live running unsigned entries or query syntax
allruns-cli --scan --verify --query "state:running" --format table
allruns-cli --scan --verify --query "cat:wmi sig:unsigned -microsoft" --format json

# Inspect an offline Windows directory + user NTUSER.DAT hive
allruns-cli --offline-windows D:\Windows --offline-user-hive D:\Users\Alice\NTUSER.DAT --verify
```

---

## Building from Source (Windows / Linux / macOS)

### Prerequisites
- **Windows:** Rust toolchain (`stable`), Windows SDK (`rc.exe` for resources).
- **Linux (Ubuntu/Debian):** `sudo apt-get install -y pkg-config libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libgtk-3-dev libgl1-mesa-dev`
- **macOS:** Xcode Command Line Tools (`xcode-select --install`).

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

---

## Portable Mode

Create an empty file named `allruns.portable` next to `allruns.exe` (or `allruns`). Configuration, `undo_log.json`, and caches will be stored under `./data/`.

---

## CI/CD & Verifying Release Checksums

Every release workflow builds binaries for **Windows x64**, **Linux x86_64**, and **macOS arm64**, computes `SHA256SUMS.txt`, and signs it with the repository OpenSSL release key (`packaging/keys/release-signing.pub`):

```bash
# Verify downloaded SHA256SUMS.txt against the committed public key
openssl dgst -sha256 -verify packaging/keys/release-signing.pub -signature SHA256SUMS.txt.sig SHA256SUMS.txt

# Then check individual archive hashes
sha256sum -c SHA256SUMS.txt
```

Automated semantic versioning lives in `.github/workflows/version-bump.yml` (Conventional Commits / manual `workflow_dispatch`), triggering `.github/workflows/release.yml` across all three operating systems.

---

## Honest Limitations vs. Sysinternals Autoruns

- **`.arn` Interop:** Imports and exports XML-format `.arn` files (`UTF-8` / `UTF-16`); legacy proprietary binary `.arn` files are rejected with a clear prompt to export as XML.
- **Authenticode Code Signing:** Release archives and checksum manifests are signed with OpenSSL (`SHA256SUMS.txt.sig`), while the Windows PE binaries themselves (`allruns.exe`, `allruns-cli.exe`, setup `.exe`) remain unsigned until a public Windows Authenticode certificate is configured.
- **Cross-Platform Scope:** Linux (`systemd` / XDG `.desktop`) and macOS (`launchd` `.plist`) collector parsers compile, run, and pass tests natively on Linux/macOS CI, while live system mutations (`mutate.rs`) remain Windows-focused.

---

## License

GNU General Public License v3.0 only (`GPL-3.0-only`). Copyright (C) 2026 HrshD1eux `<hrshd1eux@proton.me>`.
