<div align="center">
  <img src="logo.svg" alt="AllRuns Logo" width="112" />
  <h1>AllRuns</h1>
  <p><strong>Fast, Open-Source Rust Replacement for Microsoft Sysinternals Autoruns</strong></p>
  <p>
    Parallel ASEP persistence inspection • Offline-first Authenticode &amp; Catalog verification • Baseline &amp; <code>.arn</code> diffing • Reversible undo ledger • Critical Boot Guard
  </p>

  <p>
    <a href="https://github.com/HrshD1eux/AllRuns/actions/workflows/ci.yml"><img src="https://github.com/HrshD1eux/AllRuns/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/HrshD1eux/AllRuns/releases"><img src="https://img.shields.io/github/v/release/HrshD1eux/AllRuns?color=fd6302&label=release" alt="Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-blue.svg" alt="License: GPL-3.0-only" /></a>
    <img src="https://img.shields.io/badge/rust-edition%202024-orange.svg" alt="Rust Edition 2024" />
    <img src="https://img.shields.io/badge/platform-Windows%20x64%20%7C%20Linux%20%7C%20macOS-002049.svg" alt="Platforms" />
  </p>

  <p>
    <a href="#key-capabilities">Capabilities</a> •
    <a href="#screenshots">Screenshots</a> •
    <a href="#asep-coverage">ASEP Coverage</a> •
    <a href="#installation--verification">Download &amp; Verify</a> •
    <a href="#cli-quick-start">CLI Quick Start</a> •
    <a href="#policies--documentation-portal">Policies &amp; Docs</a> •
    <a href="CONTRIBUTING.md">Contributing</a>
  </p>
</div>

---

**AllRuns** (`com.hrshd1eux.allruns`) is a high-performance, offline-first endpoint persistence and Auto-Start Extension Point (ASEP) explorer written in Rust.

Legacy startup tools frequently freeze the UI during sequential certificate checks, lack dark mode, lack structured baseline diffing (*"what changed since last week?"*), and offer no guardrails against bricking Windows boot. AllRuns streams parallel collection and cryptographic verification onto background worker pools while keeping every mutation atomic, reversible, and boot-safe.

> [!WARNING]
> **Early-Stage Project Notice (`v0.1.x`):** AllRuns is a newly created open-source project. Bugs, UI glitches, collector edge cases, unexpected errors, or false positives/negatives in signature or risk indicators can occur. Always verify findings carefully and avoid untested bulk edits on production machines.

> [!CAUTION]
> **Windows Registry, Drivers & System File Modification Risk:** Read-only scanning never alters your system, but choosing **Disable**, **Enable**, or **Delete** directly edits Windows Registry hives (`Winlogon\Shell`, `Userinit`, `BootExecute`, `AppInit_DLLs`, `IFEO`, `LSA`), Win32 Services, Kernel/FS Drivers, Scheduled Tasks, WMI subscriptions, BITS jobs, or startup files. Removing or altering essential OS/driver entries can cause **unbootable Windows, black/broken logon screens, BSODs, network/print failures, or broken software**. Always create a System Restore point + Baseline snapshot first, review Critical Boot Guard warnings carefully, and preserve `undo_log.json` to revert changes. See [Safety Advisories](docs/safety.html) and [Terms of Use](docs/terms.html).

---

## Screenshots

| Light Theme (Main Explorer & Details Inspector) | Dark Theme Comparison |
|---|---|
| ![AllRuns Light Theme](docs/assets/screenshot-light-main.png) | ![AllRuns Dark Theme](docs/assets/screenshot-dark-main.png) |

Browse more screenshots and the interactive Light-UI web portal under [`docs/index.html`](docs/index.html) (GitHub Pages: `https://hrshd1eux.github.io/AllRuns/`).

---

## Key Capabilities

| Area | What AllRuns Provides |
|---|---|
| **Parallel Collection & Verification** | Multi-threaded registry, COM, WMI, BITS, and Task Scheduler collectors paired with `rayon`-parallel `WinVerifyTrust` + `CryptCATAdmin*` Windows Catalog verification (`WTD_CACHE_ONLY_URL_RETRIEVAL \| WTD_REVOCATION_CHECK_NONE` by default — zero CRL network stalls). |
| **Cryptographic & PE Fidelity** | Embedded Authenticode + Windows Catalog trust, countersignature timestamps (`Signed At`), COFF `Machine` architecture (`x86`/`x64`/`arm64`) mismatch detection, single-pass `SHA-256` / `MD5` / `SHA-1` (`BCrypt`) + PE `ImpHash`, and version resource extraction. |
| **Baseline Snapshots & `.arn` Diffing** | Save snapshots as JSON or XML `.arn` and inspect `+ Added`, `~ Modified` (path, args, hash, signer, state), and `- Removed` persistence entries in the GUI (`Ctrl+D`) or CLI (`--diff`). Imports UTF-8 and UTF-16 Sysinternals XML `.arn` exports. |
| **Reversible Undo & Critical Boot Guard** | Every Enable/Disable/Delete writes an atomic record to `undo_log.json` before touching the OS, preserves original service `Start` types, supports surgical edits inside `BootExecute`/`AppInit_DLLs`/`SecurityProviders`/`LSA`, maintains Sysinternals `AutorunsDisabled` compatibility, and guards critical boot/logon entries (`Userinit`, `Shell`, core FS/storage drivers, LSA) behind secondary confirmation. |
| **Multi-User & Offline Forensics** | Switch between loaded or unloaded local `HKEY_USERS\<SID>` profiles (`RegLoadAppKeyW`), or inspect mounted/offline Windows volumes (`SOFTWARE`/`SYSTEM`/`DEFAULT` + selectable user `NTUSER.DAT`, `Select\Current` ControlSet, reconstructed offline environment variables, native `ntdll` embedded-null key enumeration, offline `CatRoot` catalogs, and offline `Tasks` XML). |
| **Live Process & Tooling Integration** | Correlates startup binaries against running PIDs (`CreateToolhelp32Snapshot`, `state:running`), renders 16×16 shell icons per row, jumps straight to `regedit` (`LastKey`), Explorer, `taskschd.msc`, File Properties, Voidtools Everything, and Process Explorer, plus a modal Task XML / WMI / BITS definition viewer. |
| **Offline-First & Opt-In Network Checks** | Zero network calls on startup or default scans. VirusTotal v3 SHA-256 lookups (`Free4PerMin` / `PaidBurst`, 429 `Retry-After` backoff, never uploads binaries) and online CRL/OCSP revocation rechecks (`--check-revocation` / per-entry `Recheck CRL/OCSP`) require explicit opt-in. |
| **Modern Desktop UI & Portable Mode** | Native `egui` desktop app (`allruns`) with Dark/Light themes, collapsible `Group by Location` section headers, virtualized scrolling, JSON i18n (`locales/en.json`), and portable data isolation via an adjacent `allruns.portable` file. |

---

## ASEP Coverage

AllRuns covers core Windows persistence surfaces with WOW64 dual-view (`64-bit` + `32-bit`) accuracy and exact `CreateProcess` path/CLSID/`.lnk` resolution:

| Category | Inspected Vectors |
|---|---|
| **Logon & Winlogon** | `HKLM`/`HKCU` `Run`, `RunOnce`, `RunOnceEx`, `Policies\Explorer\Run`, `Terminal Server\Wds\rdpwd`, Common & User Startup folders (with `.lnk` resolution), `Winlogon\Shell`, `Userinit`, `Notify` DLLs, `GPExtensions` |
| **Explorer** | `ShellExecuteHooks`, `Shell Extensions\Approved`, `Browser Helper Objects`, `ShellIconOverlayIdentifiers`, `URLSearchHooks`, `ShellServiceObjectDelayLoad`, `SharedTaskScheduler`, `AllFilesystemObjects`, `DesktopBackground`, `Directory`/`Folder`/`Drive`/`*` `ContextMenuHandlers` / `PropertySheetHandlers` / `DragDropHandlers` / `CopyHookHandlers` / `ColumnHandlers`, `Protocols\Filter` & `Handler` |
| **Scheduled Tasks** | Task Scheduler COM API (`ITaskService` v2) + `\Windows\System32\Tasks` XML fallback (`Exec` & COM Handler actions; Boot/Logon/Idle/Calendar/Event triggers) |
| **Services & Drivers** | Win32 Services (`0x10`/`0x20`) with `Parameters\ServiceDll` resolution for `svchost.exe`; Kernel & Filesystem Drivers (`0x01`/`0x02`/`0x08`) with `\SystemRoot\` & `\??\` path normalization |
| **Codecs** | `Drivers32`, Active Setup `Installed Components`, DirectShow filters |
| **Boot Execute & Hijacks** | `Session Manager\BootExecute`/`SetupExecute`/`Execute`/`S0InitialCommand`, `KnownDLLs`, `AppCertDlls`, `AppInit_DLLs` (32/64-bit), `.NET COR_PROFILER` / `COR_PROFILER_PATH`, `IFEO` (`Debugger`, `VerifierDlls`, `GlobalFlag` + `SilentProcessExit`) |
| **LSA, Network & Print** | `LSA` Security/Authentication/Notification/`SubAuth` Packages, `NetworkProvider\Order`, `NetSh` helper DLLs, `WinSock2` `Protocol_Catalog9` (`WSAPROTOCOL_INFOW` decoded) & `NameSpace_Catalog5` + `AutorunsDisabled`, `Print\Monitors` & `Print Processors` |
| **WMI & BITS** | `root\subscription` permanent consumers (`__EventFilter`, `CommandLineEventConsumer`, `ActiveScriptEventConsumer`, `__FilterToConsumerBinding`) + undoable deletion; BITS Jobs (`IBackgroundCopyManager::GetNotifyCmdLine`) + undoable cancellation |
| **Office, Fonts & Gadgets** | Word, Excel, PowerPoint, Outlook, Access, Publisher, Visio, Project, OneNote, InfoPath add-ins + Click-to-Run virtualized keys + `Options\OPEN*` + `XLSTART`/`STARTUP` folders; `Font Drivers`; Windows Sidebar Gadgets |
| **Unix / Cross-Platform Scaffolds** | Native `systemd` `.service` units, XDG autostart `.desktop` entries, and macOS `launchd` `.plist` (`LaunchAgents`/`LaunchDaemons`) parsers in `cross_platform.rs` |

---

## Installation & Verification

Download the latest release from [GitHub Releases](https://github.com/HrshD1eux/AllRuns/releases):

- **Windows Installer:** `AllRuns-X.Y.Z-win64-setup.exe` (Inno Setup 6, Start Menu integration & `AppUserModelID`)
- **Windows Portable:** `AllRuns-X.Y.Z-win64-portable.zip` (pre-configured with `allruns.portable`)
- **Linux (`x86_64`):** `AllRuns-X.Y.Z-linux-x86_64.tar.gz`
- **macOS (`arm64`):** `AllRuns-X.Y.Z-macos-arm64.tar.gz`

### Verify Release Integrity (OpenSSL)

Every release ships `SHA256SUMS.txt` signed by the repository key ([packaging/keys/release-signing.pub](packaging/keys/release-signing.pub)):

```bash
# 1. Verify the cryptographic signature on SHA256SUMS.txt
openssl dgst -sha256 -verify packaging/keys/release-signing.pub -signature SHA256SUMS.txt.sig SHA256SUMS.txt

# 2. Verify downloaded archive checksums
sha256sum -c SHA256SUMS.txt
```

On Windows PowerShell:

```powershell
Get-FileHash AllRuns-*-win64-* -Algorithm SHA256
```

### Portable Mode

Create an empty file named `allruns.portable` next to `allruns.exe` (or `allruns`). Settings, caches, and `undo_log.json` are stored under `./data/` next to the executable instead of `%LOCALAPPDATA%\AllRuns`.

---

## CLI Quick Start

`allruns-cli` shares the same core, collection, and verification engines for automated IR triage and CI pipelines:

```powershell
# Fast logon scan with offline Authenticode + Catalog verification
allruns-cli --scan --verify --category logon

# Export Sysinternals autorunsc-compatible CSV with MD5, SHA-1, SHA-256 & ImpHash
allruns-cli --scan --full-hashes --format autorunsc-csv > autoruns.csv

# Export XML .arn or JSON baseline snapshot
allruns-cli --scan --verify --save-baseline baseline.json
allruns-cli --scan --full-hashes --format autorunsc-xml > baseline.arn

# Compare live system against a JSON or Sysinternals XML .arn baseline
allruns-cli --diff baseline.json --format table

# Filter using structured DFIR queries
allruns-cli --scan --verify --query "state:running" --format table
allruns-cli --scan --verify --query "cat:wmi sig:unsigned -microsoft" --format json

# Inspect an offline/mounted Windows directory + user NTUSER.DAT hive
allruns-cli --offline-windows D:\Windows --offline-user-hive D:\Users\Alice\NTUSER.DAT --verify
```

---

## Query Syntax & Shortcuts

### Filter & Search Expressions (`Ctrl+F` / `--query`)

| Syntax | Meaning | Example |
|---|---|---|
| `cat:<name>` | Filter by ASEP category | `cat:wmi`, `cat:tasks`, `cat:winsock` |
| `sig:<state>` | Signature / publisher state | `sig:unsigned`, `sig:invalid`, `sig:microsoft`, `sig:catalog` |
| `state:<state>` | Activation or live process state | `state:enabled`, `state:disabled`, `state:running` |
| `status:<state>` | Target / diff state | `status:missing`, `status:added`, `status:changed`, `status:removed` |
| `vt:>N` | VirusTotal detections above threshold | `vt:>0`, `vt:>=3` |
| `-term` | Exclude matching term or Microsoft items | `-microsoft`, `-chrome` |
| `/regex/` | Case-insensitive regex match | `/powershell.*-enc/` |

### Desktop Keyboard Shortcuts

| Key | Action |
|---|---|
| `F5` | Rescan all persistence vectors |
| `Ctrl + F` | Focus search / filter box |
| `Ctrl + D` | Compare against JSON or XML `.arn` baseline |
| `Up` / `Down` | Navigate entries |
| `Space` | Toggle Enable / Disable (triggers Boot Guard if critical) |
| `Delete` | Delete entry (records Undo entry first) |
| `Ctrl + C` | Copy selected entry summary |
| `F1` | Open Help & Shortcuts window |

---

## Building from Source

### Prerequisites
- **Rust:** Stable toolchain (`edition = "2024"`, `clippy` + `rustfmt`)
- **Windows:** Windows SDK (`rc.exe` for Win32 icons/manifest/version info)
- **Linux (Ubuntu/Debian):**
  ```bash
  sudo apt-get update && sudo apt-get install -y \
    pkg-config libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev \
    libxkbcommon-dev libgtk-3-dev libgl1-mesa-dev
  ```
- **macOS:** Xcode Command Line Tools (`xcode-select --install`)

### Build & Verify

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

---

## Architecture

AllRuns is split cleanly into five focused workspace crates:

```text
crates/
├── allruns-core     # Data model, CreateProcess path/CLSID resolver, JSON & XML .arn snapshots,
│                    # deterministic diff engine, undo ledger, query parser, Critical Boot Guard
├── allruns-collect  # Windows ASEP collectors (ntdll/Win32/COM/WMI/BITS), offline hive loader,
│                    # cross_platform.rs (systemd/XDG/launchd), and reversible mutator
├── allruns-verify   # Parallel WinVerifyTrust + CatAdmin/CatRoot verification, countersignature timestamps,
│                    # single-pass SHA-256/MD5/SHA-1 & ImpHash, risk heuristics, opt-in VirusTotal v3
├── allruns-cli      # Scriptable IR CLI (table, json, csv, autorunsc-csv, autorunsc-xml, --diff)
└── allruns-ui       # Native egui/eframe desktop app with background workers & shell integrations
```

---

## Honest Limitations

- **`.arn` Binary Format:** AllRuns imports and exports Sysinternals XML-format `.arn` files (`UTF-8` / `UTF-16`); legacy proprietary binary `.arn` files are rejected with a clear error asking for an XML export.
- **Authenticode PE Signing:** Release archives and `SHA256SUMS.txt` are cryptographically signed with OpenSSL (`SHA256SUMS.txt.sig`), while the Windows PE executables (`allruns.exe`, `allruns-cli.exe`, setup `.exe`) remain unsigned until a public Windows Authenticode certificate is configured.
- **Cross-Platform Scope:** Linux (`systemd` / XDG `.desktop`) and macOS (`launchd` `.plist`) collector parsers compile, run, and pass CI natively on Ubuntu and macOS; live registry/service mutations and full ASEP depth target Windows x64.

---

## Policies & Documentation Portal

AllRuns includes static Light-theme web pages designed for **GitHub Pages** (`docs/`):

- **Portal Home & Screenshots:** [docs/index.html](docs/index.html) (`https://hrshd1eux.github.io/AllRuns/`)
- **Terms of Use & System Warnings:** [docs/terms.html](docs/terms.html) (`https://hrshd1eux.github.io/AllRuns/terms.html`)
- **Privacy Policy:** [docs/privacy.html](docs/privacy.html) (`https://hrshd1eux.github.io/AllRuns/privacy.html`)
- **Data Deletion & Uninstall Guide:** [docs/data-deletion.html](docs/data-deletion.html) (`https://hrshd1eux.github.io/AllRuns/data-deletion.html`)
- **Safety Advisories & Registry Recovery:** [docs/safety.html](docs/safety.html) (`https://hrshd1eux.github.io/AllRuns/safety.html`)

## Security & Contributing

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, architectural guidelines, PR checklist, and Conventional Commit automation rules.
- **Security Policy:** See [SECURITY.md](SECURITY.md) for offline-first guarantees and vulnerability disclosure instructions.

---

## License

Licensed under the **GNU General Public License v3.0 only** (`GPL-3.0-only`). See [LICENSE](LICENSE) for the full license text.

Copyright (C) 2026 **HrshD1eux** (`<hrshd1eux@proton.me>`).
