# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **AllRuns** (for example: path traversal, privilege-escalation flaw in UAC elevation, unsafe registry/COM mutation bypassing the Boot Guard, or signature verification bypass), please report it responsibly **privately** rather than opening a public issue:

- **Email:** `<hrshd1eux@proton.me>`
- **Subject:** `[AllRuns Security] Brief description`

Please include:
- Version / commit hash tested and OS version
- Clear reproduction steps or proof-of-concept
- Potential impact and suggested remediation (if known)

You will receive an acknowledgment as soon as possible, and confirmed issues will be patched cleanly with credit if desired.

---

## Security & Privacy Design Guarantees

1. **Offline-First & Zero Telemetry:** AllRuns makes zero network requests on startup or during default scans.
2. **Authenticode & Catalog Accuracy:** Default scans enforce `WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE` and fall back to Windows Catalog verification (`CryptCATAdmin*` / offline `CatRoot`) so inbox Windows components are never misclassified and offline scans cannot stall.
3. **Opt-In VirusTotal & Online CRL/OCSP:** Hash lookups (`SHA-256` only — binaries are never uploaded) and online certificate revocation checks are disabled unless explicitly enabled by the user.
4. **Sensitive Directory Hygiene:** AllRuns only inspects official Windows ASEP locations and referenced target paths; it never reads unrelated user browser profiles, SSH/GPG keys, or credential stores.
5. **Reversible Quarantine & Critical Boot Guard:** Mutations are logged atomically to `undo_log.json` prior to execution, and critical boot paths require secondary confirmation.
6. **Release Verification:** Verify all downloaded release archives against `SHA256SUMS.txt` and `SHA256SUMS.txt.sig` using [packaging/keys/release-signing.pub](packaging/keys/release-signing.pub).
