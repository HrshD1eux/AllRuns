## Summary
Describe what this PR changes and why.

## Type of Change
- [ ] `feat:` New feature / ASEP collector / format
- [ ] `fix:` Bug fix
- [ ] `docs:` Documentation update
- [ ] `ci:` / `chore:` Build, CI, packaging, or maintenance

## Checklist
- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace` passes
- [ ] `#[cfg(windows)]` guards added around any Windows-only dependencies/APIs
- [ ] No unsolicited network calls introduced; mutations record `UndoRecord` and respect Critical Boot Guard
