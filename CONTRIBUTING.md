# Contributing

Thanks for considering a contribution. The project is Windows-only and touches
scheduling, power and registry state, so changes should be small, testable and easy to
reverse.

## Development setup

- Windows 10/11 x64
- Rust stable (developed with 1.99.1)
- No extra runtime dependencies

Before opening a pull request:

```powershell
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

## Safety expectations

- Every automatic override must capture the prior state and restore it on focus change,
  disable, pause, clean exit and error paths where possible.
- Never report success when an underlying Win32/registry/command call failed. Report
  partial application separately.
- Do not add automatic service disabling, event-log clearing, Defender exclusions,
  network "tuning", temp-file cleanups or other destructive changes to Auto-Pilot.
- Any administrator-only or reboot-bound feature must be explicit, off by default,
  documented on its page and have a restore path.
- New FFI declarations need `#[repr(C)]` layouts, checked return values and tests where
  practical. Avoid adding `windows`-crate wrappers just for one call.
- Keep startup changes compatible with Windows Startup Apps (`StartupApproved`) and the
  per-user Startup folder. Do not silently re-enable an entry the user disabled.
- Update `README.md` when behavior, limitations, safety claims or startup behavior
  change. Keep the Legacy Recovery page and the About/safety copy consistent.

## Code style

- Run `cargo fmt`.
- Clippy must pass with `-D warnings` on Windows.
- Prefer focused modules over growing `app.rs` further when a change introduces new
  domain logic.
- Comments should explain *why* a Windows-specific decision exists, not restate the
  code.

## Pull requests

Include:

1. What problem is being solved.
2. Which module(s) changed and any user-visible behavior change.
3. How it was tested (tests, live Windows run, restricted-token run).
4. Any destructive or admin-only behavior added, and its restore path.

Keep unrelated refactors out of the same pull request.

## Security

Do not include secrets, personal paths, device identifiers or crash dumps containing
personal data in issues or pull requests. See [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the GNU General
Public License v3.0 (or later), matching the project license.
