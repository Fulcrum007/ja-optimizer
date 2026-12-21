# Security Policy

## Supported versions

The latest released version on the default branch is supported with security fixes.
Older builds may no longer be supported.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability that could allow privilege
escalation, arbitrary command execution, unintended persistent system changes or
disclosure of local data.

Use GitHub's private vulnerability reporting / Security Advisories for this repository.
Include:

- Affected version and Windows build.
- Clear reproduction steps and expected vs observed behavior.
- Which privilege level (standard user, elevated same account, elevated different
  account, restricted token) is required.
- Any relevant log lines from `%LOCALAPPDATA%\JA_Performance_Suite\session.log` with
  personal paths removed.

## Scope and threat model

JA Performance Suite is a local desktop utility that intentionally writes registry and
power-plan state when an administrator opts in. It does not run a service, kernel driver,
network listener or auto-updater.

In scope:

- Memory-safety or FFI defects reachable from normal use or malformed input.
- Privilege-boundary bugs in elevation, startup registration or restore paths.
- Unintended persistent writes that contradict the UI's safety model.
- Command injection through configuration, rules or legacy recovery data.

Out of scope:

- Changes the user explicitly requested through an administrator-only page, when the
  page documents them and provides the restore path.
- Malware running with the same privileges as the user.
- Denial of service caused by the user's own configuration of extreme process rules.
- Issues in third-party crates unless JA Performance Suite's use of them creates a
  project-specific vulnerability.

## Hardening notes

- Startup registration respects Windows `StartupApproved` state and never silently
  re-enables an entry disabled in Startup Apps.
- Unreadable configuration files are preserved and saving is disabled for that session
  instead of overwriting data.
- External commands are invoked with argument arrays, not shell-concatenated strings.
