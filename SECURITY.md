# Security Policy

PyUniDbg is a research / reverse-engineering tool. It runs untrusted native
code in a userspace emulator and exposes a number of surfaces (CLI, Python
API, GDB stub, optional web UI) where security issues can surface.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.2.x   | yes       |
| 0.1.x   | no        |

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security problems.

Instead, email **bendalisoftpro@gmail.com** with:

- A short description of the vulnerability and its impact.
- A minimal proof-of-concept (Python script, target binary or APK trimmed
  as much as possible).
- The PyUniDbg version, Python version and operating system.
- Whether you would like public credit when the fix lands.

You should receive an acknowledgement within **5 working days**. We aim to
ship a fixed release within **30 days** of triage for high-severity issues.

## Scope

In-scope examples:

- Memory-safety bugs in the loader, syscall, JNI or libc layers that allow
  the emulated guest to escape the sandbox or corrupt the host process.
- Vulnerabilities in the optional web UI (`pyunidbg[web]`) that allow
  unauthorised access, code execution or path traversal on the host.
- GDB-stub / DAP-stub protocol issues exploitable by a remote attacker
  connecting to a debugging session.
- Supply-chain issues with the published `pyunidbg` PyPI package.

Out of scope:

- Denial-of-service caused by the emulator faithfully running malicious
  guest code (that is the entire point).
- Findings that require local code execution as the same user already
  running PyUniDbg.

## Acceptable use

PyUniDbg is intended for **legitimate security research, education and
software analysis on binaries you own or are authorised to analyse**. By
using the project you accept full responsibility for compliance with
applicable laws and licence agreements.
