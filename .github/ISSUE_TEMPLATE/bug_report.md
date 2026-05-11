---
name: Bug report
about: Report a defect in PyUniDbg
title: "[bug] "
labels: bug
assignees: ""
---

## Summary

A clear, one-sentence description of the bug.

## Environment

- PyUniDbg version: <!-- `pyunidbg version` -->
- Python version: <!-- `python --version` -->
- OS / arch: <!-- e.g. Ubuntu 24.04 x86_64, macOS 14 arm64 -->
- Install method: <!-- pip / source / pyunidbg[web] / pyunidbg[all] -->

## Reproduction

Minimal Python (or CLI) snippet that triggers the bug. Please include the
target architecture (`arm`, `arm64`, `x86`, `x86_64`) and, if relevant, a
trimmed-down `.so` / `dylib` reproducer (or a description of one).

```python
# ...
```

## Expected behaviour

What you expected to happen.

## Actual behaviour

What actually happened. Include the **full traceback** and any
`pyunidbg.log` / GDB stub / web UI console output.

## Additional context

Anti-debug present? Custom JNI? Stripped binary? Anything else relevant.
