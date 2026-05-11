# Command Line Interface

PyUniDbg provides a full-featured CLI for interacting with Android native libraries from the terminal.

## Installation

After installing PyUniDbg, the `pyunidbg` command is available globally:

```bash
pip install pyunidbg
# or from source
pip install -e ".[dev]"
```

You can invoke it in three ways:

```bash
# Console script (recommended)
pyunidbg <command> [options]

# Module entry point
python -m pyunidbg <command> [options]

# CLI subpackage directly
python -m pyunidbg.cli <command> [options]
```

## Global Options

These flags go **before** the command name:

| Flag | Description |
|------|-------------|
| `-v`, `--verbose` | Enable verbose/debug output |
| `-q`, `--quiet` | Suppress non-essential output |
| `--no-color` | Disable colored output (Rich markup) |

```bash
pyunidbg -v run libnative.so
pyunidbg --no-color info libnative.so --exports
```

---

## Commands

### `run` — Run a native library

Load a shared library into the emulator and optionally call a function.

```bash
pyunidbg run <library> [options]
```

| Option | Description |
|--------|-------------|
| `library` | Path to the `.so` file (required) |
| `-f`, `--function` | Function name to call after loading |
| `-a`, `--args` | Arguments to pass (space-separated) |
| `--arch` | Architecture: `arm` or `arm64` (default: `arm64`) |
| `--api-level` | Android API level (default: `29`) |
| `--no-jni-onload` | Skip calling `JNI_OnLoad` |
| `--timeout` | Execution timeout in seconds |
| `--trace` | Enable instruction tracing |

**Examples:**

```bash
# Load a library and call JNI_OnLoad
pyunidbg run libnative.so

# Call a specific function
pyunidbg run libnative.so -f myInit --args 0x1 0x2

# Run with instruction tracing enabled
pyunidbg run libnative.so -f init --trace

# ARM 32-bit library
pyunidbg run liblegacy.so --arch arm --api-level 21
```

---

### `call` — Call a JNI function

Call a JNI function in a native library and print the result. Handles argument type parsing automatically.

```bash
pyunidbg call <library> -f <function> [options]
```

| Option | Description |
|--------|-------------|
| `library` | Path to the `.so` file (required) |
| `-f`, `--function` | Function name to call (required) |
| `-a`, `--args` | Arguments (strings, numbers, hex, JSON, `@file`) |
| `--apk` | APK file for package context |
| `--package` | Package name (default: from APK or `com.example.app`) |
| `--arch` | Architecture: `arm` or `arm64` (default: `arm64`) |
| `--context` | Include Android Context as first argument |
| `--json-arg` | JSON object argument (can be repeated) |
| `--raw` | Print raw result without formatting |
| `-o`, `--output` | Save result to file |

**Argument type detection:**

Arguments passed via `--args` are auto-parsed:

- `0xFF` → integer (hex)
- `42`, `-5` → integer
- `true`, `false` → boolean
- `null` → None
- `{"key":"val"}` → JSON object
- `[1,2,3]` → JSON array
- `@file.json` → file contents (parsed as JSON if valid)
- anything else → string

**Examples:**

```bash
# Call a JNI function with string args
pyunidbg call libnative.so -f Java_com_example_getSign \
    --args search '{"key":"value"}' uuid123

# Call with Android Context
pyunidbg call libnative.so -f Java_com_example_init --context

# Use JSON from a file
pyunidbg call libnative.so -f Java_com_example_process \
    --args @request.json --raw

# Save result to file
pyunidbg call libnative.so -f Java_com_example_encrypt \
    --args "secret" -o result.txt
```

---

### `analyze` — Analyze a library

Run analysis passes (coverage, tracing, taint) on a library.

```bash
pyunidbg analyze <library> [options]
```

| Option | Description |
|--------|-------------|
| `library` | Path to the `.so` file (required) |
| `--coverage` | Enable code coverage tracking |
| `--trace` | Enable instruction tracing |
| `--taint` | Enable taint analysis |
| `-f`, `--function` | Function to analyze |
| `-o`, `--output` | Output file path |
| `--format` | Output format: `json`, `drcov`, `lcov`, `html` |
| `--arch` | Architecture: `arm` or `arm64` (default: `arm64`) |

**Examples:**

```bash
# Coverage analysis with drcov export (for Lighthouse/IDA)
pyunidbg analyze libnative.so --coverage -f targetFunc \
    -o coverage.drcov --format drcov

# Instruction trace
pyunidbg analyze libnative.so --trace -f decrypt -o trace.json

# Taint analysis on a specific function
pyunidbg analyze libnative.so --taint -f processInput

# HTML coverage report
pyunidbg analyze libnative.so --coverage -f main \
    -o report.html --format html
```

---

### `debug` — Start GDB server

Start a GDB-compatible debug server for remote debugging.

```bash
pyunidbg debug <library> [options]
```

| Option | Description |
|--------|-------------|
| `library` | Path to the `.so` file (required) |
| `-p`, `--port` | GDB server port (default: `1234`) |
| `--host` | GDB server host (default: `localhost`) |
| `--arch` | Architecture: `arm` or `arm64` (default: `arm64`) |
| `-b`, `--breakpoint` | Set breakpoint at address or function (repeatable) |

**Examples:**

```bash
# Start GDB server on default port
pyunidbg debug libnative.so

# Custom port with breakpoints
pyunidbg debug libnative.so -p 5555 \
    -b Java_com_example_decrypt -b 0x1234

# Connect from GDB
gdb -ex 'target remote localhost:1234'
```

---

### `info` — Library information

Display metadata about a native library (symbols, sections, dependencies).

```bash
pyunidbg info <library> [options]
```

| Option | Description |
|--------|-------------|
| `library` | Path to the `.so` file (required) |
| `--symbols` | List all symbols |
| `--exports` | List exported symbols only |
| `--imports` | List imported symbols |
| `--sections` | List ELF sections |
| `--deps` | List library dependencies |
| `--json` | Output as JSON |

**Examples:**

```bash
# Basic library info + dependencies
pyunidbg info libnative.so

# List all exports
pyunidbg info libnative.so --exports

# JSON output for scripting
pyunidbg info libnative.so --json

# Full dump
pyunidbg info libnative.so --symbols --sections --deps
```

---

### `disasm` — Disassemble code

Disassemble instructions from a library.

```bash
pyunidbg disasm <library> [options]
```

| Option | Description |
|--------|-------------|
| `library` | Path to the `.so` file (required) |
| `-f`, `--function` | Function name to disassemble |
| `-a`, `--address` | Address to disassemble (hex or decimal) |
| `-n`, `--count` | Number of instructions (default: `20`) |
| `--arch` | Architecture: `arm` or `arm64` (default: `arm64`) |
| `--syntax` | Disassembly syntax: `intel` or `att` (default: `intel`) |

**Examples:**

```bash
# Disassemble a function
pyunidbg disasm libnative.so -f Java_com_example_encrypt

# Disassemble at an address
pyunidbg disasm libnative.so -a 0x1234 -n 50

# AT&T syntax
pyunidbg disasm libnative.so -f main --syntax att
```

---

### `hook` — Run with hooks

Load a library and execute a Python hook script.

```bash
pyunidbg hook <library> -s <script> [options]
```

| Option | Description |
|--------|-------------|
| `library` | Path to the `.so` file (required) |
| `-s`, `--script` | Python hook script (required) |
| `-f`, `--function` | Function to call after hooks are applied |
| `--arch` | Architecture: `arm` or `arm64` (default: `arm64`) |

The hook script receives `emu` (emulator), `module` (loaded library), and `console` in its global scope.

**Example hook script (`hooks.py`):**

```python
@emu.hook.function("strlen")
def on_strlen(emu, address, args):
    s = emu.read_string(args[0])
    console.print_info(f"strlen({s!r}) called")
    return HookAction.CONTINUE
```

```bash
pyunidbg hook libnative.so -s hooks.py -f Java_com_example_init
```

---

### `export` — Export results

Export analysis results or library information in various formats.

```bash
pyunidbg export <library> -o <file> [options]
```

| Option | Description |
|--------|-------------|
| `library` | Path to the `.so` file (required) |
| `-o`, `--output` | Output file path (required) |
| `--format` | Output format: `json`, `html`, `drcov`, `markdown` |
| `--type` | What to export: `info`, `coverage`, `trace`, `report` |
| `-f`, `--function` | Function to analyze before exporting |
| `--arch` | Architecture: `arm` or `arm64` (default: `arm64`) |

**Examples:**

```bash
# Export library info as JSON
pyunidbg export libnative.so -o info.json --type info

# Export coverage in drcov format
pyunidbg export libnative.so -o cov.drcov --format drcov --type coverage

# Generate full HTML report
pyunidbg export libnative.so -o report.html --format html --type report

# Export execution trace
pyunidbg export libnative.so -o trace.json --type trace -f targetFunc
```

---

### `config` — Manage configuration

View and modify PyUniDbg configuration.

```bash
pyunidbg config [options]
```

| Option | Description |
|--------|-------------|
| `--show` | Show current configuration |
| `--set KEY=VALUE` | Set a configuration value (repeatable) |
| `--get KEY` | Get a specific configuration value |
| `--reset` | Reset to default configuration |
| `--path` | Show configuration file path |

**Examples:**

```bash
# Show all config
pyunidbg config --show

# Set values
pyunidbg config --set arch=arm64 --set api_level=30

# Get a single value
pyunidbg config --get arch

# Reset to defaults
pyunidbg config --reset

# Find config file location
pyunidbg config --path
```

---

### `scan` — Scan/list functions

Scan a library and list its functions with type information.

```bash
pyunidbg scan <library> [options]
```

| Option | Description |
|--------|-------------|
| `library` | Path to the `.so` file (required) |
| `-f`, `--filter` | Filter functions by name pattern (supports wildcards) |
| `--jni` | Show only JNI functions (`Java_*`) |
| `--exports` | Show only exported functions |
| `--with-address` | Include function addresses in output |
| `--demangle` | Demangle C++ symbol names |
| `--json` | Output as JSON |
| `--limit` | Limit number of results (0 = no limit) |
| `--sort` | Sort by: `name`, `address`, `size` (default: `name`) |
| `--apk` | APK file to extract JNI signatures from |
| `--signatures` | JSON file with JNI method signatures |

**Examples:**

```bash
# List all JNI functions
pyunidbg scan libnative.so --jni

# JNI functions with signatures extracted from APK
pyunidbg scan libnative.so --jni --apk app.apk --with-address

# All exports with C++ demangling
pyunidbg scan libnative.so --exports --demangle

# Filter by pattern
pyunidbg scan libnative.so -f "*encrypt*" --with-address

# JSON output, sorted by address
pyunidbg scan libnative.so --exports --json --sort address

# Top 20 largest functions
pyunidbg scan libnative.so --sort size --limit 20
```

---

### `version` — Show version

Display PyUniDbg version and dependency versions.

```bash
pyunidbg version [--json]
```

| Option | Description |
|--------|-------------|
| `--json` | Output as JSON |

```bash
pyunidbg version
pyunidbg version --json
```

---

## Command Aliases

Most commands have short aliases for convenience:

| Command | Aliases |
|---------|---------|
| `run` | `r`, `exec` |
| `call` | `c`, `invoke` |
| `analyze` | `a`, `analyse` |
| `debug` | `d`, `gdb` |
| `info` | `i`, `show` |
| `disasm` | `dis`, `disassemble` |
| `hook` | `h` |
| `export` | `e`, `save` |
| `config` | `cfg` |
| `version` | `v` |
| `scan` | `s`, `functions`, `funcs` |

```bash
# These are equivalent:
pyunidbg run libnative.so
pyunidbg r libnative.so

pyunidbg info libnative.so --exports
pyunidbg i libnative.so --exports
```

---

## Scripting & Automation

### JSON output

Most commands support `--json` for machine-readable output:

```bash
# Pipe to jq
pyunidbg scan libnative.so --jni --json | jq '.[].name'

# Save info
pyunidbg info libnative.so --json > lib_info.json

# Process version info
pyunidbg version --json | python -c "import sys,json; print(json.load(sys.stdin)['pyunidbg'])"
```

### Raw output

The `call` command supports `--raw` for unformatted output, useful in shell pipelines:

```bash
result=$(pyunidbg call libnative.so -f getToken --args user123 --raw)
echo "Token: $result"
```

### Exit codes

All commands return standard exit codes:

- `0` — success
- `1` — error (missing file, function not found, runtime failure)

```bash
pyunidbg info libnative.so --exports || echo "Failed to inspect library"
```
