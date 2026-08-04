# Catypto

**Catypto** stores your files inside a single `.catypto` encrypted container. Everything is encrypted with XChaCha20-Poly1305 (AEAD), the master key is wrapped with Argon2id, and filenames + metadata are encrypted too.

<img width="1878" height="967" alt="image" src="https://github.com/user-attachments/assets/8bd6de7a-f9c5-439f-b081-15ff6dcd0f3a" />

---

## Features

- **Single-file vaults** — all your files live in one `.catypto` container
- **XChaCha20-Poly1305** — modern, fast AEAD encryption
- **Argon2id key derivation** — configurable security vs. speed
- **Encrypted filenames & metadata** — nothing leaks in plaintext
- **Keyboard-driven TUI** — vim-style navigation built in
- **Progress tracking** — see speed and status during long operations
- **Cancellable operations** — press Esc to cancel safely
- **Smooth, cat-themed UI** — because security should be cozy

---

## Building

```bash
cargo build --release
```

The binary will be at `target/release/catypto.exe` (Windows) or `target/release/catypto` (Linux/macOS).

---

## Usage

### Interactive TUI Mode

Run the binary with no arguments to open the TUI:

```bash
catypto
```

Or open a vault directly:

```bash
catypto /path/to/vault.catypto
```

You can also specify a file to write logs to (preventing TUI corruption):

```bash
catypto --log debug.log
```

#### Key bindings

**Menu**
| Key | Action |
|-----|--------|
| `↑` / `↓` or `j` / `k` | Move selection |
| `Enter` | Select |
| `q` / `Ctrl+C` | Quit |

**Create vault**
| Key | Action |
|-----|--------|
| `Tab` / `↑` / `↓` | Move between fields |
| `←` / `→` | Change KDF profile |
| `Enter` | Advance / Submit |
| `Esc` | Back to menu |
| `Ctrl+C` | Quit |

**Vault screen**
| Key | Action |
|-----|--------|
| `a` | Add files/folders into the vault |
| `x` | Delete selected item (or multi-selected batch) |
| `e` | Extract selected item |
| `E` | Extract all items (or multi-selected batch) |
| `Space` | Toggle multi-select selection |
| `/` | Search/filter files in the vault |
| `r` | Rename selected item |
| `p` | Preview selected text file |
| `v` | Verify vault integrity |
| `i` | Show vault details (scrollable with `j`/`k`) |
| `h` | View TUI help (scrollable with `j`/`k`) |
| `q` / `Esc` | Close vault / Go back |

**File picker**
| Key | Action |
|-----|--------|
| `Enter` / `l` | Open directory / select file |
| `Space` | Toggle selection (add files mode) |
| `s` | Submit selection / Use current directory |
| `g` or `/` | Jump to a path |
| `~` | Go home |
| `h` | Go to parent directory |
| `j` / `k` | Move up / down |
| `Esc` | Cancel |

---

### Non-Interactive CLI Mode

Catypto supports scripting and headless operation:

```bash
# Create a new vault
catypto create --path vault.catypto --password-file pw.txt --name "My Safe" --kdf recommended

# Add files/directories
catypto add vault.catypto file1.txt doc_dir/

# List files inside a vault
catypto list vault.catypto

# Extract files (specify --all or file IDs)
catypto extract vault.catypto --all --dest ./out
catypto extract vault.catypto 1 3 --dest ./out

# Verify vault integrity
catypto verify vault.catypto

# Change vault password
catypto change-password vault.catypto --password-file new_pw.txt
```

---

### Configuration

You can customize default options by creating a `~/.catypto.toml` configuration file:

```toml
[defaults]
kdf = "recommended" # Options: "fast", "recommended", "max"
```

---

## How it works

A `.catypto` container is laid out like this:

```
0       8      magic            b"CATYPT01"
8       2      header_len       u16 (always 128)
10      4      created_at       u32 unix seconds
14      4      kdf_ops          u32 argon2 time cost
18      4      kdf_mem_kib      u32 argon2 memory (KiB)
22      1      kdf_par          u8  argon2 parallelism
23      32     kdf_salt         argon2 salt
55      24     wrap_nonce       XChaCha20-Poly1305 nonce
79      32     wrap_ct          wrapped 256-bit master key
111     16     wrap_tag         poly1305 tag
127     1      format_version   u8 (1)
= 128 bytes header

then a stream of records:
  record 0 : encrypted manifest (bincode)         nonce counter 0
  records 1..n : encrypted file chunks (1 MiB)    nonce counter 1..n

record framing:  [u64 plaintext_len][ciphertext(plaintext_len + 16 tag)]
```

The master key is rotated on every modification. The KDF salt stays the same so you can unlock the vault with the same password.

---

## Security notes

- Use a strong password (8+ characters recommended).
- The master key is rotated every time the vault is modified.
- Cancelling an operation keeps your vault unchanged.
- Filenames and metadata are encrypted — only file sizes leak.
