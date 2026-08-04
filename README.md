# Catypto

A fast, cat-inspired TUI for encrypting files into single-file vault containers.

<img width="1893" height="992" alt="image" src="https://github.com/user-attachments/assets/557e1998-287e-4e5e-9ca4-7f3534e706cd" />

**Catypto** stores your files inside a single `.catypto` encrypted container. Everything is encrypted with XChaCha20-Poly1305 (AEAD), the master key is wrapped with Argon2id, and filenames + metadata are encrypted too.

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

Run the binary with no arguments to open the TUI:

```bash
catypto
```

### Key bindings

**Menu**
| Key | Action |
|-----|--------|
| `↑` / `↓` or `j` / `k` | Move selection |
| `Enter` | Select |
| `q` | Quit |

**Create vault**
| Key | Action |
|-----|--------|
| `Tab` / `↑` / `↓` | Move between fields |
| `←` / `→` | Change KDF profile |
| `Enter` / `Ctrl+C` | Submit |
| `Esc` | Back to menu |

**Vault screen**
| Key | Action |
|-----|--------|
| `a` | Add files into the vault |
| `x` | Delete selected item |
| `e` | Extract selected item |
| `i` | Vault info |
| `h` | Help |
| `q` / `Esc` | Close vault |

**File picker**
| Key | Action |
|-----|--------|
| `Enter` / `l` | Open directory / select file |
| `Space` | Toggle selection (add files mode) |
| `s` | Submit selection |
| `g` or `/` | Jump to a path |
| `~` | Go home |
| `h` | Go to parent directory |
| `j` / `k` | Move up / down |
| `Esc` | Cancel |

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
