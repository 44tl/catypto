use std::io::{self, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use rand::RngCore;
use serde::{Deserialize, Serialize};

pub const MAGIC: [u8; 8] = *b"CATYPT01";
pub const HEADER_LEN: u64 = 128;
pub const SALT_LEN: usize = 32;
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
const AAD_WRAP: &[u8] = b"catypto:keywrap:v1";

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub type Progress = dyn FnMut(u64, u64) + Send;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub ops: u32,
    pub mem_kib: u32,
    pub par: u32,
}
impl KdfParams {
    pub const FAST: Self = Self {
        ops: 2,
        mem_kib: 64 * 1024,
        par: 4,
    };
    pub const RECOMMENDED: Self = Self {
        ops: 3,
        mem_kib: 256 * 1024,
        par: 4,
    };
    pub const MAX: Self = Self {
        ops: 6,
        mem_kib: 1024 * 1024,
        par: 8,
    };
    pub const PROFILES: [Self; 3] = [Self::FAST, Self::RECOMMENDED, Self::MAX];
    pub fn label(&self) -> &'static str {
        match *self {
            Self::FAST => "Fast",
            Self::RECOMMENDED => "Recommended",
            Self::MAX => "Maximum",
            _ => "Custom",
        }
    }
}

pub fn derive_kek(password: &[u8], salt: &[u8], kdf: &KdfParams) -> Result<[u8; KEY_LEN], String> {
    let params =
        Params::new(kdf.mem_kib, kdf.ops, kdf.par, Some(KEY_LEN)).map_err(|e| e.to_string())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; KEY_LEN];
    argon
        .hash_password_into(password, salt, &mut out)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct Header {
    pub created_at: u32,
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub wrap_nonce: [u8; NONCE_LEN],
    pub wrap_ct: [u8; KEY_LEN],
    pub wrap_tag: [u8; TAG_LEN],
    pub version: u8,
}
impl Header {
    pub fn create(kdf: KdfParams) -> Header {
        let mut salt = [0u8; SALT_LEN];
        let mut wrap_nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        rand::thread_rng().fill_bytes(&mut wrap_nonce);
        Header {
            created_at: now() as u32,
            kdf,
            salt,
            wrap_nonce,
            wrap_ct: [0u8; KEY_LEN],
            wrap_tag: [0u8; TAG_LEN],
            version: 1,
        }
    }
    pub fn write(&self, w: &mut impl Write) -> io::Result<()> {
        w.write_all(&MAGIC)?;
        w.write_all(&(HEADER_LEN as u16).to_le_bytes())?;
        w.write_all(&self.created_at.to_le_bytes())?;
        w.write_all(&self.kdf.ops.to_le_bytes())?;
        w.write_all(&self.kdf.mem_kib.to_le_bytes())?;
        w.write_all(&[self.kdf.par as u8])?;
        w.write_all(&self.salt)?;
        w.write_all(&self.wrap_nonce)?;
        w.write_all(&self.wrap_ct)?;
        w.write_all(&self.wrap_tag)?;
        w.write_all(&[self.version])?;
        Ok(())
    }
    pub fn read(r: &mut impl Read) -> io::Result<Header> {
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic)?;
        if magic != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a catypto vault",
            ));
        }
        let mut buf = [0u8; HEADER_LEN as usize - 8];
        r.read_exact(&mut buf)?;
        let len = u16::from_le_bytes([buf[0], buf[1]]);
        if len as u64 != HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported vault header",
            ));
        }
        let created_at = u32::from_le_bytes(buf[2..6].try_into().unwrap());
        let ops = u32::from_le_bytes(buf[6..10].try_into().unwrap());
        let mem_kib = u32::from_le_bytes(buf[10..14].try_into().unwrap());
        let par = buf[14] as u32;
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&buf[15..47]);
        let mut wrap_nonce = [0u8; NONCE_LEN];
        wrap_nonce.copy_from_slice(&buf[47..71]);
        let mut wrap_ct = [0u8; KEY_LEN];
        wrap_ct.copy_from_slice(&buf[71..103]);
        let mut wrap_tag = [0u8; TAG_LEN];
        wrap_tag.copy_from_slice(&buf[103..119]);
        let version = buf[119];
        Ok(Header {
            created_at,
            kdf: KdfParams { ops, mem_kib, par },
            salt,
            wrap_nonce,
            wrap_ct,
            wrap_tag,
            version,
        })
    }
    pub fn wrap(&mut self, kek: &[u8; KEY_LEN], master: &[u8; KEY_LEN]) -> Result<(), String> {
        let cipher = XChaCha20Poly1305::new(kek.into());
        let ct = cipher
            .encrypt(
                (&self.wrap_nonce).into(),
                Payload {
                    msg: master,
                    aad: AAD_WRAP,
                },
            )
            .map_err(|_| "failed to wrap master key")?;
        self.wrap_ct.copy_from_slice(&ct[..KEY_LEN]);
        self.wrap_tag.copy_from_slice(&ct[KEY_LEN..]);
        Ok(())
    }
    pub fn unwrap(&self, kek: &[u8; KEY_LEN]) -> Option<[u8; KEY_LEN]> {
        let cipher = XChaCha20Poly1305::new(kek.into());
        let mut msg = [0u8; KEY_LEN + TAG_LEN];
        msg[..KEY_LEN].copy_from_slice(&self.wrap_ct);
        msg[KEY_LEN..].copy_from_slice(&self.wrap_tag);
        let pt = cipher
            .decrypt(
                (&self.wrap_nonce).into(),
                Payload {
                    msg: &msg,
                    aad: AAD_WRAP,
                },
            )
            .ok()?;
        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(&pt);
        Some(out)
    }
}
