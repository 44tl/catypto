use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use zeroize::Zeroize;
pub const MAGIC: [u8; 8] = *b"CATYPT01";
pub const HEADER_LEN: u64 = 128;
pub const SALT_LEN: usize = 32;
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const CHUNK: u64 = 1024 * 1024;
const AAD_WRAP: &[u8] = b"catypto:keywrap:v1";
const AAD_MANIFEST: &[u8] = b"catypto:manifest:v1";
const AAD_DATA: &[u8] = b"catypto:data:v1";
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
    let mut digest = Sha512::new();
    digest.update(password);
    let mut pw = digest.finalize();
    let params =
        Params::new(kdf.mem_kib, kdf.ops, kdf.par, Some(KEY_LEN)).map_err(|e| e.to_string())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; KEY_LEN];
    argon
        .hash_password_into(&pw, salt, &mut out)
        .map_err(|e| e.to_string())?;
    pw.zeroize();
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
fn nonce_for(counter: u64) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[16..24].copy_from_slice(&counter.to_le_bytes());
    n
}
fn encrypt(key: &[u8; KEY_LEN], counter: u64, aad: &[u8], pt: &[u8]) -> io::Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .encrypt((&nonce_for(counter)).into(), Payload { msg: pt, aad })
        .map_err(|_| io::Error::other("encryption failed"))
}
fn decrypt(key: &[u8; KEY_LEN], counter: u64, aad: &[u8], ct: &[u8]) -> io::Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt((&nonce_for(counter)).into(), Payload { msg: ct, aad })
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "authentication failed"))
}
pub fn write_record(
    w: &mut impl Write,
    key: &[u8; KEY_LEN],
    counter: u64,
    aad: &[u8],
    pt: &[u8],
) -> io::Result<u64> {
    let ct = encrypt(key, counter, aad, pt)?;
    w.write_all(&(pt.len() as u64).to_le_bytes())?;
    w.write_all(&ct)?;
    Ok(8 + ct.len() as u64)
}
pub fn read_record(
    r: &mut impl Read,
    key: &[u8; KEY_LEN],
    counter: u64,
    aad: &[u8],
) -> io::Result<(Vec<u8>, u64)> {
    let mut lenb = [0u8; 8];
    r.read_exact(&mut lenb)?;
    let len = u64::from_le_bytes(lenb) as usize;
    let mut ct = vec![0u8; len + TAG_LEN];
    r.read_exact(&mut ct)?;
    let pt = decrypt(key, counter, aad, &ct)?;
    Ok((pt, 8 + ct.len() as u64))
}
fn num_records(size: u64) -> u64 {
    if size == 0 { 0 } else { (size - 1) / CHUNK + 1 }
}
fn record_bytes(size: u64) -> u64 {
    if size == 0 {
        return 0;
    }
    let full = (size / CHUNK) * (CHUNK + 24);
    let rem = size % CHUNK;
    if rem > 0 { full + rem + 24 } else { full }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub label: String,
    pub created_at: u64,
    pub modified_at: u64,
    pub files: Vec<ManifestEntry>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub id: u64,
    pub name: String,
    pub size: u64,
    pub added_at: u64,
    pub first_counter: u64,
    pub data_offset: u64,
    pub data_len: u64,
}
enum RebuildOp {
    Keep {
        id: u64,
    },
    Add {
        name: String,
        path: PathBuf,
        size: u64,
    },
}
#[derive(Clone)]
pub struct Vault {
    pub path: PathBuf,
    pub header: Header,
    pub master: [u8; KEY_LEN],
    pub kek: [u8; KEY_LEN],
    pub manifest: Manifest,
    pub payload_start: u64,
}
impl Drop for Vault {
    fn drop(&mut self) {
        self.master.zeroize();
        self.kek.zeroize();
    }
}
impl Vault {
    pub fn label(&self) -> &str {
        if self.manifest.label.is_empty() {
            self.path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("vault")
        } else {
            &self.manifest.label
        }
    }
    pub fn entry(&self, id: u64) -> Option<&ManifestEntry> {
        self.manifest.files.iter().find(|e| e.id == id)
    }
    pub fn encrypted_size(&self) -> u64 {
        self.manifest.files.iter().map(|e| e.data_len).sum::<u64>()
    }
    pub fn plain_size(&self) -> u64 {
        self.manifest.files.iter().map(|e| e.size).sum::<u64>()
    }
    pub fn create(
        path: &Path,
        password: &[u8],
        label: &str,
        kdf: KdfParams,
        progress: &mut Progress,
    ) -> Result<(), String> {
        if path.exists() {
            return Err(format!("{} already exists", path.display()));
        }
        let mut header = Header::create(kdf);
        let mut kek = derive_kek(password, &header.salt, &kdf)?;
        let mut master = [0u8; KEY_LEN];
        rand::thread_rng().fill_bytes(&mut master);
        header.wrap(&kek, &master)?;
        let manifest = Manifest {
            version: 1,
            label: label.to_string(),
            created_at: now(),
            modified_at: now(),
            files: Vec::new(),
        };
        let mbytes =
            bincode::serialize(&manifest).map_err(|e| format!("serialize manifest: {e}"))?;
        let mut f = File::create(path).map_err(|e| format!("create vault: {e}"))?;
        header
            .write(&mut f)
            .map_err(|e| format!("write header: {e}"))?;
        write_record(&mut f, &master, 0, AAD_MANIFEST, &mbytes)
            .map_err(|e| format!("write manifest: {e}"))?;
        f.sync_all().map_err(|e| format!("sync vault: {e}"))?;
        progress(1, 1);
        master.zeroize();
        kek.zeroize();
        Ok(())
    }
    pub fn open(path: &Path, password: &[u8]) -> Result<Vault, String> {
        let mut f = File::open(path).map_err(|e| format!("open vault: {e}"))?;
        let header = Header::read(&mut f).map_err(|e| e.to_string())?;
        let kek = derive_kek(password, &header.salt, &header.kdf)?;
        let master = header
            .unwrap(&kek)
            .ok_or_else(|| "wrong password, the vault does not purr open".to_string())?;
        let (mbytes, consumed) = read_record(&mut f, &master, 0, AAD_MANIFEST)
            .map_err(|e| format!("manifest is corrupt or wrong password: {e}"))?;
        let manifest: Manifest =
            bincode::deserialize(&mbytes).map_err(|e| format!("manifest parse failed: {e}"))?;
        let payload_start = HEADER_LEN + consumed;
        Ok(Vault {
            path: path.to_path_buf(),
            header,
            master,
            kek,
            manifest,
            payload_start,
        })
    }
    fn rebuild(
        &mut self,
        ops: Vec<RebuildOp>,
        progress: &mut Progress,
        cancel: &AtomicBool,
    ) -> Result<(), String> {
        let mut next_id = self.manifest.files.iter().map(|e| e.id).max().unwrap_or(0) + 1;
        let mut new_files: Vec<ManifestEntry> = Vec::with_capacity(ops.len());
        let mut counter: u64 = 1;
        let mut data_offset: u64 = 0;
        let mut total: u64 = 0;
        for op in &ops {
            let (id, name, size, added_at) = match op {
                RebuildOp::Keep { id } => {
                    let e = self
                        .entry(*id)
                        .ok_or_else(|| format!("internal: missing entry {id}"))?;
                    (e.id, e.name.clone(), e.size, e.added_at)
                }
                RebuildOp::Add { name, size, .. } => {
                    let id = next_id;
                    next_id += 1;
                    (id, name.clone(), *size, now())
                }
            };
            total += size;
            let data_len = record_bytes(size);
            new_files.push(ManifestEntry {
                id,
                name,
                size,
                added_at,
                first_counter: counter,
                data_offset,
                data_len,
            });
            counter += num_records(size);
            data_offset += data_len;
        }
        let temp = self.temp_path()?;
        let mut old_master = self.master;
        let mut new_header = Header {
            created_at: self.header.created_at,
            kdf: self.header.kdf,
            salt: self.header.salt,
            wrap_nonce: [0u8; NONCE_LEN],
            wrap_ct: [0u8; KEY_LEN],
            wrap_tag: [0u8; TAG_LEN],
            version: 1,
        };
        rand::thread_rng().fill_bytes(&mut new_header.wrap_nonce);
        let mut new_master = [0u8; KEY_LEN];
        rand::thread_rng().fill_bytes(&mut new_master);
        new_header.wrap(&self.kek, &new_master)?;
        let manifest = Manifest {
            version: 1,
            label: self.manifest.label.clone(),
            created_at: self.manifest.created_at,
            modified_at: now(),
            files: new_files,
        };
        let mbytes = bincode::serialize(&manifest).map_err(|e| e.to_string())?;
        let result = (|| -> io::Result<()> {
            let mut out = File::create(&temp)?;
            new_header.write(&mut out)?;
            write_record(&mut out, &new_master, 0, AAD_MANIFEST, &mbytes)?;
            let mut old = File::open(&self.path)?;
            let mut done: u64 = 0;
            let mut wc: u64 = 1;
            for op in &ops {
                if cancel.load(Ordering::Relaxed) {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
                }
                match op {
                    RebuildOp::Keep { id } => {
                        let oe = self
                            .entry(*id)
                            .ok_or_else(|| io::Error::other("missing kept entry"))?;
                        old.seek(SeekFrom::Start(self.payload_start + oe.data_offset))?;
                        let mut remaining = oe.data_len;
                        let mut rc = oe.first_counter;
                        while remaining > 0 {
                            let (pt, consumed) = read_record(&mut old, &old_master, rc, AAD_DATA)?;
                            write_record(&mut out, &new_master, wc, AAD_DATA, &pt)?;
                            rc += 1;
                            wc += 1;
                            remaining -= consumed;
                            done = done.saturating_add(pt.len() as u64).min(total);
                            progress(done, total);
                            if cancel.load(Ordering::Relaxed) {
                                return Err(io::Error::new(
                                    io::ErrorKind::Interrupted,
                                    "cancelled",
                                ));
                            }
                        }
                    }
                    RebuildOp::Add { path, .. } => {
                        let mut f = File::open(path)?;
                        let mut wbuf = vec![0u8; CHUNK as usize];
                        loop {
                            let mut n = 0usize;
                            while n < wbuf.len() {
                                let r = f.read(&mut wbuf[n..])?;
                                if r == 0 {
                                    break;
                                }
                                n += r;
                            }
                            if n == 0 {
                                break;
                            }
                            write_record(&mut out, &new_master, wc, AAD_DATA, &wbuf[..n])?;
                            wc += 1;
                            done = done.saturating_add(n as u64);
                            progress(done.min(total), total);
                            if cancel.load(Ordering::Relaxed) {
                                return Err(io::Error::new(
                                    io::ErrorKind::Interrupted,
                                    "cancelled",
                                ));
                            }
                        }
                    }
                }
            }
            progress(total, total);
            out.sync_all()?;
            Ok(())
        })();
        if let Err(e) = result {
            let _ = std::fs::remove_file(&temp);
            old_master.zeroize();
            return Err(e.to_string());
        }
        if self.path.exists() {
            std::fs::remove_file(&self.path).map_err(|e| format!("remove old vault: {e}"))?;
        }
        std::fs::rename(&temp, &self.path).map_err(|e| format!("replace vault: {e}"))?;
        old_master.zeroize();
        self.header = new_header;
        self.master = new_master;
        self.manifest = manifest;
        self.payload_start = HEADER_LEN + 8 + mbytes.len() as u64 + TAG_LEN as u64;
        Ok(())
    }
    fn temp_path(&self) -> Result<PathBuf, String> {
        let base = format!("{}.tmp", self.path.display());
        if !Path::new(&base).exists() {
            return Ok(PathBuf::from(base));
        }
        let mut n = 1u32;
        loop {
            let p = format!("{base}.{n}");
            if !Path::new(&p).exists() {
                return Ok(PathBuf::from(p));
            }
            n += 1;
            if n > 100_000 {
                return Err("could not allocate a temp file".to_string());
            }
        }
    }
    pub fn add_paths(
        &mut self,
        paths: &[PathBuf],
        progress: &mut Progress,
        cancel: &AtomicBool,
    ) -> Result<(), String> {
        let mut ops: Vec<RebuildOp> = self
            .manifest
            .files
            .iter()
            .map(|e| RebuildOp::Keep { id: e.id })
            .collect();
        let existing: std::collections::HashSet<String> =
            self.manifest.files.iter().map(|e| e.name.clone()).collect();
        let mut added: Vec<(String, PathBuf, u64)> = Vec::new();
        for p in paths {
            let md = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
            if md.is_dir() {
                for entry in walkdir::WalkDir::new(p)
                    .follow_links(false)
                    .into_iter()
                    .filter_map(|e| e.ok())
                {
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let rel = entry.path().strip_prefix(p).unwrap_or(entry.path());
                    let name = if let Some(dir) = p.file_name().and_then(|n| n.to_str()) {
                        format!("{}/{}", dir, rel.to_string_lossy().replace('\\', "/"))
                    } else {
                        rel.to_string_lossy().replace('\\', "/")
                    };
                    let size = std::fs::metadata(entry.path())
                        .map(|m| m.len())
                        .unwrap_or(0);
                    added.push((name, entry.path().to_path_buf(), size));
                }
            } else {
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| format!("{}: unsupported name", p.display()))?
                    .to_string();
                added.push((name, p.to_path_buf(), md.len()));
            }
        }
        if added.is_empty() {
            return Err("no files found to add".to_string());
        }
        for (name, _, _) in &added {
            if existing.contains(name) {
                return Err(format!("already in vault: {name}"));
            }
        }
        let mut seen: std::collections::HashSet<String> = existing.clone();
        for (name, _, _) in &added {
            if !seen.insert(name.clone()) {
                return Err(format!("duplicate file in selection: {name}"));
            }
        }
        for (name, path, size) in added {
            ops.push(RebuildOp::Add { name, path, size });
        }
        self.rebuild(ops, progress, cancel)
    }
    pub fn delete_ids(
        &mut self,
        ids: &[u64],
        progress: &mut Progress,
        cancel: &AtomicBool,
    ) -> Result<(), String> {
        let del: std::collections::HashSet<u64> = ids.iter().copied().collect();
        let ops: Vec<RebuildOp> = self
            .manifest
            .files
            .iter()
            .filter(|e| !del.contains(&e.id))
            .map(|e| RebuildOp::Keep { id: e.id })
            .collect();
        if ops.len() == self.manifest.files.len() {
            return Err("nothing selected".to_string());
        }
        self.rebuild(ops, progress, cancel)
    }
    pub fn extract(
        &self,
        id: u64,
        dest_dir: &Path,
        progress: &mut Progress,
        cancel: &AtomicBool,
    ) -> Result<(), String> {
        let e = self
            .entry(id)
            .ok_or_else(|| format!("no such entry {id}"))?;
        let rel = sanitize_name(&e.name).ok_or_else(|| format!("bad name: {}", e.name))?;
        let out = dest_dir.join(&rel);
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("create {}: {err}", parent.display()))?;
        }
        let mut f = File::open(&self.path).map_err(|err| err.to_string())?;
        f.seek(SeekFrom::Start(self.payload_start + e.data_offset))
            .map_err(|err| err.to_string())?;
        let mut w = File::create(&out).map_err(|err| format!("{}: {err}", out.display()))?;
        let mut done: u64 = 0;
        let mut remaining = e.data_len;
        let mut counter = e.first_counter;
        while remaining > 0 {
            let (pt, consumed) = read_record(&mut f, &self.master, counter, AAD_DATA)
                .map_err(|err| format!("decrypt {}: {err}", rel))?;
            w.write_all(&pt)
                .map_err(|err| format!("write {}: {err}", out.display()))?;
            counter += 1;
            remaining -= consumed;
            done += pt.len() as u64;
            progress(done.min(e.size), e.size);
            if cancel.load(Ordering::Relaxed) {
                return Err("cancelled".to_string());
            }
        }
        w.sync_all().map_err(|err| err.to_string())?;
        progress(e.size, e.size);
        Ok(())
    }
}
fn sanitize_name(name: &str) -> Option<String> {
    let mut parts = Vec::new();
    for part in name.split(['/', '\\']) {
        match part {
            "" | "." => continue,
            ".." => return None,
            p => parts.push(p),
        }
    }
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join("/");
    if joined.starts_with('/') || Path::new(&joined).is_absolute() {
        return None;
    }
    Some(joined)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    fn tmpdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("catypto-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    fn tiny_kdf() -> KdfParams {
        KdfParams {
            ops: 1,
            mem_kib: 8 * 1024,
            par: 1,
        }
    }
    fn write_file(path: &Path, size: usize, seed: u8) {
        let mut f = File::create(path).unwrap();
        let chunk = vec![seed; 64 * 1024];
        let mut written = 0;
        while written < size {
            let n = (size - written).min(chunk.len());
            f.write_all(&chunk[..n]).unwrap();
            written += n;
        }
    }
    #[test]
    fn create_open_roundtrip() {
        let dir = tmpdir("roundtrip");
        let vault_path = dir.join("test.catypto");
        let mut prog = |_: u64, _: u64| {};
        Vault::create(
            &vault_path,
            b"hunter2hunter2",
            "test",
            tiny_kdf(),
            &mut prog,
        )
        .unwrap();
        let v = Vault::open(&vault_path, b"hunter2hunter2").unwrap();
        assert_eq!(v.manifest.files.len(), 0);
        assert!(Vault::open(&vault_path, b"wrongpass!").is_err());
        assert!(Vault::create(&vault_path, b"x", "", tiny_kdf(), &mut prog).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn add_extract_delete() {
        let dir = tmpdir("addextract");
        let vault_path = dir.join("t.catypto");
        let src_dir = dir.join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        write_file(&src_dir.join("a.txt"), 1024, 1);
        write_file(&src_dir.join("big.bin"), 3 * 1024 * 1024 + 123, 7);
        write_file(&src_dir.join("empty.dat"), 0, 0);
        let mut prog = |_: u64, _: u64| {};
        Vault::create(&vault_path, b"password123", "t", tiny_kdf(), &mut prog).unwrap();
        let mut v = Vault::open(&vault_path, b"password123").unwrap();
        v.add_paths(&[src_dir.clone()], &mut prog, &AtomicBool::new(false))
            .unwrap();
        assert_eq!(v.manifest.files.len(), 3);
        let out_dir = dir.join("out");
        for e in v.manifest.files.clone() {
            v.extract(e.id, &out_dir, &mut prog, &AtomicBool::new(false))
                .unwrap();
        }
        assert_eq!(
            std::fs::read(out_dir.join("src/a.txt")).unwrap(),
            std::fs::read(src_dir.join("a.txt")).unwrap()
        );
        assert_eq!(
            std::fs::read(out_dir.join("src/big.bin")).unwrap(),
            std::fs::read(src_dir.join("big.bin")).unwrap()
        );
        assert_eq!(
            std::fs::read(out_dir.join("src/empty.dat")).unwrap().len(),
            0
        );
        let ids: Vec<u64> = v
            .manifest
            .files
            .iter()
            .filter(|e| e.name.ends_with("empty.dat"))
            .map(|e| e.id)
            .collect();
        v.delete_ids(&ids, &mut prog, &AtomicBool::new(false))
            .unwrap();
        assert_eq!(v.manifest.files.len(), 2);
        let v2 = Vault::open(&vault_path, b"password123").unwrap();
        assert_eq!(v2.manifest.files.len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn tampering_is_detected() {
        let dir = tmpdir("tamper");
        let vault_path = dir.join("t.catypto");
        let src_dir = dir.join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        write_file(&src_dir.join("f.txt"), 5000, 3);
        let mut prog = |_: u64, _: u64| {};
        Vault::create(&vault_path, b"pw12345678", "", tiny_kdf(), &mut prog).unwrap();
        let mut v = Vault::open(&vault_path, b"pw12345678").unwrap();
        v.add_paths(&[src_dir], &mut prog, &AtomicBool::new(false))
            .unwrap();
        let mut bytes = std::fs::read(&vault_path).unwrap();
        let idx = bytes.len() / 2;
        bytes[idx] ^= 0xff;
        std::fs::write(&vault_path, &bytes).unwrap();
        let v2 = Vault::open(&vault_path, b"pw12345678").unwrap();
        let out = dir.join("out");
        for e in v2.manifest.files.clone() {
            assert!(
                v2.extract(e.id, &out, &mut prog, &AtomicBool::new(false))
                    .is_err()
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
