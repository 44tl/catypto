use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use rand::RngCore;
use zeroize::Zeroize;
use super::header::*;
use super::records::*;
use super::manifest::*;

const AAD_MANIFEST: &[u8] = b"catypto:manifest:v1";
const AAD_DATA: &[u8] = b"catypto:data:v1";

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
    master: zeroize::Zeroizing<[u8; KEY_LEN]>,
    kek: zeroize::Zeroizing<[u8; KEY_LEN]>,
    pub manifest: Manifest,
    pub payload_start: u64,
}
fn atomic_write_replace(temp: &Path, dest: &Path) -> std::io::Result<()> {
    if dest.exists() {
        let mut bak = dest.to_path_buf();
        bak.set_extension("bak");
        if bak.exists() {
            let _ = std::fs::remove_file(&bak);
        }
        std::fs::rename(dest, &bak)?;
        if let Err(e) = std::fs::rename(temp, dest) {
            let _ = std::fs::rename(&bak, dest);
            return Err(e);
        }
        let _ = std::fs::remove_file(&bak);
    } else {
        std::fs::rename(temp, dest)?;
    }
    Ok(())
}
impl Vault {
    #[allow(dead_code)]
    pub fn master(&self) -> &[u8; KEY_LEN] {
        &*self.master
    }
    #[allow(dead_code)]
    pub fn kek(&self) -> &[u8; KEY_LEN] {
        &*self.kek
    }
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
            master: zeroize::Zeroizing::new(master),
            kek: zeroize::Zeroizing::new(kek),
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
        let old_master = self.master.clone();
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
            drop(old_master);
            return Err(e.to_string());
        }
        atomic_write_replace(&temp, &self.path).map_err(|e| format!("replace vault: {e}"))?;
        drop(old_master);
        self.header = new_header;
        self.master = zeroize::Zeroizing::new(new_master);
        self.manifest = manifest;
        self.payload_start = HEADER_LEN + 8 + mbytes.len() as u64 + TAG_LEN as u64;
        Ok(())
    }
    pub fn verify(
        &self,
        progress: &mut Progress,
        cancel: &AtomicBool,
    ) -> Result<u64, String> {
        let mut f = File::open(&self.path).map_err(|e| e.to_string())?;
        f.seek(SeekFrom::Start(self.payload_start))
            .map_err(|e| e.to_string())?;
        let mut counter: u64 = 0;
        let mut total_verified: u64 = 0;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err("cancelled".to_string());
            }
            match read_record(&mut f, &self.master, counter, AAD_DATA) {
                Ok((pt, consumed)) => {
                    total_verified = total_verified.saturating_add(pt.len() as u64);
                    counter += 1;
                    progress(total_verified, total_verified);
                    if consumed == 0 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        progress(total_verified, total_verified);
        Ok(total_verified)
    }
    pub fn extract_all(
        &self,
        dest_dir: &Path,
        progress: &mut Progress,
        cancel: &AtomicBool,
    ) -> Result<u64, String> {
        let total_files = self.manifest.files.len() as u64;
        let mut extracted: u64 = 0;
        for e in &self.manifest.files {
            if cancel.load(Ordering::Relaxed) {
                return Err("cancelled".to_string());
            }
            self.extract(e.id, dest_dir, progress, cancel)?;
            extracted += 1;
            progress(extracted, total_files);
        }
        Ok(extracted)
    }
    pub fn change_password(
        &mut self,
        new_password: &[u8],
        progress: &mut Progress,
        cancel: &AtomicBool,
    ) -> Result<(), String> {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".to_string());
        }
        let new_master = *self.master;
        let mut new_header = Header {
            created_at: self.header.created_at,
            kdf: self.header.kdf,
            salt: [0u8; SALT_LEN],
            wrap_nonce: [0u8; NONCE_LEN],
            wrap_ct: [0u8; KEY_LEN],
            wrap_tag: [0u8; TAG_LEN],
            version: 1,
        };
        rand::thread_rng().fill_bytes(&mut new_header.salt);
        rand::thread_rng().fill_bytes(&mut new_header.wrap_nonce);
        let new_kek = derive_kek(new_password, &new_header.salt, &self.header.kdf)?;
        new_header.wrap(&new_kek, &new_master)?;
        let mut f = File::open(&self.path).map_err(|e| e.to_string())?;
        let temp = self.temp_path()?;
        let result = (|| -> io::Result<()> {
            let mut out = File::create(&temp)?;
            new_header.write(&mut out)?;
            let mut buf = vec![0u8; (self.payload_start - HEADER_LEN) as usize];
            f.seek(SeekFrom::Start(HEADER_LEN))?;
            f.read_exact(&mut buf)?;
            out.write_all(&buf)?;
            out.sync_all()?;
            Ok(())
        })();
        if let Err(e) = result {
            let _ = std::fs::remove_file(&temp);
            return Err(e.to_string());
        }
        atomic_write_replace(&temp, &self.path).map_err(|e| format!("replace vault: {e}"))?;
        self.header = new_header;
        self.kek = zeroize::Zeroizing::new(new_kek);
        self.master = zeroize::Zeroizing::new(new_master);
        progress(1, 1);
        Ok(())
    }
    pub fn list_files(&self) -> Vec<(u64, String, u64)> {
        self.manifest
            .files
            .iter()
            .map(|e| (e.id, e.name.clone(), e.size))
            .collect()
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
        let result = (|| -> Result<(), String> {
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
            Ok(())
        })();

        if let Err(err) = result {
            drop(w);
            let _ = std::fs::remove_file(&out);
            return Err(err);
        }

        progress(e.size, e.size);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::Path;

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
