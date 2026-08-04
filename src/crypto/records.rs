use std::io::{self, Read, Write};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use super::header::{KEY_LEN, NONCE_LEN, TAG_LEN};

pub const CHUNK: u64 = 1024 * 1024;
pub(crate) const RECORD_OVERHEAD: u64 = 8 + TAG_LEN as u64;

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

pub fn num_records(size: u64) -> u64 {
    if size == 0 { 0 } else { (size - 1) / CHUNK + 1 }
}

pub fn record_bytes(size: u64) -> u64 {
    if size == 0 {
        return 0;
    }
    let full = (size / CHUNK) * (CHUNK + RECORD_OVERHEAD);
    let rem = size % CHUNK;
    if rem > 0 { full + rem + RECORD_OVERHEAD } else { full }
}
