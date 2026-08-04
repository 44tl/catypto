use std::path::Path;
use serde::{Deserialize, Serialize};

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

pub(crate) fn sanitize_name(name: &str) -> Option<String> {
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

impl Manifest {
    pub fn rename(&mut self, id: u64, new_name: &str) -> Result<(), String> {
        let sanitized = sanitize_name(new_name).ok_or_else(|| "invalid name".to_string())?;
        let exists = self.files.iter().any(|e| e.id != id && e.name == sanitized);
        if exists {
            return Err(format!("already in vault: {sanitized}").to_string());
        }
        let entry = self
            .files
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| format!("no such entry {id}"))?;
        entry.name = sanitized;
        Ok(())
    }
}
