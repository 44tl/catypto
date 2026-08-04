use std::path::PathBuf;
use std::sync::atomic::{AtomicBool};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Instant;
use zeroize::Zeroize;
use crate::crypto::{Progress, Vault};
use super::state::*;
use super::App;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    Create,
    Open,
    Add,
    Delete,
    Extract,
    Verify,
    ChangePassword,
    ExtractAll,
}
impl OpKind {
    pub fn label(&self) -> &'static str {
        match self {
            OpKind::Create => "Creating vault",
            OpKind::Open => "Opening vault",
            OpKind::Add => "Adding files",
            OpKind::Delete => "Removing items",
            OpKind::Extract => "Extracting",
            OpKind::Verify => "Verifying vault",
            OpKind::ChangePassword => "Changing password",
            OpKind::ExtractAll => "Extracting all",
        }
    }
}

pub enum OpOutcome {
    Created(PathBuf),
    Opened(Box<Vault>),
    Modified(Box<Vault>),
    Extracted(String),
    Verified(Box<Vault>, u64),
    PasswordChanged,
    ExtractedAll(u64),
}

pub enum OpEvent {
    Progress { done: u64, total: u64 },
    Finished(Result<OpOutcome, String>),
}

pub struct Op {
    pub kind: OpKind,
    pub cancel: std::sync::Arc<AtomicBool>,
    pub rx: Receiver<OpEvent>,
}

impl App {
    pub(crate) fn spawn<F>(&mut self, kind: OpKind, job: F)
    where
        F: FnOnce(&mut Progress) -> Result<OpOutcome, String> + Send + 'static,
    {
        self.spawn_inner(kind, None, job);
    }
    pub(crate) fn spawn_cancellable<F>(&mut self, kind: OpKind, cancel: std::sync::Arc<AtomicBool>, job: F)
    where
        F: FnOnce(&mut Progress) -> Result<OpOutcome, String> + Send + 'static,
    {
        self.spawn_inner(kind, Some(cancel), job);
    }
    fn spawn_inner<F>(&mut self, kind: OpKind, cancel: Option<std::sync::Arc<AtomicBool>>, job: F)
    where
        F: FnOnce(&mut Progress) -> Result<OpOutcome, String> + Send + 'static,
    {
        let cancel = cancel.unwrap_or_else(|| std::sync::Arc::new(AtomicBool::new(false)));
        let cancel_job = cancel.clone();
        let (tx, rx) = mpsc::channel();
        let tx_progress = tx.clone();
        std::thread::spawn(move || {
            let mut progress: Box<Progress> = Box::new(move |done, total| {
                let _ = tx_progress.send(OpEvent::Progress { done, total });
            });
            let result = job(progress.as_mut());
            let _ = cancel_job;
            let _ = tx.send(OpEvent::Finished(result));
        });
        self.op = Some(Op { kind, cancel, rx });
        self.progress_done = 0;
        self.progress_total = 0;
        self.progress_speed = 0;
        self.last_sample = None;
    }
    pub fn pump_ops(&mut self) {
        let mut finished: Option<(OpKind, Result<OpOutcome, String>)> = None;
        if let Some(op) = &self.op {
            loop {
                match op.rx.try_recv() {
                    Ok(OpEvent::Progress { done, total }) => {
                        self.progress_done = done;
                        self.progress_total = total.max(done.max(1));
                        if let Some((t, last)) = self.last_sample {
                            let dt = t.elapsed().as_secs_f64();
                            if dt > 0.15 {
                                self.progress_speed =
                                    ((done.saturating_sub(last)) as f64 / dt) as u64;
                                self.last_sample = Some((Instant::now(), done));
                            }
                        } else {
                            self.last_sample = Some((Instant::now(), done));
                        }
                    }
                    Ok(OpEvent::Finished(res)) => {
                        finished = Some((op.kind, res));
                        break;
                    }
                    Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
                }
            }
        }
        if let Some((kind, res)) = finished {
            self.op = None;
            self.last_sample = None;
            self.on_op_finished(kind, res);
        }
    }
    fn on_op_finished(&mut self, kind: OpKind, result: Result<OpOutcome, String>) {
        match result {
            Ok(OpOutcome::Created(path)) => {
                self.toast(
                    format!("Vault created at {}", path.display()),
                    ToastKind::Success,
                );
                self.menu_cursor = 1;
                self.screen = Screen::Menu;
            }
            Ok(OpOutcome::Opened(v)) => {
                self.vault = Some(*v);
                self.switch_to_vault_screen();
                self.toast("Vault opened. purr...", ToastKind::Success);
            }
            Ok(OpOutcome::Modified(v)) => {
                self.vault = Some(*v);
                let msg = match kind {
                    OpKind::Add => "Files added to vault",
                    OpKind::Delete => "Items removed from vault",
                    OpKind::ChangePassword => "Password changed",
                    _ => "Vault updated",
                };
                self.toast(msg, ToastKind::Success);
                if let Screen::Vault(vs) = &mut self.screen {
                    vs.sub = VaultSub::Browse;
                    if vs.list.selected().is_none()
                        && !self.vault.as_ref().unwrap().manifest.files.is_empty()
                    {
                        vs.list.select(Some(0));
                    }
                }
            }
            Ok(OpOutcome::Extracted(name)) => {
                self.toast(format!("Extracted {name}"), ToastKind::Success);
            }
            Ok(OpOutcome::Verified(vault, bytes)) => {
                self.vault = Some(*vault);
                self.toast(
                    format!("Vault verified, {} intact", crate::fmt::human_size(bytes)),
                    ToastKind::Success,
                );
                self.switch_to_vault_screen();
            }
            Ok(OpOutcome::PasswordChanged) => {
                self.toast("Password changed", ToastKind::Success);
            }
            Ok(OpOutcome::ExtractedAll(count)) => {
                self.toast(format!("Extracted {} items", count), ToastKind::Success);
            }
            Err(e) => {
                let friendly =
                    if e.contains("wrong password") || e.contains("authentication failed") {
                        "Wrong password, meow!"
                    } else if e == "cancelled" || e.contains("cancelled") {
                        "Operation cancelled"
                    } else {
                        &e
                    };
                self.toast(friendly.to_string(), ToastKind::Error);
                if kind == OpKind::Open
                    && let Screen::Password(p) = &mut self.screen
                {
                    p.pass.clear();
                }
            }
        }
    }
    pub(crate) fn op_create(&mut self, p: CreatePayload) {
        let created_path = p.path.clone();
        let job = move |prog: &mut Progress| {
            let mut pw = p.password;
            let r = Vault::create(&p.path, &pw, &p.label, p.kdf, prog);
            pw.zeroize();
            r.map(|_| OpOutcome::Created(created_path))
        };
        self.spawn(OpKind::Create, job);
    }
    pub(crate) fn op_open(&mut self, path: PathBuf, password: Vec<u8>) {
        let job = move |prog: &mut Progress| {
            prog(0, 1);
            let mut pw = password;
            let r = Vault::open(&path, &pw);
            pw.zeroize();
            let v = r?;
            prog(1, 1);
            Ok(OpOutcome::Opened(Box::new(v)))
        };
        self.spawn(OpKind::Open, job);
    }
    pub(crate) fn op_add(&mut self, paths: Vec<PathBuf>) {
        let Some(vault) = self.vault.clone() else {
            return;
        };
        let mut vault = vault;
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        self.spawn_cancellable(OpKind::Add, cancel, move |prog| {
            match vault.add_paths(&paths, prog, &c) {
                Ok(()) => Ok(OpOutcome::Modified(Box::new(vault))),
                Err(e) => Err(e),
            }
        });
    }
    pub(crate) fn op_delete(&mut self, ids: Vec<u64>) {
        let Some(vault) = self.vault.clone() else {
            return;
        };
        let mut vault = vault;
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        self.spawn_cancellable(OpKind::Delete, cancel, move |prog| {
            match vault.delete_ids(&ids, prog, &c) {
                Ok(()) => Ok(OpOutcome::Modified(Box::new(vault))),
                Err(e) => Err(e),
            }
        });
    }
    pub(crate) fn op_extract(&mut self, id: u64, dest: PathBuf) {
        let Some(vault) = self.vault.clone() else {
            return;
        };
        let name = vault.entry(id).map(|e| e.name.clone()).unwrap_or_default();
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        self.spawn_cancellable(OpKind::Extract, cancel, move |prog| {
            match vault.extract(id, &dest, prog, &c) {
                Ok(()) => Ok(OpOutcome::Extracted(name)),
                Err(e) => Err(e),
            }
        });
    }
    pub(crate) fn op_verify(&mut self) {
        let Some(vault) = self.vault.clone() else {
            return;
        };
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        self.spawn_cancellable(OpKind::Verify, cancel, move |prog| {
            let bytes = vault.verify(prog, &c)?;
            Ok(OpOutcome::Verified(Box::new(vault), bytes))
        });
    }
    pub(crate) fn op_change_password(&mut self) {
        let Some(vault) = self.vault.clone() else {
            return;
        };
        let mut vault = vault;
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        self.spawn_cancellable(OpKind::ChangePassword, cancel, move |prog| {
            match vault.change_password(b"", prog, &c) {
                Ok(()) => Ok(OpOutcome::PasswordChanged),
                Err(e) => Err(e),
            }
        });
    }
    pub(crate) fn op_extract_all(&mut self, ids: Vec<u64>, dest: PathBuf) {
        let Some(vault) = self.vault.clone() else {
            return;
        };
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        self.spawn_cancellable(OpKind::ExtractAll, cancel, move |prog| {
            let total_files = ids.len() as u64;
            let mut extracted: u64 = 0;
            for id in ids {
                if c.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err("cancelled".to_string());
                }
                vault.extract(id, &dest, prog, &c)?;
                extracted += 1;
                prog(extracted, total_files);
            }
            Ok(OpOutcome::ExtractedAll(extracted))
        });
    }
}
