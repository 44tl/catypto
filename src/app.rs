use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Instant;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::widgets::ListState;
use zeroize::Zeroize;
use crate::crypto::{KdfParams, Progress, Vault};
use crate::input::LineEditor;
use crate::picker::{Picker, PickerMode, PickerResult};
pub const MENU_ITEMS: [&str; 4] = ["Create new vault", "Open vault", "Help", "Quit"];
pub struct CreateState {
    pub focus: usize,
    pub path: LineEditor,
    pub name: LineEditor,
    pub pass: LineEditor,
    pub confirm: LineEditor,
    pub kdf_idx: usize,
}
impl CreateState {
    pub fn new() -> Self {
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(|h| PathBuf::from(h).to_string_lossy().to_string())
            .unwrap_or_else(|| ".".to_string());
        let mut path = LineEditor::new(false);
        path.set(&format!("{}/myvault.catypto", home.replace('\\', "/")));
        CreateState {
            focus: 0,
            path,
            name: LineEditor::new(false),
            pass: LineEditor::new(true),
            confirm: LineEditor::new(true),
            kdf_idx: 1,
        }
    }
}
pub struct PasswordState {
    pub path: PathBuf,
    pub pass: LineEditor,
}
impl PasswordState {
    pub fn new(path: PathBuf) -> Self {
        PasswordState {
            path,
            pass: LineEditor::new(true),
        }
    }
}
#[derive(Clone, PartialEq, Eq)]
pub enum VaultSub {
    Browse,
    ConfirmDelete { ids: Vec<u64> },
}
impl VaultSub {
    pub fn delete_ids(&self) -> &[u64] {
        match self {
            VaultSub::ConfirmDelete { ids } => ids,
            _ => &[],
        }
    }
}
pub struct VaultState {
    pub list: ListState,
    pub sub: VaultSub,
}
impl VaultState {
    pub fn new() -> Self {
        VaultState {
            list: ListState::default(),
            sub: VaultSub::Browse,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PickerOrigin {
    OpenVault,
    AddFiles,
    ExtractDest { entry_id: u64 },
}
pub struct PickerState {
    pub picker: Picker,
    pub origin: PickerOrigin,
    pub list: ListState,
}
impl PickerState {
    pub fn new(mode: PickerMode, origin: PickerOrigin) -> Self {
        PickerState {
            picker: Picker::new(mode, None),
            origin,
            list: ListState::default(),
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BackTarget {
    Menu,
    Vault,
}
#[derive(Clone, Copy)]
pub enum ToastKind {
    Success,
    Error,
    Info,
}
pub struct Toast {
    pub text: String,
    pub kind: ToastKind,
    pub expires: Instant,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    Create,
    Open,
    Add,
    Delete,
    Extract,
}
impl OpKind {
    pub fn label(&self) -> &'static str {
        match self {
            OpKind::Create => "Creating vault",
            OpKind::Open => "Opening vault",
            OpKind::Add => "Adding files",
            OpKind::Delete => "Removing items",
            OpKind::Extract => "Extracting",
        }
    }
}
pub enum OpOutcome {
    Created(PathBuf),
    Opened(Box<Vault>),
    Modified(Box<Vault>),
    Extracted(String),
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
pub enum Screen {
    Menu,
    Create(CreateState),
    Password(PasswordState),
    Vault(VaultState),
    Picker(PickerState),
    Info,
    Help,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum ScreenTag {
    Menu,
    Create,
    Password,
    Vault,
    Picker,
    Info,
    Help,
}
pub struct CreatePayload {
    pub path: PathBuf,
    pub password: Vec<u8>,
    pub label: String,
    pub kdf: KdfParams,
}
enum Nav {
    None,
    Quit,
    Toast { text: String, kind: ToastKind },
    ToMenu,
    ToVault,
    ToCreate,
    ToHelp,
    ToInfo,
    ToPassword(PathBuf),
    ToPicker(PickerState),
    CreateVault(CreatePayload),
    OpenVault { path: PathBuf, password: Vec<u8> },
    AddFiles { paths: Vec<PathBuf> },
    DeleteItems { ids: Vec<u64> },
    ExtractItem { id: u64, dest: PathBuf },
}
pub struct App {
    pub running: bool,
    pub screen: Screen,
    pub menu_cursor: usize,
    pub vault: Option<Vault>,
    pub toast: Option<Toast>,
    pub op: Option<Op>,
    pub back: BackTarget,
    pub tick: u32,
    pub progress_done: u64,
    pub progress_total: u64,
    pub progress_speed: u64,
    pub last_sample: Option<(Instant, u64)>,
}
impl App {
    pub fn new() -> Self {
        App {
            running: true,
            screen: Screen::Menu,
            menu_cursor: 0,
            vault: None,
            toast: None,
            op: None,
            back: BackTarget::Menu,
            tick: 0,
            progress_done: 0,
            progress_total: 0,
            progress_speed: 0,
            last_sample: None,
        }
    }
    pub fn tick(&mut self) {
        self.tick = self.tick.wrapping_add(1);
        if let Some(t) = &self.toast
            && Instant::now() >= t.expires
        {
            self.toast = None;
        }
    }
    pub fn toast(&mut self, text: impl Into<String>, kind: ToastKind) {
        self.toast = Some(Toast {
            text: text.into(),
            kind,
            expires: Instant::now() + std::time::Duration::from_secs(4),
        });
    }
    fn spawn<F>(&mut self, kind: OpKind, job: F)
    where
        F: FnOnce(&mut Progress) -> Result<OpOutcome, String> + Send + 'static,
    {
        self.spawn_inner(kind, None, job);
    }
    fn spawn_cancellable<F>(&mut self, kind: OpKind, cancel: std::sync::Arc<AtomicBool>, job: F)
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
    fn op_create(&mut self, p: CreatePayload) {
        let created_path = p.path.clone();
        let job = move |prog: &mut Progress| {
            let mut pw = p.password;
            let r = Vault::create(&p.path, &pw, &p.label, p.kdf, prog);
            pw.zeroize();
            r.map(|_| OpOutcome::Created(created_path))
        };
        self.spawn(OpKind::Create, job);
    }
    fn op_open(&mut self, path: PathBuf, password: Vec<u8>) {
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
    fn op_add(&mut self, paths: Vec<PathBuf>) {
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
    fn op_delete(&mut self, ids: Vec<u64>) {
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
    fn op_extract(&mut self, id: u64, dest: PathBuf) {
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
    fn tag(&self) -> ScreenTag {
        match &self.screen {
            Screen::Menu => ScreenTag::Menu,
            Screen::Create(_) => ScreenTag::Create,
            Screen::Password(_) => ScreenTag::Password,
            Screen::Vault(_) => ScreenTag::Vault,
            Screen::Picker(_) => ScreenTag::Picker,
            Screen::Info => ScreenTag::Info,
            Screen::Help => ScreenTag::Help,
        }
    }
    pub fn handle_key(&mut self, key: KeyEvent) {
        if let Some(op) = &self.op {
            if key.code == KeyCode::Esc {
                op.cancel.store(true, Ordering::Relaxed);
                self.toast("Cancelling... (esc)", ToastKind::Info);
            }
            return;
        }
        let nav = match self.tag() {
            ScreenTag::Menu => self.menu_key(key),
            ScreenTag::Create => self.create_key(key),
            ScreenTag::Password => self.password_key(key),
            ScreenTag::Vault => self.vault_key(key),
            ScreenTag::Picker => self.picker_key(key),
            ScreenTag::Info | ScreenTag::Help => self.aux_key(key),
        };
        self.apply_nav(nav);
    }
    fn apply_nav(&mut self, nav: Nav) {
        match nav {
            Nav::None => {}
            Nav::Quit => self.running = false,
            Nav::Toast { text, kind } => self.toast(text, kind),
            Nav::ToMenu => self.screen = Screen::Menu,
            Nav::ToVault => self.switch_to_vault_screen(),
            Nav::ToCreate => self.screen = Screen::Create(CreateState::new()),
            Nav::ToHelp => {
                self.back = BackTarget::Vault;
                self.screen = Screen::Help;
            }
            Nav::ToInfo => {
                self.back = BackTarget::Vault;
                self.screen = Screen::Info;
            }
            Nav::ToPassword(path) => self.screen = Screen::Password(PasswordState::new(path)),
            Nav::ToPicker(ps) => self.screen = Screen::Picker(ps),
            Nav::CreateVault(p) => self.op_create(p),
            Nav::OpenVault { path, password } => self.op_open(path, password),
            Nav::AddFiles { paths } => {
                self.switch_to_vault_screen();
                self.op_add(paths);
            }
            Nav::DeleteItems { ids } => self.op_delete(ids),
            Nav::ExtractItem { id, dest } => {
                self.switch_to_vault_screen();
                self.op_extract(id, dest);
            }
        }
    }
    fn switch_to_vault_screen(&mut self) {
        let has_items = self
            .vault
            .as_ref()
            .map(|v| !v.manifest.files.is_empty())
            .unwrap_or(false);
        let mut vs = VaultState::new();
        if has_items {
            vs.list.select(Some(0));
        }
        self.screen = Screen::Vault(vs);
    }
    fn menu_key(&mut self, key: KeyEvent) -> Nav {
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                self.menu_cursor = (self.menu_cursor + 1) % MENU_ITEMS.len();
                Nav::None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.menu_cursor = if self.menu_cursor == 0 {
                    MENU_ITEMS.len() - 1
                } else {
                    self.menu_cursor - 1
                };
                Nav::None
            }
            KeyCode::Enter => match self.menu_cursor {
                0 => Nav::ToCreate,
                1 => Nav::ToPicker(PickerState::new(
                    PickerMode::OpenVault,
                    PickerOrigin::OpenVault,
                )),
                2 => Nav::ToHelp,
                _ => Nav::Quit,
            },
            KeyCode::Char('q') => Nav::Quit,
            _ => Nav::None,
        }
    }
    fn create_key(&mut self, key: KeyEvent) -> Nav {
        let c = match &mut self.screen {
            Screen::Create(c) => c,
            _ => return Nav::None,
        };
        let nfields = 5;
        match key.code {
            KeyCode::Esc => Nav::ToMenu,
            KeyCode::Tab | KeyCode::Down => {
                c.focus = (c.focus + 1) % nfields;
                Nav::None
            }
            KeyCode::BackTab | KeyCode::Up => {
                c.focus = if c.focus == 0 {
                    nfields - 1
                } else {
                    c.focus - 1
                };
                Nav::None
            }
            KeyCode::Left if c.focus == 4 => {
                c.kdf_idx = (c.kdf_idx + KdfParams::PROFILES.len() - 1) % KdfParams::PROFILES.len();
                Nav::None
            }
            KeyCode::Right if c.focus == 4 => {
                c.kdf_idx = (c.kdf_idx + 1) % KdfParams::PROFILES.len();
                Nav::None
            }
            KeyCode::Enter => {
                if c.focus == nfields - 1 {
                    submit_create(c)
                } else {
                    c.focus += 1;
                    Nav::None
                }
            }
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => submit_create(c),
            _ => {
                match c.focus {
                    0 => c.path.handle_key(key),
                    1 => c.name.handle_key(key),
                    2 => c.pass.handle_key(key),
                    3 => c.confirm.handle_key(key),
                    _ => {}
                }
                Nav::None
            }
        }
    }
}
fn submit_create(c: &mut CreateState) -> Nav {
    let path = c.path.string();
    if path.trim().is_empty() {
        return Nav::Toast {
            text: "Need a vault path".into(),
            kind: ToastKind::Error,
        };
    }
    let p = PathBuf::from(&path);
    if p.exists() {
        return Nav::Toast {
            text: format!("{} already exists", p.display()),
            kind: ToastKind::Error,
        };
    }
    if let Some(parent) = p.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        return Nav::Toast {
            text: format!("Directory does not exist: {}", parent.display()),
            kind: ToastKind::Error,
        };
    }
    if c.pass.is_empty() {
        return Nav::Toast {
            text: "Password cannot be empty".into(),
            kind: ToastKind::Error,
        };
    }
    if c.pass.len() < 8 {
        return Nav::Toast {
            text: "Password too short (min 8)".into(),
            kind: ToastKind::Error,
        };
    }
    if c.pass.string() != c.confirm.string() {
        return Nav::Toast {
            text: "Passwords do not match".into(),
            kind: ToastKind::Error,
        };
    }
    let payload = CreatePayload {
        path: p,
        password: c.pass.bytes(),
        label: c.name.string(),
        kdf: KdfParams::PROFILES[c.kdf_idx.min(2)],
    };
    c.pass.clear();
    c.confirm.clear();
    Nav::CreateVault(payload)
}
impl App {
    fn password_key(&mut self, key: KeyEvent) -> Nav {
        let p = match &mut self.screen {
            Screen::Password(p) => p,
            _ => return Nav::None,
        };
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => Nav::ToMenu,
            KeyCode::Enter => {
                if p.pass.is_empty() {
                    return Nav::Toast {
                        text: "Enter a password".into(),
                        kind: ToastKind::Error,
                    };
                }
                let path = p.path.clone();
                let password = p.pass.bytes();
                p.pass.clear();
                Nav::OpenVault { path, password }
            }
            _ => {
                p.pass.handle_key(key);
                Nav::None
            }
        }
    }
    fn vault_key(&mut self, key: KeyEvent) -> Nav {
        let v = match &mut self.screen {
            Screen::Vault(v) => v,
            _ => return Nav::None,
        };
        let files = self
            .vault
            .as_ref()
            .map(|vk| vk.manifest.files.clone())
            .unwrap_or_default();
        let n = files.len();
        if let VaultSub::ConfirmDelete { .. } = v.sub {
            return match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    let ids = v.sub.delete_ids().to_vec();
                    v.sub = VaultSub::Browse;
                    Nav::DeleteItems { ids }
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc | KeyCode::Char('q') => {
                    v.sub = VaultSub::Browse;
                    Nav::None
                }
                _ => Nav::None,
            };
        }
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                if n > 0 {
                    let cur = v.list.selected().unwrap_or(0);
                    v.list.select(Some((cur + 1).min(n - 1)));
                }
                Nav::None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if n > 0 {
                    let cur = v.list.selected().unwrap_or(0);
                    v.list.select(Some(cur.saturating_sub(1)));
                }
                Nav::None
            }
            KeyCode::Home => {
                v.list.select(Some(0));
                Nav::None
            }
            KeyCode::End => {
                if n > 0 {
                    v.list.select(Some(n - 1));
                }
                Nav::None
            }
            KeyCode::Char('a') => Nav::ToPicker(PickerState::new(
                PickerMode::AddFiles,
                PickerOrigin::AddFiles,
            )),
            KeyCode::Char('x') => {
                if let Some(i) = v.list.selected()
                    && let Some(e) = files.get(i)
                {
                    v.sub = VaultSub::ConfirmDelete { ids: vec![e.id] };
                }
                Nav::None
            }
            KeyCode::Char('e') => {
                if let Some(i) = v.list.selected()
                    && let Some(e) = files.get(i)
                {
                    return Nav::ToPicker(PickerState::new(
                        PickerMode::SelectDir,
                        PickerOrigin::ExtractDest { entry_id: e.id },
                    ));
                }
                Nav::None
            }
            KeyCode::Char('i') => Nav::ToInfo,
            KeyCode::Char('h') => Nav::ToHelp,
            KeyCode::Char('q') | KeyCode::Esc => {
                self.vault = None;
                Nav::ToMenu
            }
            _ => Nav::None,
        }
    }
    fn picker_key(&mut self, key: KeyEvent) -> Nav {
        let ps = match &mut self.screen {
            Screen::Picker(ps) => ps,
            _ => return Nav::None,
        };
        ps.list.select(Some(ps.picker.cursor));
        let origin = ps.origin;
        let result = ps.picker.handle_key(key, 20);
        match result {
            Some(PickerResult::OpenFile(path)) => Nav::ToPassword(path),
            Some(PickerResult::AddSelection(paths)) => match origin {
                PickerOrigin::AddFiles => Nav::AddFiles { paths },
                PickerOrigin::OpenVault => {
                    if let Some(p) = paths.first() {
                        Nav::ToPassword(p.clone())
                    } else {
                        Nav::None
                    }
                }
                PickerOrigin::ExtractDest { .. } => Nav::None,
            },
            Some(PickerResult::UseDir(dir)) => match origin {
                PickerOrigin::ExtractDest { entry_id } => Nav::ExtractItem {
                    id: entry_id,
                    dest: dir,
                },
                _ => Nav::None,
            },
            Some(PickerResult::Cancel) => match origin {
                PickerOrigin::OpenVault => Nav::ToMenu,
                _ => Nav::ToVault,
            },
            None => Nav::None,
        }
    }
    fn aux_key(&mut self, key: KeyEvent) -> Nav {
        match (self.back, key.code) {
            (_, KeyCode::Esc) | (_, KeyCode::Char('q')) => match self.back {
                BackTarget::Vault => Nav::ToVault,
                BackTarget::Menu => Nav::ToMenu,
            },
            _ => Nav::None,
        }
    }
}
