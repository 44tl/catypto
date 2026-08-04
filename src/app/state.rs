use std::path::PathBuf;
use std::time::Instant;
use ratatui::widgets::ListState;
use crate::crypto::KdfParams;
use crate::input::LineEditor;
use crate::picker::{Picker, PickerMode};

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
        let cfg = crate::config::Config::load();
        let kdf_idx = match cfg.default_kdf.to_lowercase().as_str() {
            "fast" => 0,
            "recommended" => 1,
            "max" | "maximum" => 2,
            _ => 1,
        };
        CreateState {
            focus: 0,
            path,
            name: LineEditor::new(false),
            pass: LineEditor::new(true),
            confirm: LineEditor::new(true),
            kdf_idx,
        }
    }
}
impl CreateState {
    pub fn password_strength(&self) -> f64 {
        let pw = self.pass.string();
        let len = pw.len() as f64;
        let mut has_lower = false;
        let mut has_upper = false;
        let mut has_digit = false;
        let mut has_symbol = false;
        for ch in pw.chars() {
            match ch {
                'a'..='z' => has_lower = true,
                'A'..='Z' => has_upper = true,
                '0'..='9' => has_digit = true,
                _ => has_symbol = true,
            }
        }
        let pool = has_lower as u32 + has_upper as u32 + has_digit as u32 + has_symbol as u32;
        let entropy = len * (pool as f64).log2();
        (entropy / 80.0).clamp(0.0, 1.0)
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
    Search { query: String },
    Rename { id: u64 },
    Preview { id: u64 },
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
    pub search_query: String,
    pub multi_select: Vec<u64>,
}
impl VaultState {
    pub fn new() -> Self {
        VaultState {
            list: ListState::default(),
            sub: VaultSub::Browse,
            search_query: String::new(),
            multi_select: Vec::new(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum PickerOrigin {
    OpenVault,
    AddFiles,
    ExtractDest { entry_id: u64 },
    ExtractAll { ids: Vec<u64> },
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

#[derive(Clone, Copy)]
pub struct ScrollState {
    pub offset: u16,
}
impl ScrollState {
    pub fn new() -> Self {
        ScrollState { offset: 0 }
    }
}

pub enum Screen {
    Menu,
    Create(CreateState),
    Password(PasswordState),
    Vault(VaultState),
    Picker(PickerState),
    Info(ScrollState),
    Help(ScrollState),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScreenTag {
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
