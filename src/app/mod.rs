pub mod state;
pub mod ops;
pub(crate) mod nav;

pub use state::*;
pub use ops::*;

use std::sync::atomic::Ordering;
use std::time::Instant;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use crate::crypto::Vault;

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
        let duration = match kind {
            ToastKind::Success => std::time::Duration::from_secs(3),
            ToastKind::Info => std::time::Duration::from_secs(4),
            ToastKind::Error => std::time::Duration::from_secs(6),
        };
        self.toast = Some(Toast {
            text: text.into(),
            kind,
            expires: Instant::now() + duration,
        });
    }
    pub(crate) fn tag(&self) -> ScreenTag {
        match &self.screen {
            Screen::Menu => ScreenTag::Menu,
            Screen::Create(_) => ScreenTag::Create,
            Screen::Password(_) => ScreenTag::Password,
            Screen::Vault(_) => ScreenTag::Vault,
            Screen::Picker(_) => ScreenTag::Picker,
            Screen::Info(_) => ScreenTag::Info,
            Screen::Help(_) => ScreenTag::Help,
        }
    }
    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.running = false;
            return;
        }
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
        nav::apply_nav(self, nav);
    }
    pub fn handle_mouse(&mut self, row: u16, _col: u16) {
        match self.tag() {
            ScreenTag::Vault => {
                if let Screen::Vault(vs) = &mut self.screen {
                    let list_start = 5;
                    if row >= list_start {
                        let idx = (row - list_start) as usize;
                        let files = self.vault.as_ref().map(|v| v.manifest.files.len()).unwrap_or(0);
                        if idx < files {
                            vs.list.select(Some(idx));
                        }
                    }
                }
            }
            ScreenTag::Picker => {
                if let Screen::Picker(ps) = &mut self.screen {
                    let list_start = 7;
                    if row >= list_start {
                        let idx = (row - list_start) as usize;
                        if idx < ps.picker.rows.len() {
                            ps.picker.cursor = idx;
                        }
                    }
                }
            }
            ScreenTag::Menu => {
                let list_start = 10;
                if row >= list_start {
                    let idx = (row - list_start) as usize;
                    if idx < MENU_ITEMS.len() {
                        self.menu_cursor = idx;
                    }
                }
            }
            _ => {}
        }
    }
    pub(crate) fn switch_to_vault_screen(&mut self) {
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
}
