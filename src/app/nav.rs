use std::path::PathBuf;
use crossterm::event::{KeyCode, KeyEvent};
use crate::crypto::ManifestEntry;
use crate::picker::{PickerMode, PickerResult};
use super::state::*;
use super::App;

pub(crate) enum Nav {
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
    ExtractAllItems { ids: Vec<u64>, dest: PathBuf },
    VerifyVault,
    #[allow(dead_code)]
    ChangePasswordVault,
    #[allow(dead_code)]
    RenameItem { id: u64 },
    PreviewItem { id: u64 },
}

pub(crate) fn apply_nav(app: &mut App, nav: Nav) {
    match nav {
        Nav::None => {}
        Nav::Quit => app.running = false,
        Nav::Toast { text, kind } => app.toast(text, kind),
        Nav::ToMenu => app.screen = Screen::Menu,
        Nav::ToVault => app.switch_to_vault_screen(),
        Nav::ToCreate => app.screen = Screen::Create(CreateState::new()),
        Nav::ToHelp => {
            app.back = match app.screen {
                Screen::Vault(_) => BackTarget::Vault,
                _ => BackTarget::Menu,
            };
            app.screen = Screen::Help(ScrollState::new());
        }
        Nav::ToInfo => {
            app.back = match app.screen {
                Screen::Vault(_) => BackTarget::Vault,
                _ => BackTarget::Menu,
            };
            app.screen = Screen::Info(ScrollState::new());
        }
        Nav::ToPassword(path) => app.screen = Screen::Password(PasswordState::new(path)),
        Nav::ToPicker(ps) => app.screen = Screen::Picker(ps),
        Nav::CreateVault(p) => app.op_create(p),
        Nav::OpenVault { path, password } => app.op_open(path, password),
        Nav::AddFiles { paths } => {
            app.switch_to_vault_screen();
            app.op_add(paths);
        }
        Nav::DeleteItems { ids } => app.op_delete(ids),
        Nav::ExtractItem { id, dest } => {
            app.switch_to_vault_screen();
            app.op_extract(id, dest);
        }
        Nav::ExtractAllItems { ids, dest } => {
            app.switch_to_vault_screen();
            app.op_extract_all(ids, dest);
        }
        Nav::VerifyVault => app.op_verify(),
        Nav::ChangePasswordVault => app.op_change_password(),
        Nav::RenameItem { id } => {
            if let Screen::Vault(vs) = &mut app.screen {
                vs.sub = VaultSub::Rename { id };
            }
        }
        Nav::PreviewItem { id } => {
            if let Screen::Vault(vs) = &mut app.screen {
                vs.sub = VaultSub::Preview { id };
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
        kdf: crate::crypto::KdfParams::PROFILES[c.kdf_idx.min(2)],
    };
    c.pass.clear();
    c.confirm.clear();
    Nav::CreateVault(payload)
}

impl App {
    pub(crate) fn menu_key(&mut self, key: KeyEvent) -> Nav {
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
    pub(crate) fn create_key(&mut self, key: KeyEvent) -> Nav {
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
                c.kdf_idx = (c.kdf_idx + crate::crypto::KdfParams::PROFILES.len() - 1) % crate::crypto::KdfParams::PROFILES.len();
                Nav::None
            }
            KeyCode::Right if c.focus == 4 => {
                c.kdf_idx = (c.kdf_idx + 1) % crate::crypto::KdfParams::PROFILES.len();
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
    pub(crate) fn password_key(&mut self, key: KeyEvent) -> Nav {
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
    pub(crate) fn vault_key(&mut self, key: KeyEvent) -> Nav {
        let v = match &mut self.screen {
            Screen::Vault(v) => v,
            _ => return Nav::None,
        };
        let empty_files: Vec<ManifestEntry> = Vec::new();
        let files = self
            .vault
            .as_ref()
            .map(|vk| vk.manifest.files.as_slice())
            .unwrap_or(&empty_files);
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
        if let VaultSub::Search { .. } = v.sub {
            match key.code {
                KeyCode::Esc => {
                    v.sub = VaultSub::Browse;
                    v.search_query.clear();
                    v.list.select(Some(0));
                    return Nav::None;
                }
                KeyCode::Enter => {
                    v.sub = VaultSub::Browse;
                    return Nav::None;
                }
                KeyCode::Backspace => {
                    v.search_query.pop();
                    return Nav::None;
                }
                KeyCode::Char(c) => {
                    v.search_query.push(c);
                    return Nav::None;
                }
                _ => return Nav::None,
            }
        }
        if let VaultSub::Rename { .. } = v.sub {
            match key.code {
                KeyCode::Esc => {
                    v.sub = VaultSub::Browse;
                    v.search_query.clear();
                    return Nav::None;
                }
                KeyCode::Enter => {
                    let mut action = None;
                    if let VaultSub::Rename { id } = v.sub {
                        action = Some((id, v.search_query.clone()));
                    }
                    v.sub = VaultSub::Browse;
                    v.search_query.clear();

                    if let Some((id, query)) = action {
                        if let Some(mut vault) = self.vault.take() {
                            if let Err(e) = vault.manifest.rename(id, &query) {
                                self.toast(e, ToastKind::Error);
                            } else {
                                self.vault = Some(vault);
                                self.toast("Renamed", ToastKind::Success);
                            }
                        }
                    }
                    return Nav::None;
                }
                KeyCode::Backspace => {
                    v.search_query.pop();
                    return Nav::None;
                }
                KeyCode::Char(c) => {
                    v.search_query.push(c);
                    return Nav::None;
                }
                _ => return Nav::None,
            }
        }
        if let VaultSub::Preview { .. } = v.sub {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    v.sub = VaultSub::Browse;
                    return Nav::None;
                }
                _ => return Nav::None,
            }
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
            KeyCode::Char(' ') => {
                if let Some(i) = v.list.selected()
                    && let Some(e) = files.get(i)
                {
                    if v.multi_select.contains(&e.id) {
                        v.multi_select.retain(|&id| id != e.id);
                    } else {
                        v.multi_select.push(e.id);
                    }
                }
                Nav::None
            }
            KeyCode::Char('/') => {
                v.sub = VaultSub::Search { query: String::new() };
                v.search_query.clear();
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
            KeyCode::Char('E') => {
                let ids = if v.multi_select.is_empty() {
                    files.iter().map(|e| e.id).collect()
                } else {
                    v.multi_select.clone()
                };
                if ids.is_empty() {
                    return Nav::None;
                }
                return Nav::ToPicker(PickerState::new(
                    PickerMode::SelectDir,
                    PickerOrigin::ExtractAll { ids },
                ));
            }
            KeyCode::Char('r') => {
                if let Some(i) = v.list.selected()
                    && let Some(e) = files.get(i)
                {
                    v.sub = VaultSub::Rename { id: e.id };
                    v.search_query = e.name.clone();
                }
                Nav::None
            }
            KeyCode::Char('p') => {
                if let Some(i) = v.list.selected()
                    && let Some(e) = files.get(i)
                {
                    return Nav::PreviewItem { id: e.id };
                }
                Nav::None
            }
            KeyCode::Char('v') => Nav::VerifyVault,
            KeyCode::Char('i') => Nav::ToInfo,
            KeyCode::Char('h') => Nav::ToHelp,
            KeyCode::Char('q') | KeyCode::Esc => {
                self.vault = None;
                Nav::ToMenu
            }
            _ => Nav::None,
        }
    }
    pub(crate) fn picker_key(&mut self, key: KeyEvent) -> Nav {
        let ps = match &mut self.screen {
            Screen::Picker(ps) => ps,
            _ => return Nav::None,
        };
        ps.list.select(Some(ps.picker.cursor));
        let origin = ps.origin.clone();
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
                PickerOrigin::ExtractAll { .. } => Nav::None,
            },
            Some(PickerResult::UseDir(dir)) => match origin {
                PickerOrigin::ExtractDest { entry_id } => Nav::ExtractItem {
                    id: entry_id,
                    dest: dir,
                },
                PickerOrigin::ExtractAll { ids } => Nav::ExtractAllItems { ids, dest: dir },
                _ => Nav::None,
            },
            Some(PickerResult::Cancel) => match origin {
                PickerOrigin::OpenVault => Nav::ToMenu,
                _ => Nav::ToVault,
            },
            None => Nav::None,
        }
    }
    pub(crate) fn aux_key(&mut self, key: KeyEvent) -> Nav {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => match self.back {
                BackTarget::Vault => Nav::ToVault,
                BackTarget::Menu => Nav::ToMenu,
            },
            KeyCode::Down | KeyCode::Char('j') => {
                if let Screen::Help(ref mut s) | Screen::Info(ref mut s) = self.screen {
                    s.offset = s.offset.saturating_add(1);
                }
                Nav::None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if let Screen::Help(ref mut s) | Screen::Info(ref mut s) = self.screen {
                    s.offset = s.offset.saturating_sub(1);
                }
                Nav::None
            }
            _ => Nav::None,
        }
    }
}
