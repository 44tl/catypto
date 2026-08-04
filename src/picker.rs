use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use crossterm::event::KeyEvent;
use crate::input::LineEditor;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PickerMode {
    OpenVault,
    AddFiles,
    SelectDir,
}
#[derive(Clone)]
pub struct PEntry {
    pub name: String,
    pub size: u64,
}
#[derive(Clone)]
pub enum Row {
    Parent,
    UseDir,
    Dir(PEntry),
    File(PEntry),
}
pub enum PickerResult {
    OpenFile(PathBuf),
    AddSelection(Vec<PathBuf>),
    UseDir(PathBuf),
    Cancel,
}
#[derive(Clone)]
pub struct Picker {
    pub mode: PickerMode,
    pub cwd: PathBuf,
    pub rows: Vec<Row>,
    pub cursor: usize,
    pub selected: HashSet<PathBuf>,
    pub path_input: Option<LineEditor>,
    pub message: Option<String>,
}
fn home_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
}
fn is_root(p: &Path) -> bool {
    p.parent().is_none()
}
fn expand_user(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix('~') {
        let mut home = home_dir();
        if rest.starts_with('/') || rest.starts_with('\\') {
            home.push(&rest[1..]);
        } else if !rest.is_empty() {
            home.push(rest);
        }
        home
    } else {
        PathBuf::from(p)
    }
}
impl Picker {
    pub fn new(mode: PickerMode, start: Option<PathBuf>) -> Self {
        let cwd = start
            .filter(|p| p.is_dir())
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| home_dir()));
        let mut p = Picker {
            mode,
            cwd,
            rows: Vec::new(),
            cursor: 0,
            selected: HashSet::new(),
            path_input: None,
            message: None,
        };
        p.refresh();
        p
    }
    pub fn refresh(&mut self) {
        self.rows.clear();
        if !is_root(&self.cwd) {
            self.rows.push(Row::Parent);
        }
        if self.mode == PickerMode::SelectDir {
            self.rows.push(Row::UseDir);
        }
        let mut dirs: Vec<PEntry> = Vec::new();
        let mut files: Vec<PEntry> = Vec::new();
        if let Ok(rd) = fs::read_dir(&self.cwd) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let is_dir = entry
                    .file_type()
                    .map(|t| t.is_dir())
                    .unwrap_or_else(|_| entry.metadata().map(|m| m.is_dir()).unwrap_or(false));
                let is_vault_file = self.mode == PickerMode::OpenVault
                    && !is_dir
                    && name.to_lowercase().ends_with(".catypto");
                let md = entry.metadata().ok();
                let pentry = PEntry {
                    name,
                    size: md.as_ref().map(|m| m.len()).unwrap_or(0),
                };
                if self.mode == PickerMode::OpenVault {
                    if is_dir {
                        dirs.push(pentry);
                    } else if is_vault_file {
                        files.push(pentry);
                    }
                } else if is_dir {
                    dirs.push(pentry);
                } else {
                    files.push(pentry);
                }
            }
        }
        let sort_key = |e: &PEntry| e.name.to_lowercase();
        dirs.sort_by_key(sort_key);
        files.sort_by_key(sort_key);
        self.rows.extend(dirs.into_iter().map(Row::Dir));
        self.rows.extend(files.into_iter().map(Row::File));
        if self.cursor >= self.rows.len() {
            self.cursor = 0;
        }
    }
    pub fn cd(&mut self, dir: PathBuf) {
        if dir.is_dir() {
            self.cwd = dir;
            self.cursor = 0;
            self.refresh();
        }
    }
    fn selected_path(&self) -> Option<PathBuf> {
        match self.rows.get(self.cursor) {
            Some(Row::File(e)) | Some(Row::Dir(e)) => Some(self.cwd.join(&e.name)),
            _ => None,
        }
    }
    fn toggle(&mut self) {
        if let Some(p) = self.selected_path() {
            if self.selected.contains(&p) {
                self.selected.remove(&p);
            } else {
                self.selected.insert(p);
            }
        }
    }
    fn down(&mut self) {
        if !self.rows.is_empty() {
            self.cursor = (self.cursor + 1) % self.rows.len();
        }
    }
    fn up(&mut self) {
        if !self.rows.is_empty() {
            self.cursor = if self.cursor == 0 {
                self.rows.len() - 1
            } else {
                self.cursor - 1
            };
        }
    }
    fn pagedown(&mut self, page: usize) {
        if !self.rows.is_empty() {
            self.cursor = (self.cursor + page).min(self.rows.len() - 1);
        }
    }
    fn pageup(&mut self, page: usize) {
        self.cursor = self.cursor.saturating_sub(page);
    }
    pub fn handle_key(&mut self, key: KeyEvent, page: usize) -> Option<PickerResult> {
        use crossterm::event::{KeyCode, KeyModifiers};
        if let Some(ed) = self.path_input.as_mut() {
            match key.code {
                KeyCode::Esc => {
                    self.path_input = None;
                    return None;
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    ed.clear();
                    return None;
                }
                KeyCode::Enter => {
                    let text = ed.string();
                    self.path_input = None;
                    let target = expand_user(&text);
                    if target.is_dir() {
                        self.cd(target);
                    } else if target.exists() {
                        return Some(self.resolve_file(&target));
                    } else {
                        self.message = Some(format!("no such path: {text}"));
                    }
                    return None;
                }
                _ => {
                    ed.handle_key(key);
                    return None;
                }
            }
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Down | KeyCode::Char('j') if !ctrl => self.down(),
            KeyCode::Up | KeyCode::Char('k') if !ctrl => self.up(),
            KeyCode::Char('h') => {
                if let Some(parent) = self.cwd.parent() {
                    let parent = parent.to_path_buf();
                    self.cd(parent);
                }
            }
            KeyCode::Char('l') => match self.rows.get(self.cursor) {
                Some(Row::Parent) => {
                    if let Some(parent) = self.cwd.parent() {
                        let parent = parent.to_path_buf();
                        self.cd(parent);
                    }
                }
                Some(Row::UseDir) => return Some(PickerResult::UseDir(self.cwd.clone())),
                Some(Row::Dir(e)) => {
                    self.cd(self.cwd.join(&e.name));
                }
                Some(Row::File(e)) => {
                    let p = self.cwd.join(&e.name);
                    match self.mode {
                        PickerMode::AddFiles => self.toggle(),
                        PickerMode::OpenVault => return Some(PickerResult::OpenFile(p)),
                        PickerMode::SelectDir => {}
                    }
                }
                None => {}
            },
            KeyCode::PageDown => self.pagedown(page),
            KeyCode::PageUp => self.pageup(page),
            KeyCode::Char('g') | KeyCode::Char('/') => {
                let mut ed = LineEditor::new(false);
                ed.set(&self.cwd.to_string_lossy());
                self.path_input = Some(ed);
            }
            KeyCode::Char('~') => {
                self.cd(home_dir());
            }
            KeyCode::Backspace | KeyCode::Left => {
                if let Some(parent) = self.cwd.parent() {
                    let parent = parent.to_path_buf();
                    self.cd(parent);
                }
            }
            KeyCode::Char(' ') => {
                if self.mode == PickerMode::AddFiles {
                    self.toggle();
                }
            }
            KeyCode::Enter => match self.rows.get(self.cursor) {
                Some(Row::Parent) => {
                    if let Some(parent) = self.cwd.parent() {
                        let parent = parent.to_path_buf();
                        self.cd(parent);
                    }
                }
                Some(Row::UseDir) => {
                    return Some(PickerResult::UseDir(self.cwd.clone()));
                }
                Some(Row::Dir(e)) => {
                    self.cd(self.cwd.join(&e.name));
                }
                Some(Row::File(e)) => {
                    let p = self.cwd.join(&e.name);
                    match self.mode {
                        PickerMode::AddFiles => self.toggle(),
                        PickerMode::OpenVault => return Some(PickerResult::OpenFile(p)),
                        PickerMode::SelectDir => {}
                    }
                }
                None => {}
            },
            KeyCode::Char('s') | KeyCode::Char('o') => {
                if key.code == KeyCode::Char('s') {
                    match self.mode {
                        PickerMode::AddFiles => {
                            if self.selected.is_empty()
                                && let Some(p) = self.selected_path()
                            {
                                self.selected.insert(p);
                            }
                            let list: Vec<PathBuf> = self.selected.iter().cloned().collect();
                            if list.is_empty() {
                                self.message = Some("select something first (space)".to_string());
                                return None;
                            }
                            return Some(PickerResult::AddSelection(list));
                        }
                        PickerMode::SelectDir => {
                            return Some(PickerResult::UseDir(self.cwd.clone()));
                        }
                        PickerMode::OpenVault => {
                            if let Some(p) = self.selected_path() {
                                return Some(self.resolve_file(&p));
                            }
                        }
                    }
                } else if key.code == KeyCode::Char('o')
                    && self.mode == PickerMode::OpenVault
                    && let Some(p) = self.selected_path()
                {
                    return Some(self.resolve_file(&p));
                }
            }
            KeyCode::Char('q') | KeyCode::Esc => {
                return Some(PickerResult::Cancel);
            }
            _ => {}
        }
        None
    }
    fn resolve_file(&self, p: &Path) -> PickerResult {
        match self.mode {
            PickerMode::OpenVault => PickerResult::OpenFile(p.to_path_buf()),
            PickerMode::AddFiles => {
                let mut s = HashSet::new();
                s.insert(p.to_path_buf());
                PickerResult::AddSelection(s.into_iter().collect())
            }
            PickerMode::SelectDir => PickerResult::UseDir(p.to_path_buf()),
        }
    }
}
