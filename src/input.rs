use crossterm::event::KeyEvent;
#[derive(Clone, Debug)]
pub struct LineEditor {
    chars: Vec<char>,
    cursor: usize,
    pub masked: bool,
    pub max_len: usize,
}
impl LineEditor {
    pub fn new(masked: bool) -> Self {
        Self {
            chars: Vec::new(),
            cursor: 0,
            masked,
            max_len: 512,
        }
    }
    pub fn set(&mut self, s: &str) {
        self.chars = s.chars().take(self.max_len).collect();
        self.cursor = self.chars.len();
    }
    pub fn clear(&mut self) {
        self.chars.clear();
        self.cursor = 0;
    }
    pub fn is_empty(&self) -> bool {
        self.chars.is_empty()
    }
    pub fn len(&self) -> usize {
        self.chars.len()
    }
    pub fn string(&self) -> String {
        self.chars.iter().collect()
    }
    pub fn bytes(&self) -> Vec<u8> {
        self.string().into_bytes()
    }
    pub fn display(&self) -> String {
        if self.masked {
            "•".repeat(self.chars.len())
        } else {
            self.chars.iter().collect()
        }
    }
    fn clamp(&self, i: usize) -> usize {
        i.min(self.chars.len())
    }
    pub fn handle_key(&mut self, key: KeyEvent) {
        use crossterm::event::{KeyCode, KeyModifiers};
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('u') => {
                    self.chars.clear();
                    self.cursor = 0;
                }
                KeyCode::Char('a') => self.cursor = 0,
                KeyCode::Char('e') => self.cursor = self.chars.len(),
                _ => {}
            }
            return;
        }
        match key.code {
            KeyCode::Char(c) => {
                if self.chars.len() >= self.max_len {
                    return;
                }
                self.chars.insert(self.cursor, c);
                self.cursor += 1;
            }
            KeyCode::Backspace => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    self.chars.remove(self.cursor);
                }
            }
            KeyCode::Delete => {
                if self.cursor < self.chars.len() {
                    self.chars.remove(self.cursor);
                }
            }
            KeyCode::Left => {
                self.cursor = self.cursor.saturating_sub(1);
            }
            KeyCode::Right => {
                self.cursor = self.clamp(self.cursor + 1);
            }
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.chars.len(),
            _ => {}
        }
    }
}
