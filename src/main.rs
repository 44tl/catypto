mod app;
mod crypto;
mod fmt;
mod input;
mod picker;
mod theme;
mod ui;
use std::io;
use std::time::Duration;
use crossterm::event::{self, Event, KeyEventKind};
fn main() -> io::Result<()> {
    let mut terminal = ratatui::init();
    let result = run(&mut terminal);
    ratatui::restore();
    result
}
fn run(terminal: &mut ratatui::DefaultTerminal) -> io::Result<()> {
    let mut app = app::App::new();
    while app.running {
        terminal.draw(|f| ui::draw(f, &mut app))?;
        app.tick();
        app.pump_ops();
        if event::poll(Duration::from_millis(16))?
            && let Event::Key(key) = event::read()?
            && (key.kind == KeyEventKind::Press || key.kind == KeyEventKind::Repeat)
        {
            app.handle_key(key);
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use crate::app::{App, Screen};
    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }
    fn enter() -> KeyEvent {
        key(KeyCode::Enter)
    }
    fn esc() -> KeyEvent {
        key(KeyCode::Esc)
    }
    fn tab() -> KeyEvent {
        key(KeyCode::Tab)
    }
    fn down() -> KeyEvent {
        key(KeyCode::Down)
    }
    fn space() -> KeyEvent {
        key(KeyCode::Char(' '))
    }
    fn char(c: char) -> KeyEvent {
        key(KeyCode::Char(c))
    }
    fn type_text(app: &mut App, s: &str) {
        app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        for ch in s.chars() {
            app.handle_key(char(ch));
        }
    }
    fn pump(app: &mut App) {
        let start = Instant::now();
        while app.op.is_some() {
            app.pump_ops();
            app.tick();
            if start.elapsed() > Duration::from_secs(30) {
                panic!("operation did not finish in time");
            }
            std::thread::sleep(Duration::from_millis(4));
        }
        app.pump_ops();
    }
    fn tmpdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("catypto-e2e-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    fn write_file(path: &Path, content: &[u8]) {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(path, content).unwrap();
    }
    #[test]
    fn full_tui_flow() {
        let dir = tmpdir("flow");
        let vault_path = dir.join("v.catypto");
        let src = dir.join("src");
        write_file(&src.join("a.txt"), b"hello catypto\n");
        write_file(&src.join("sub/b.bin"), &[7u8; 3000]);
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let vault_str = vault_path.to_string_lossy().replace('\\', "/");
        let mut app = App::new();
        app.handle_key(enter());
        assert!(
            matches!(app.screen, Screen::Create(_)),
            "expected Create screen"
        );
        type_text(&mut app, &vault_str);
        app.handle_key(tab());
        type_text(&mut app, "smoke");
        app.handle_key(tab());
        type_text(&mut app, "password123");
        app.handle_key(tab());
        type_text(&mut app, "password123");
        app.handle_key(tab());
        app.handle_key(key(KeyCode::Left));
        app.handle_key(enter());
        assert!(app.op.is_some(), "create op should start");
        pump(&mut app);
        assert!(vault_path.exists(), "vault file must exist after create");
        assert!(matches!(app.screen, Screen::Menu));
        assert_eq!(app.menu_cursor, 1);
        app.handle_key(enter());
        assert!(matches!(app.screen, Screen::Picker(_)));
        app.handle_key(char('g'));
        type_text(&mut app, &vault_str);
        app.handle_key(enter());
        assert!(matches!(app.screen, Screen::Password(_)));
        type_text(&mut app, "password123");
        app.handle_key(enter());
        pump(&mut app);
        assert!(
            matches!(app.screen, Screen::Vault(_)),
            "expected Vault screen"
        );
        let v = app.vault.as_ref().expect("vault loaded");
        assert_eq!(v.manifest.files.len(), 0);
        app.handle_key(char('a'));
        assert!(matches!(app.screen, Screen::Picker(_)));
        app.handle_key(char('g'));
        type_text(&mut app, &dir.to_string_lossy().replace('\\', "/"));
        app.handle_key(enter());
        app.handle_key(down());
        app.handle_key(down());
        app.handle_key(space());
        app.handle_key(char('s'));
        pump(&mut app);
        assert!(matches!(app.screen, Screen::Vault(_)));
        let names: Vec<String> = app
            .vault
            .as_ref()
            .unwrap()
            .manifest
            .files
            .iter()
            .map(|e| e.name.clone())
            .collect();
        assert_eq!(names, vec!["src/a.txt", "src/sub/b.bin"]);
        app.handle_key(char('e'));
        assert!(matches!(app.screen, Screen::Picker(_)));
        app.handle_key(char('g'));
        type_text(&mut app, &out.to_string_lossy().replace('\\', "/"));
        app.handle_key(enter());
        app.handle_key(char('s'));
        pump(&mut app);
        let extracted = out.join("src/a.txt");
        assert_eq!(std::fs::read(&extracted).unwrap(), b"hello catypto\n");
        app.handle_key(char('x'));
        app.handle_key(char('y'));
        pump(&mut app);
        let files = &app.vault.as_ref().unwrap().manifest.files;
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].name, "src/sub/b.bin");
        app.handle_key(esc());
        assert!(matches!(app.screen, Screen::Menu));
        assert!(app.vault.is_none());
        app.handle_key(enter());
        app.handle_key(char('g'));
        type_text(&mut app, &vault_str);
        app.handle_key(enter());
        type_text(&mut app, "password123");
        app.handle_key(enter());
        pump(&mut app);
        assert!(matches!(app.screen, Screen::Vault(_)));
        assert_eq!(app.vault.as_ref().unwrap().manifest.files.len(), 1);
        app.handle_key(esc());
        app.handle_key(enter());
        app.handle_key(char('g'));
        type_text(&mut app, &vault_str);
        app.handle_key(enter());
        type_text(&mut app, "wrongpassword");
        app.handle_key(enter());
        pump(&mut app);
        assert!(
            matches!(app.screen, Screen::Password(_)),
            "should stay on password screen"
        );
        app.running = false;
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn menu_quit() {
        let mut app = App::new();
        for _ in 0..3 {
            app.handle_key(down());
        }
        app.handle_key(enter());
        assert!(!app.running);
    }
    #[test]
    fn picker_vim_keys() {
        let mut app = App::new();
        app.handle_key(char('j'));
        app.handle_key(enter());
        let Screen::Picker(ps) = &app.screen else {
            panic!("expected picker");
        };
        assert!(!ps.picker.rows.is_empty());
        let initial_cursor = ps.picker.cursor;
        app.handle_key(char('j'));
        let Screen::Picker(ps) = &app.screen else {
            unreachable!()
        };
        assert_eq!(
            ps.picker.cursor,
            (initial_cursor + 1) % ps.picker.rows.len()
        );
        app.handle_key(char('k'));
        let Screen::Picker(ps) = &app.screen else {
            unreachable!()
        };
        assert_eq!(ps.picker.cursor, initial_cursor);
        let original_cwd = ps.picker.cwd.clone();
        app.handle_key(char('h'));
        let Screen::Picker(ps) = &app.screen else {
            unreachable!()
        };
        assert!(ps.picker.cwd != original_cwd);
    }
    #[test]
    fn picker_ctrl_u_clears_path() {
        let mut app = App::new();
        app.handle_key(char('j'));
        app.handle_key(enter());
        app.handle_key(char('g'));
        type_text(&mut app, "/some/path");
        let Screen::Picker(ps) = &app.screen else {
            panic!("expected picker");
        };
        assert!(ps.picker.path_input.is_some());
        assert_eq!(
            ps.picker.path_input.as_ref().unwrap().string(),
            "/some/path"
        );
        app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        let Screen::Picker(ps) = &app.screen else {
            unreachable!()
        };
        assert!(ps.picker.path_input.is_some());
        assert!(ps.picker.path_input.as_ref().unwrap().is_empty());
    }
    #[test]
    fn cancel_operation_stops_progress() {
        let dir = tmpdir("cancel");
        let vault_path = dir.join("v.catypto");
        let mut app = App::new();
        app.handle_key(enter());
        type_text(&mut app, &vault_path.to_string_lossy().replace('\\', "/"));
        app.handle_key(tab());
        type_text(&mut app, "cancelvault");
        app.handle_key(tab());
        type_text(&mut app, "password123");
        app.handle_key(tab());
        type_text(&mut app, "password123");
        app.handle_key(tab());
        app.handle_key(key(KeyCode::Left));
        app.handle_key(enter());
        assert!(app.op.is_some());
        app.handle_key(esc());
        let start = Instant::now();
        while app.op.is_some() {
            app.pump_ops();
            app.tick();
            if start.elapsed() > Duration::from_secs(30) {
                panic!("operation did not finish in time");
            }
            std::thread::sleep(Duration::from_millis(4));
        }
        app.pump_ops();
        assert!(app.op.is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
