mod app;
mod config;
mod crypto;
mod fmt;
mod input;
mod picker;
mod theme;
mod ui;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use clap::{Parser, Subcommand};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
#[derive(Parser)]
#[command(name = "catypto")]
#[command(about = "A fast, cat-inspired TUI for encrypting files into vault containers")]
#[command(version = "0.1.0")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
    #[arg(long)]
    log: Option<PathBuf>,
    #[arg(last = true)]
    vault: Option<PathBuf>,
}
#[derive(Subcommand)]
enum Commands {
    Create {
        #[arg(short, long)]
        path: PathBuf,
        #[arg(short, long)]
        password_file: PathBuf,
        #[arg(short, long)]
        name: Option<String>,
        #[arg(long, default_value = "recommended")]
        kdf: String,
    },
    Add {
        vault: PathBuf,
        files: Vec<PathBuf>,
    },
    Extract {
        vault: PathBuf,
        #[arg(long)]
        all: bool,
        ids: Vec<u64>,
        #[arg(short, long, default_value = ".")]
        dest: PathBuf,
    },
    List {
        vault: PathBuf,
    },
    Verify {
        vault: PathBuf,
    },
    ChangePassword {
        vault: PathBuf,
        #[arg(short, long)]
        password_file: PathBuf,
    },
}
fn read_password_file(path: &PathBuf) -> io::Result<Vec<u8>> {
    let pw = std::fs::read_to_string(path)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?
        .trim_end_matches(&['\n', '\r'][..])
        .to_string();
    Ok(pw.into_bytes())
}
fn run_cli(cli: Cli) -> io::Result<()> {
    match cli.command {
        Some(Commands::Create {
            path,
            password_file,
            name,
            kdf,
        }) => {
            let password = read_password_file(&password_file)?;
            let label = name.unwrap_or_else(|| {
                path.file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("vault")
                    .to_string()
            });
            let kdf = match kdf.to_lowercase().as_str() {
                "fast" => crypto::KdfParams::FAST,
                "recommended" => crypto::KdfParams::RECOMMENDED,
                "max" | "maximum" => crypto::KdfParams::MAX,
                _ => {
                    eprintln!("Unknown KDF profile: {}. Use fast, recommended, or max.", kdf);
                    std::process::exit(1);
                }
            };
            let mut prog = |_: u64, _: u64| {};
            match crypto::Vault::create(&path, &password, &label, kdf, &mut prog) {
                Ok(()) => {
                    println!("Vault created at {}", path.display());
                    Ok(())
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some(Commands::Add { vault, files }) => {
            let password = rpassword::prompt_password("Password: ").map_err(|e| {
                io::Error::new(io::ErrorKind::Other, format!("prompt error: {e}"))
            })?;
            let mut v = crypto::Vault::open(&vault, &password.into_bytes()).map_err(|e| {
                io::Error::new(io::ErrorKind::Other, e)
            })?;
            let mut prog = |_: u64, _: u64| {};
            match v.add_paths(&files, &mut prog, &std::sync::atomic::AtomicBool::new(false)) {
                Ok(()) => {
                    println!("Added {} files", files.len());
                    Ok(())
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some(Commands::Extract {
            vault,
            all,
            ids,
            dest,
        }) => {
            let password = rpassword::prompt_password("Password: ").map_err(|e| {
                io::Error::new(io::ErrorKind::Other, format!("prompt error: {e}"))
            })?;
            let v = crypto::Vault::open(&vault, &password.into_bytes()).map_err(|e| {
                io::Error::new(io::ErrorKind::Other, e)
            })?;
            let mut prog = |_: u64, _: u64| {};
            if all {
                match v.extract_all(&dest, &mut prog, &std::sync::atomic::AtomicBool::new(false)) {
                    Ok(count) => println!("Extracted {} items", count),
                    Err(e) => {
                        eprintln!("Error: {e}");
                        std::process::exit(1);
                    }
                }
            } else if let Some(id) = ids.first() {
                match v.extract(*id, &dest, &mut prog, &std::sync::atomic::AtomicBool::new(false)) {
                    Ok(()) => println!("Extracted to {}", dest.display()),
                    Err(e) => {
                        eprintln!("Error: {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                eprintln!("Specify --all or provide ids to extract");
                std::process::exit(1);
            }
            Ok(())
        }
        Some(Commands::List { vault }) => {
            let password = rpassword::prompt_password("Password: ").map_err(|e| {
                io::Error::new(io::ErrorKind::Other, format!("prompt error: {e}"))
            })?;
            let v = crypto::Vault::open(&vault, &password.into_bytes()).map_err(|e| {
                io::Error::new(io::ErrorKind::Other, e)
            })?;
            for (id, name, size) in v.list_files() {
                println!("{}  {}  {}", id, crate::fmt::human_size(size), name);
            }
            Ok(())
        }
        Some(Commands::Verify { vault }) => {
            let password = rpassword::prompt_password("Password: ").map_err(|e| {
                io::Error::new(io::ErrorKind::Other, format!("prompt error: {e}"))
            })?;
            let v = crypto::Vault::open(&vault, &password.into_bytes()).map_err(|e| {
                io::Error::new(io::ErrorKind::Other, e)
            })?;
            let mut prog = |_: u64, _: u64| {};
            match v.verify(&mut prog, &std::sync::atomic::AtomicBool::new(false)) {
                Ok(bytes) => {
                    println!("Vault verified, {} bytes intact", crate::fmt::human_size(bytes));
                    Ok(())
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some(Commands::ChangePassword {
            vault,
            password_file,
        }) => {
            let old_password = rpassword::prompt_password("Old password: ").map_err(|e| {
                io::Error::new(io::ErrorKind::Other, format!("prompt error: {e}"))
            })?;
            let new_password = read_password_file(&password_file)?;
            let mut v = crypto::Vault::open(&vault, &old_password.into_bytes()).map_err(|e| {
                io::Error::new(io::ErrorKind::Other, e)
            })?;
            let mut prog = |_: u64, _: u64| {};
            match v.change_password(&new_password, &mut prog, &std::sync::atomic::AtomicBool::new(false)) {
                Ok(()) => {
                    println!("Password changed");
                    Ok(())
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        None => {
            if let Some(path) = cli.vault {
                open_vault_tui(path)
            } else {
                let mut terminal = ratatui::init();
                let result = run_tui(&mut terminal);
                ratatui::restore();
                result
            }
        }
    }
}
fn type_text_cli(app: &mut app::App, s: &str) {
    app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    for ch in s.chars() {
        app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
}
fn pump(app: &mut app::App) {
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
fn open_vault_tui(path: PathBuf) -> io::Result<()> {
    let mut app = app::App::new();
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    let app::Screen::Create(c) = &mut app.screen else {
        unreachable!()
    };
    c.path.set(&path.to_string_lossy().replace('\\', "/"));
    app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    let password = rpassword::prompt_password("Password: ").map_err(|e| {
        io::Error::new(io::ErrorKind::Other, format!("prompt error: {e}"))
    })?;
    type_text_cli(&mut app, &password);
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    pump(&mut app);
    if !matches!(app.screen, app::Screen::Vault(_)) {
        eprintln!("Failed to open vault");
        std::process::exit(1);
    }
    let mut terminal = ratatui::init();
    let result = run_with_app(&mut app, &mut terminal);
    ratatui::restore();
    result
}
fn main() -> io::Result<()> {
    let original_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        ratatui::restore();
        original_hook(panic_info);
    }));

    let cli = Cli::parse();
    if let Some(log_path) = &cli.log {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)?;
        env_logger::Builder::from_default_env()
            .target(env_logger::Target::Pipe(Box::new(file)))
            .init();
    } else {
        if std::env::var("RUST_LOG").is_ok() {
            env_logger::init();
        }
    }
    run_cli(cli)
}
fn run_tui(terminal: &mut ratatui::DefaultTerminal) -> io::Result<()> {
    let mut app = app::App::new();
    run_with_app(&mut app, terminal)
}
fn run_with_app(app: &mut app::App, terminal: &mut ratatui::DefaultTerminal) -> io::Result<()> {
    use crossterm::event::{MouseEvent, MouseEventKind, MouseButton};
    let _ = crossterm::execute!(io::stdout(), crossterm::event::EnableMouseCapture);
    while app.running {
        terminal.draw(|f| ui::draw(f, app))?;
        app.tick();
        app.pump_ops();
        if event::poll(Duration::from_millis(16))? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press || key.kind == KeyEventKind::Repeat => {
                    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                        app.running = false;
                    } else {
                        app.handle_key(key);
                    }
                }
                Event::Mouse(MouseEvent { kind: MouseEventKind::Down(MouseButton::Left), row, .. }) => {
                    app.handle_mouse(row, 0);
                }
                Event::Resize(_, _) => {}
                _ => {}
            }
        }
    }
    let _ = crossterm::execute!(io::stdout(), crossterm::event::DisableMouseCapture);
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
