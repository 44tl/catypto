use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::Stylize;
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Clear, Gauge, List, ListItem, Paragraph, Wrap};
use crate::app::{App, PasswordState, Screen, ToastKind, VaultSub};
use crate::crypto::KdfParams;
use crate::fmt::{human_size, human_time, speed};
use crate::picker::Row;
use crate::theme;
const LOGO: &str = r#"
 ██████  █████   █████   ██████ ██████  █████   █████
██      ██   ██ ██   ██ ██   ██ ██   ██ ██   ██ ██   ██
██ ████ █████  ███████ ██      ██████  ███████ █████
██   ██ ██   ██ ██   ██ ██      ██      ██   ██ ██   ██
 ██████ ██   ██ ██   ██ ██      ██      ██   ██  █████
"#;
const CAT_MENU: &str = r#"   /\_/\
  ( o.o )
   > ^ ^ < "#;
const PROGRESS_FACES: [&str; 4] = ["(o.o)", "(-.-)", "(^w^)", "( . .)"];
fn fill(frame: &mut Frame, area: Rect) {
    frame.render_widget(Block::default().style(theme::base()), area);
}
#[derive(Clone, Copy)]
enum Tag {
    Menu,
    Create,
    Password,
    Vault,
    Picker,
    Info,
    Help,
}
fn tag(screen: &Screen) -> Tag {
    match screen {
        Screen::Menu => Tag::Menu,
        Screen::Create(_) => Tag::Create,
        Screen::Password(_) => Tag::Password,
        Screen::Vault(_) => Tag::Vault,
        Screen::Picker(_) => Tag::Picker,
        Screen::Info => Tag::Info,
        Screen::Help => Tag::Help,
    }
}
pub fn draw(frame: &mut Frame, app: &mut App) {
    fill(frame, frame.area());
    match tag(&app.screen) {
        Tag::Menu => draw_menu(frame, app),
        Tag::Create => draw_create(frame, app),
        Tag::Password => draw_password(frame, app),
        Tag::Vault => draw_vault(frame, app),
        Tag::Picker => draw_picker(frame, app),
        Tag::Info => draw_info(frame, app),
        Tag::Help => draw_help(frame, app),
    }
    if app.op.is_some() {
        draw_progress(frame, app);
    }
    draw_toast(frame, app);
}
fn draw_menu(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Percentage(18),
        Constraint::Length(6),
        Constraint::Length(12),
        Constraint::Percentage(100),
        Constraint::Length(3),
    ])
    .split(area);
    let logo_par = Paragraph::new(Text::from(
        Line::from(LOGO.trim_end_matches('\n')).style(theme::title()),
    ))
    .alignment(Alignment::Center);
    frame.render_widget(logo_par, chunks[1]);
    let items: Vec<ListItem> = crate::app::MENU_ITEMS
        .iter()
        .enumerate()
        .map(|(i, label)| {
            let selected = i == app.menu_cursor;
            let style = if selected {
                theme::highlight()
            } else {
                theme::item()
            };
            let prefix = if selected { "> " } else { "  " };
            ListItem::new(Line::from(format!("{prefix}{label}")).style(style))
        })
        .collect();
    let list = List::new(items).block(theme::block("").style(theme::base()));
    frame.render_widget(list, chunks[2]);
    let sub =
        Paragraph::new(Line::from(CAT_MENU).style(theme::subtitle())).alignment(Alignment::Center);
    frame.render_widget(sub, chunks[3]);
    let hint = Paragraph::new(Line::from("↑/↓ move · enter select · q quit").style(theme::muted()))
        .alignment(Alignment::Center);
    frame.render_widget(hint, chunks[4]);
}
fn field<'a>(
    label: &'a str,
    editor: &'a crate::input::LineEditor,
    focused: bool,
    idx: usize,
) -> Line<'a> {
    let label_style = if focused {
        theme::accent()
    } else {
        theme::muted()
    };
    let val = editor.display();
    let prefix = if focused { "> " } else { "  " };
    let mut spans = vec![
        Span::styled(format!("{prefix}{label} "), label_style),
        Span::styled(val, theme::item()),
    ];
    if focused {
        spans.push(Span::styled(" ▌", theme::accent()));
    }
    let _ = idx;
    Line::from(spans)
}
fn draw_create(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let vert = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(10),
        Constraint::Length(3),
    ])
    .split(area);
    let title = Paragraph::new(Line::from("Create a new vault").style(theme::title()))
        .alignment(Alignment::Center);
    frame.render_widget(title, vert[0]);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::muted().fg(theme::ORANGE_DIM))
        .title(" meow, tell me the details ")
        .title_style(theme::accent());
    let inner = block.inner(vert[1]);
    frame.render_widget(block, vert[1]);
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Min(2),
    ])
    .split(inner);
    let Screen::Create(c) = &app.screen else {
        return;
    };
    frame.render_widget(
        Paragraph::new(field("Path    ", &c.path, c.focus == 0, 0)),
        chunks[0],
    );
    frame.render_widget(
        Paragraph::new(field("Name    ", &c.name, c.focus == 1, 1)),
        chunks[1],
    );
    frame.render_widget(
        Paragraph::new(field("Password", &c.pass, c.focus == 2, 2)),
        chunks[2],
    );
    frame.render_widget(
        Paragraph::new(field("Confirm ", &c.confirm, c.focus == 3, 3)),
        chunks[3],
    );
    let kdf_focus = c.focus == 4;
    let prof = KdfParams::PROFILES[c.kdf_idx.min(2)];
    let (ops, mem, par) = (prof.ops, prof.mem_kib, prof.par);
    let profile_desc = match prof.label() {
        "Fast" => "quick to unlock, use for low-risk data",
        "Recommended" => "good balance of speed and safety",
        "Maximum" => "slower unlock, maximum brute-force resistance",
        _ => "",
    };
    let kdf_line = Line::from(vec![
        Span::styled(
            if kdf_focus {
                "> KDF     "
            } else {
                "  KDF     "
            },
            if kdf_focus {
                theme::accent()
            } else {
                theme::muted()
            },
        ),
        Span::styled(
            format!(
                "{}   ({} passes · {} MiB · {} lanes)   {}",
                prof.label(),
                ops,
                mem / 1024,
                par,
                profile_desc
            ),
            if kdf_focus {
                theme::item()
            } else {
                theme::dimmed()
            },
        ),
    ]);
    frame.render_widget(Paragraph::new(kdf_line), chunks[4]);
    let footer = Paragraph::new(
        Line::from("Tab/↑/↓ move · Enter advance / submit · ←/→ KDF · Ctrl+C submit · Esc back")
            .style(theme::muted()),
    );
    frame.render_widget(footer, vert[2]);
}
fn draw_password(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Percentage(30),
        Constraint::Length(7),
        Constraint::Length(3),
        Constraint::Percentage(100),
    ])
    .split(area);
    let Screen::Password(p) = &app.screen else {
        return;
    };
    draw_password_box(frame, p, chunks[1]);
    let path_line =
        Paragraph::new(Line::from(format!("  {}", p.path.display())).style(theme::subtitle()));
    frame.render_widget(path_line, chunks[2]);
    let hint = Paragraph::new(Line::from("Enter password · Esc back").style(theme::muted()))
        .alignment(Alignment::Center);
    frame.render_widget(hint, chunks[3]);
}
fn draw_password_box(frame: &mut Frame, p: &PasswordState, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::muted().fg(theme::ORANGE_DIM))
        .title(" unlock the vault ")
        .title_style(theme::accent());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let box_vert = Layout::vertical([Constraint::Length(3), Constraint::Length(2)]).split(inner);
    let cat = Line::from(CAT_MENU).style(theme::subtitle());
    frame.render_widget(Paragraph::new(cat), box_vert[0]);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("> ", theme::accent()),
            Span::styled(p.pass.display(), theme::item()),
            Span::styled(" ▌", theme::accent()),
        ])),
        box_vert[1],
    );
}
fn draw_vault(frame: &mut Frame, app: &mut App) {
    let Some(vault) = &app.vault else { return };
    let area = frame.area();
    let vert = Layout::vertical([
        Constraint::Length(4),
        Constraint::Min(6),
        Constraint::Length(4),
    ])
    .split(area);
    let header = Layout::horizontal([Constraint::Min(20), Constraint::Length(40)]).split(vert[0]);
    let name_line = Paragraph::new(vec![
        Line::from(format!("🔐 {}", vault.label())).style(theme::title()),
        Line::from(format!(
            "{} items · {} plain · {} encrypted",
            vault.manifest.files.len(),
            human_size(vault.plain_size()),
            human_size(vault.encrypted_size())
        ))
        .style(theme::subtitle()),
    ]);
    frame.render_widget(name_line, header[0]);
    let algo_line = Paragraph::new(vec![
        Line::from("XChaCha20-Poly1305 · Argon2id").style(theme::dimmed()),
        Line::from(format!(
            "created {} · {}",
            human_time(vault.manifest.created_at),
            vault.header.kdf.label()
        ))
        .style(theme::dimmed()),
    ])
    .alignment(Alignment::Right);
    frame.render_widget(algo_line, header[1]);
    let Screen::Vault(vs) = &mut app.screen else {
        return;
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::muted().fg(theme::ORANGE_DIM))
        .title(format!(" contents ({}) ", vault.manifest.files.len()))
        .title_style(theme::accent());
    let inner = block.inner(vert[1]);
    frame.render_widget(block, vert[1]);
    if vault.manifest.files.is_empty() {
        let empty = Paragraph::new(
            Line::from("This vault is empty. Press 'a' to add files, meow.").style(theme::muted()),
        )
        .alignment(Alignment::Center);
        frame.render_widget(empty, inner);
    } else {
        let items: Vec<ListItem> = vault
            .manifest
            .files
            .iter()
            .map(|e| {
                let name = e.name.clone();
                let size = human_size(e.size);
                let date = human_time(e.added_at);
                let pad = inner.width.saturating_sub(2) as usize;
                let meta = format!("{size}  {date}");
                let name_max = pad.saturating_sub(meta.chars().count() + 3);
                let name_show: String = name.chars().take(name_max).collect();
                let fill = if name_show.chars().count() < name_max {
                    " ".repeat(name_max - name_show.chars().count() + 2)
                } else {
                    String::new()
                };
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{name_show}{fill}"), theme::item()),
                    Span::styled(meta, theme::muted()),
                ]))
            })
            .collect();
        let list = List::new(items)
            .highlight_style(theme::highlight())
            .highlight_symbol("> ");
        frame.render_stateful_widget(list, inner, &mut vs.list);
    }
    let footer = if matches!(vs.sub, VaultSub::ConfirmDelete { .. }) {
        let n = vs.sub.delete_ids().len();
        Line::from(format!(
            "Really remove {n} item(s)? This permanently deletes them.  [y]es · [n]o"
        ))
        .style(theme::warning())
    } else {
        Line::from("a add · x delete · e extract · i info · h help · q close").style(theme::muted())
    };
    frame.render_widget(Paragraph::new(footer), vert[2]);
}
fn draw_picker(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    let vert = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Min(6),
        Constraint::Length(3),
    ])
    .split(area);
    let Screen::Picker(ps) = &mut app.screen else {
        return;
    };
    let title = match ps.origin {
        crate::app::PickerOrigin::OpenVault => "Pick a .catypto vault to open",
        crate::app::PickerOrigin::AddFiles => "Select files to add (space toggles)",
        crate::app::PickerOrigin::ExtractDest { .. } => "Choose a destination directory",
    };
    let title_par =
        Paragraph::new(Line::from(title).style(theme::title())).alignment(Alignment::Center);
    frame.render_widget(title_par, vert[0]);
    let cwd = format!("  {}", ps.picker.cwd.display());
    let cwd_par = Paragraph::new(Line::from(cwd))
        .style(theme::subtitle())
        .wrap(Wrap { trim: false });
    frame.render_widget(cwd_par, vert[1]);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::muted().fg(theme::ORANGE_DIM))
        .bg(theme::PANEL);
    let inner = block.inner(vert[2]);
    frame.render_widget(block, vert[2]);
    if let Some(ed) = &ps.picker.path_input {
        let input_line = Line::from(vec![
            Span::styled("goto: ", theme::accent()),
            Span::styled(ed.string(), theme::item()),
            Span::styled(" ▌", theme::accent()),
        ]);
        frame.render_widget(Paragraph::new(input_line), inner);
        return;
    }
    let items: Vec<ListItem> = ps
        .picker
        .rows
        .iter()
        .map(|row| {
            let (prefix, label, style) = match row {
                Row::Parent => ("↰".to_string(), "..".to_string(), theme::muted()),
                Row::UseDir => (
                    "→".to_string(),
                    "[use this directory]".to_string(),
                    theme::accent(),
                ),
                Row::Dir(e) => {
                    let sel = ps.picker.selected.contains(&ps.picker.cwd.join(&e.name));
                    let p = if sel { "[x] " } else { "[+] " };
                    (p.to_string(), e.name.clone(), theme::item())
                }
                Row::File(e) => {
                    let sel = ps.picker.selected.contains(&ps.picker.cwd.join(&e.name));
                    let p = if sel { "[x] " } else { "[ ] " };
                    (
                        p.to_string(),
                        format!("{}  {}", e.name, human_size(e.size)),
                        theme::item(),
                    )
                }
            };
            ListItem::new(Line::from(format!("{prefix}{label}")).style(style))
        })
        .collect();
    let list = List::new(items).highlight_style(theme::highlight());
    let inner = if ps.picker.message.is_some() {
        let msg_rect = Rect::new(inner.x, inner.y, inner.width, 3);
        let msg_line =
            Paragraph::new(Line::from(ps.picker.message.clone().unwrap()).style(theme::warning()))
                .alignment(Alignment::Center);
        frame.render_widget(msg_line, msg_rect);
        Rect::new(
            inner.x,
            inner.y + 3,
            inner.width,
            inner.height.saturating_sub(3),
        )
    } else {
        inner
    };
    frame.render_stateful_widget(list, inner, &mut ps.list);
    let mode = ps.origin;
    let footer = match mode {
        crate::app::PickerOrigin::AddFiles => {
            format!(
                "space toggle · s submit ({} selected) · g goto · ~ home · hjk/vim · esc cancel",
                ps.picker.selected.len()
            )
        }
        crate::app::PickerOrigin::OpenVault => {
            "enter open · g goto · ~ home · hjk/vim · esc cancel".to_string()
        }
        crate::app::PickerOrigin::ExtractDest { .. } => {
            "enter into dir · s use this dir · g goto · ~ home · hjk/vim · esc cancel".to_string()
        }
    };
    let footer_par = Paragraph::new(Line::from(footer).style(theme::muted()));
    frame.render_widget(footer_par, vert[3]);
}
fn draw_info(frame: &mut Frame, app: &App) {
    let Some(vault) = &app.vault else { return };
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(5),
        Constraint::Length(3),
    ])
    .split(area);
    let title =
        Paragraph::new(Line::from("Vault info").style(theme::title())).alignment(Alignment::Center);
    frame.render_widget(title, chunks[0]);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::muted().fg(theme::ORANGE_DIM))
        .bg(theme::PANEL);
    let inner = block.inner(chunks[1]);
    frame.render_widget(block, chunks[1]);
    let kdf = &vault.header.kdf;
    let rows = vec![
        ("Name", vault.label().to_string()),
        ("File", vault.path.display().to_string()),
        ("Algorithm", "XChaCha20-Poly1305 (AEAD)".into()),
        ("Key size", "256-bit".into()),
        ("KDF", format!("Argon2id ({})", kdf.label())),
        (
            "KDF params",
            format!(
                "{} passes · {} MiB · {} lanes",
                kdf.ops,
                kdf.mem_kib / 1024,
                kdf.par
            ),
        ),
        ("Created", human_time(vault.manifest.created_at)),
        ("Last modified", human_time(vault.manifest.modified_at)),
        ("Items", vault.manifest.files.len().to_string()),
        ("Plain size", human_size(vault.plain_size())),
        ("Encrypted size", human_size(vault.encrypted_size())),
    ];
    let lines: Vec<Line> = rows
        .iter()
        .map(|(k, v)| {
            Line::from(vec![
                Span::styled(format!("  {k:<16}"), theme::accent()),
                Span::styled(v.clone(), theme::item()),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
    let footer = Paragraph::new(Line::from("q / esc back").style(theme::muted()))
        .alignment(Alignment::Center);
    frame.render_widget(footer, chunks[2]);
}
fn draw_help(frame: &mut Frame, _app: &App) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(6),
        Constraint::Length(3),
    ])
    .split(area);
    let title = Paragraph::new(Line::from("Catypto help").style(theme::title()))
        .alignment(Alignment::Center);
    frame.render_widget(title, chunks[0]);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::muted().fg(theme::ORANGE_DIM))
        .bg(theme::PANEL);
    let inner = block.inner(chunks[1]);
    frame.render_widget(block, chunks[1]);
    let text = r#"How it works
  catypto stores your files inside a single encrypted .catypto container.
  Everything is encrypted with XChaCha20-Poly1305 (AEAD) and the container
  is protected with an Argon2id-derived key. Filenames and metadata are
  encrypted too.
Menu
  enter       select · q quit
Create vault
  tab / arrows move · enter submit · esc back
Vault screen
  a           add files into the vault
  x           delete the selected item
  e           extract the selected item
  i           vault info · h help
  q / esc     close the vault
File picker
  enter       open a directory / activate
  space       toggle selection (add files)
  s           submit (add files / use this dir)
  g or /      jump to a path · ~ go home
  h           go to parent · j/k move · l enter
  esc         cancel
Security notes
  • Use a strong password (8+ chars recommended).
  • The master key is rotated every time the vault is modified.
  • Cancelling an operation keeps your vault unchanged.
"#;
    let par = Paragraph::new(text)
        .style(theme::item())
        .wrap(Wrap { trim: false });
    frame.render_widget(par, inner);
    let footer = Paragraph::new(Line::from("q / esc back").style(theme::muted()))
        .alignment(Alignment::Center);
    frame.render_widget(footer, chunks[2]);
}
fn draw_toast(frame: &mut Frame, app: &App) {
    let Some(t) = &app.toast else { return };
    let area = frame.area();
    let w = t.text.chars().count() as u16 + 8;
    let width = w.min(area.width.saturating_sub(4));
    let height = 3;
    let x = area.x + (area.width.saturating_sub(width)) / 2;
    let y = area.y + area.height.saturating_sub(height + 1);
    let rect = Rect::new(x, y, width, height);
    frame.render_widget(Clear, rect);
    let style = match t.kind {
        ToastKind::Success => theme::success(),
        ToastKind::Error => theme::danger(),
        ToastKind::Info => theme::warning(),
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(style)
        .style(style.bg(theme::PANEL));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    let line = Line::from(Span::styled(t.text.clone(), style)).alignment(Alignment::Center);
    frame.render_widget(Paragraph::new(line), inner);
}
fn draw_progress(frame: &mut Frame, app: &App) {
    let Some(op) = &app.op else { return };
    let area = frame.area();
    let w = (area.width / 2).max(46).min(area.width - 2);
    let h = 11;
    let x = area.x + (area.width - w) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    let rect = Rect::new(x, y, w, h);
    frame.render_widget(Clear, rect);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::accent().fg(theme::ORANGE))
        .title(format!(" {} ", op.kind.label()))
        .title_style(theme::title())
        .bg(theme::PANEL);
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    let chunks = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(1),
        Constraint::Length(3),
        Constraint::Length(2),
        Constraint::Length(2),
        Constraint::Length(1),
    ])
    .split(inner);
    let face = PROGRESS_FACES[(app.tick as usize / 6) % PROGRESS_FACES.len()];
    let cat = Paragraph::new(
        Line::from(format!(" {face}  purring while I work...")).style(theme::subtitle()),
    )
    .alignment(Alignment::Center);
    frame.render_widget(cat, chunks[0]);
    let total = app.progress_total;
    let done = app.progress_done.min(total);
    let ratio = if total == 0 {
        1.0
    } else {
        (done as f64 / total as f64).clamp(0.0, 1.0)
    };
    let gauge = Gauge::default()
        .block(Block::default().borders(Borders::NONE))
        .gauge_style(theme::accent())
        .ratio(ratio)
        .label(Span::styled(
            format!("{:.0}%", ratio * 100.0),
            theme::item(),
        ));
    frame.render_widget(gauge, chunks[2]);
    let pct = Paragraph::new(
        Line::from(format!(
            "  {} / {}    {}",
            human_size(done),
            human_size(total),
            speed(app.progress_speed)
        ))
        .style(theme::muted()),
    );
    frame.render_widget(pct, chunks[3]);
    let status = if app.last_sample.is_none() {
        "  warming up whiskers..."
    } else {
        ""
    };
    let info = Paragraph::new(Line::from(status).style(theme::dimmed()));
    frame.render_widget(info, chunks[4]);
    let cancel_hint = Paragraph::new(Line::from("  esc to cancel").style(theme::muted()));
    frame.render_widget(cancel_hint, chunks[5]);
}
