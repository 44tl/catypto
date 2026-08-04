use ratatui::Frame;
use ratatui::prelude::Stylize;
use ratatui::layout::{Alignment, Constraint, Layout};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::widgets::{Scrollbar, ScrollbarOrientation, ScrollbarState};
use crate::app::{App, Screen};
use crate::theme;

pub(crate) fn draw_help(frame: &mut Frame, app: &mut App) {
    let scroll_offset = if let Screen::Help(s) = &app.screen { s.offset } else { 0 };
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
    
    let content_len = 27usize;
    let max_scroll = content_len.saturating_sub(inner.height as usize);
    let mut scroll_offset = scroll_offset as usize;
    if scroll_offset > max_scroll {
        scroll_offset = max_scroll;
        if let Screen::Help(ref mut s) = app.screen {
            s.offset = max_scroll as u16;
        }
    }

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
        .wrap(Wrap { trim: false })
        .scroll((scroll_offset as u16, 0));
    frame.render_widget(par, inner);

    let scrollbar = Scrollbar::default()
        .orientation(ScrollbarOrientation::VerticalRight)
        .begin_symbol(Some("↑"))
        .end_symbol(Some("↓"));
    let mut scrollbar_state = ScrollbarState::new(content_len)
        .position(scroll_offset);
    frame.render_stateful_widget(
        scrollbar,
        chunks[1],
        &mut scrollbar_state,
    );

    let footer = Paragraph::new(Line::from("j/k scroll · q / esc back").style(theme::muted()))
        .alignment(Alignment::Center);
    frame.render_widget(footer, chunks[2]);
}
