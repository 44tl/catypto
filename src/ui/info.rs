use ratatui::Frame;
use ratatui::prelude::Stylize;
use ratatui::layout::{Alignment, Constraint, Layout};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::widgets::{Scrollbar, ScrollbarOrientation, ScrollbarState};
use crate::app::{App, Screen};
use crate::fmt::{human_size, human_time};
use crate::theme;

pub(crate) fn draw_info(frame: &mut Frame, app: &mut App) {
    let Some(vault) = &app.vault else { return };
    let scroll_offset = if let Screen::Info(s) = &app.screen { s.offset } else { 0 };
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
    
    let content_len = 11usize;
    let max_scroll = content_len.saturating_sub(inner.height as usize);
    let mut scroll_offset = scroll_offset as usize;
    if scroll_offset > max_scroll {
        scroll_offset = max_scroll;
        if let Screen::Info(ref mut s) = app.screen {
            s.offset = max_scroll as u16;
        }
    }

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
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll_offset as u16, 0)),
        inner,
    );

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
