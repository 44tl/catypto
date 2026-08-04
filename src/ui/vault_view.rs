use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use crate::app::{App, Screen, VaultSub};
use crate::fmt::{human_size, human_time};
use crate::theme;

pub(crate) fn draw_vault(frame: &mut Frame, app: &mut App) {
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
    match &vs.sub {
        VaultSub::Search { .. } => {
            let input_line = Line::from(vec![
                Span::styled("search: ", theme::accent()),
                Span::styled(vs.search_query.clone(), theme::item()),
                Span::styled(" ▌", theme::accent()),
            ]);
            frame.render_widget(Paragraph::new(input_line), inner);
        }
        VaultSub::Rename { .. } => {
            let input_line = Line::from(vec![
                Span::styled("rename: ", theme::accent()),
                Span::styled(vs.search_query.clone(), theme::item()),
                Span::styled(" ▌", theme::accent()),
            ]);
            frame.render_widget(Paragraph::new(input_line), inner);
        }
        VaultSub::Preview { .. } => {
            let preview_text = if let Some(e) = vault.entry(
                if let VaultSub::Preview { id } = vs.sub { id } else { 0 }
            ) {
                format!("Preview: {}\n\n{}", e.name, "[text preview would appear here]")
            } else {
                "No preview available".to_string()
            };
            frame.render_widget(
                Paragraph::new(preview_text).style(theme::item()).wrap(Wrap { trim: false }),
                inner,
            );
        }
        _ => {
            if vault.manifest.files.is_empty() {
                let empty = Paragraph::new(
                    Line::from("This vault is empty. Press 'a' to add files, meow.").style(theme::muted()),
                )
                .alignment(Alignment::Center);
                frame.render_widget(empty, inner);
            } else {
                let query = match &vs.sub {
                    VaultSub::Search { query } => Some(query),
                    _ => None,
                };
                let items: Vec<ListItem> = vault
                    .manifest
                    .files
                    .iter()
                    .filter(|e| {
                        query
                            .map(|q| e.name.to_lowercase().contains(&q.to_lowercase()))
                            .unwrap_or(true)
                    })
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
                        let multi = if vs.multi_select.contains(&e.id) {
                            "[x] "
                        } else {
                            "[ ] "
                        };
                        ListItem::new(Line::from(vec![
                            Span::styled(format!("{multi}{name_show}{fill}"), theme::item()),
                            Span::styled(meta, theme::muted()),
                        ]))
                    })
                    .collect();
                let list = List::new(items)
                    .highlight_style(theme::highlight())
                    .highlight_symbol("> ");
                frame.render_stateful_widget(list, inner, &mut vs.list);
            }
        }
    }
    let footer = if matches!(vs.sub, VaultSub::ConfirmDelete { .. }) {
        let n = vs.sub.delete_ids().len();
        Line::from(format!(
            "Really remove {n} item(s)? This permanently deletes them.  [y]es · [n]o"
        ))
        .style(theme::warning())
    } else if matches!(vs.sub, VaultSub::Search { .. }) {
        Line::from("type to search · enter/esc close").style(theme::muted())
    } else if matches!(vs.sub, VaultSub::Rename { .. }) {
        Line::from("type new name · enter confirm · esc cancel").style(theme::muted())
    } else if matches!(vs.sub, VaultSub::Preview { .. }) {
        Line::from("q/esc back").style(theme::muted())
    } else {
        Line::from("a add · x delete · e extract · E extract all · r rename · p preview · v verify · i info · h help · q close")
            .style(theme::muted())
    };
    frame.render_widget(Paragraph::new(footer), vert[2]);
}
