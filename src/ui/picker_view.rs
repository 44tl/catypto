use ratatui::Frame;
use ratatui::prelude::Stylize;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use crate::app::{App, Screen};
use crate::fmt::human_size;
use crate::picker::Row;
use crate::theme;

pub(crate) fn draw_picker(frame: &mut Frame, app: &mut App) {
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
    let title = match &ps.origin {
        crate::app::PickerOrigin::OpenVault => "Pick a .catypto vault to open",
        crate::app::PickerOrigin::AddFiles => "Select files to add (space toggles)",
        crate::app::PickerOrigin::ExtractDest { .. } | crate::app::PickerOrigin::ExtractAll { .. } => "Choose a destination directory",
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
    let footer = match &ps.origin {
        crate::app::PickerOrigin::AddFiles => {
            format!(
                "space toggle · s submit ({} selected) · g goto · ~ home · hjk/vim · esc cancel",
                ps.picker.selected.len()
            )
        }
        crate::app::PickerOrigin::OpenVault => {
            "enter open · g goto · ~ home · hjk/vim · esc cancel".to_string()
        }
        crate::app::PickerOrigin::ExtractDest { .. } | crate::app::PickerOrigin::ExtractAll { .. } => {
            "enter into dir · s use this dir · g goto · ~ home · hjk/vim · esc cancel".to_string()
        }
    };
    let footer_par = Paragraph::new(Line::from(footer).style(theme::muted()));
    frame.render_widget(footer_par, vert[3]);
}
