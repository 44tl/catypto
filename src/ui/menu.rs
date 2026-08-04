use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout};
use ratatui::text::Line;
use ratatui::widgets::{List, ListItem, Paragraph};
use crate::app::{App, MENU_ITEMS};
use crate::theme;

const LOGO: &str = r#"
 ██████  █████  ████████ ██    ██ ██████  ████████  ██████
██      ██   ██    ██     ██  ██  ██   ██    ██    ██    ██
██      ███████    ██      ████   ██████     ██    ██    ██
██      ██   ██    ██       ██    ██         ██    ██    ██
 ██████ ██   ██    ██       ██    ██         ██     ██████
"#;

pub(super) const CAT_MENU: &str = r#"   /\_/\
   ( o.o )
    > ^ ^ < "#;

pub(crate) fn draw_menu(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Percentage(18),
        Constraint::Length(6),
        Constraint::Length(12),
        Constraint::Percentage(100),
        Constraint::Length(3),
    ])
    .split(area);
    let logo_lines: Vec<Line> = LOGO
        .lines()
        .map(|l| Line::from(l).style(theme::title()))
        .collect();
    let logo_par = Paragraph::new(logo_lines).alignment(Alignment::Center);
    frame.render_widget(logo_par, chunks[1]);
    let items: Vec<ListItem> = MENU_ITEMS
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
    let cat_lines: Vec<Line> = CAT_MENU
        .lines()
        .map(|l| Line::from(l).style(theme::subtitle()))
        .collect();
    let sub = Paragraph::new(cat_lines).alignment(Alignment::Center);
    frame.render_widget(sub, chunks[3]);
    let hint = Paragraph::new(Line::from("↑/↓ move · enter select · q quit").style(theme::muted()))
        .alignment(Alignment::Center);
    frame.render_widget(hint, chunks[4]);
}
