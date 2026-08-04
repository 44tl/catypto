use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use crate::app::{App, PasswordState, Screen};
use crate::theme;
use super::menu::CAT_MENU;

pub(crate) fn draw_password(frame: &mut Frame, app: &App) {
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
    let cat_lines: Vec<Line> = CAT_MENU
        .lines()
        .map(|l| Line::from(l).style(theme::subtitle()))
        .collect();
    frame.render_widget(Paragraph::new(cat_lines), box_vert[0]);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("> ", theme::accent()),
            Span::styled(p.pass.display(), theme::item()),
            Span::styled(" ▌", theme::accent()),
        ])),
        box_vert[1],
    );
}
