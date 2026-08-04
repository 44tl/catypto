use ratatui::Frame;
use ratatui::prelude::Stylize;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Gauge, Paragraph};
use crate::app::App;
use crate::fmt::{human_size, speed};
use crate::theme;

const PROGRESS_FACES: [&str; 4] = ["(o.o)", "(-.-)", "(^w^)", "( . .)"];

pub(crate) fn draw_progress(frame: &mut Frame, app: &App) {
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
