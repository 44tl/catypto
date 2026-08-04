use ratatui::Frame;
use ratatui::layout::{Alignment, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use crate::app::{App, ToastKind};
use crate::theme;

pub(crate) fn draw_toast(frame: &mut Frame, app: &App) {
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
