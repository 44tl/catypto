use ratatui::style::{Color, Modifier, Style};
use ratatui::prelude::Stylize;
pub const BG: Color = Color::Rgb(0x14, 0x12, 0x1e);
pub const PANEL: Color = Color::Rgb(0x1e, 0x1b, 0x2e);
pub const ORANGE: Color = Color::Rgb(0xff, 0x9f, 0x1c);
pub const ORANGE_DIM: Color = Color::Rgb(0xb0, 0x6a, 0x12);
pub const CREAM: Color = Color::Rgb(0xf2, 0xe8, 0xcf);
pub const GREEN: Color = Color::Rgb(0x6b, 0xd9, 0x7a);
pub const RED: Color = Color::Rgb(0xff, 0x5d, 0x5d);
pub const GRAY: Color = Color::Rgb(0x9a, 0x93, 0xa8);
pub const YELLOW: Color = Color::Rgb(0xff, 0xe0, 0x66);
pub fn base() -> Style {
    Style::default().fg(CREAM).bg(BG)
}
pub fn title() -> Style {
    Style::default()
        .fg(ORANGE)
        .bg(BG)
        .add_modifier(Modifier::BOLD)
}
pub fn subtitle() -> Style {
    Style::default().fg(GRAY).bg(BG)
}
pub fn highlight() -> Style {
    Style::default()
        .fg(BG)
        .bg(ORANGE)
        .add_modifier(Modifier::BOLD)
}
pub fn accent() -> Style {
    Style::default().fg(ORANGE).bg(BG)
}
pub fn item() -> Style {
    Style::default().fg(CREAM).bg(BG)
}
pub fn success() -> Style {
    Style::default().fg(GREEN).bg(BG)
}
pub fn danger() -> Style {
    Style::default().fg(RED).bg(BG)
}
pub fn warning() -> Style {
    Style::default().fg(YELLOW).bg(BG)
}
pub fn muted() -> Style {
    Style::default().fg(GRAY).bg(BG)
}
pub fn dimmed() -> Style {
    Style::default().fg(GRAY).bg(BG).add_modifier(Modifier::DIM)
}
pub fn block(title: &str) -> ratatui::widgets::Block<'_> {
    ratatui::widgets::Block::bordered()
        .title(title)
        .border_style(Style::default().fg(ORANGE_DIM))
        .bg(PANEL)
}
