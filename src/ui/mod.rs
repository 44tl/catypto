mod menu;
mod create;
mod password;
mod vault_view;
mod picker_view;
mod progress;
mod toast;
mod info;
mod help;

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::widgets::Block;
use crate::app::{App, ScreenTag};
use crate::theme;

fn fill(frame: &mut Frame, area: Rect) {
    frame.render_widget(Block::default().style(theme::base()), area);
}

pub fn draw(frame: &mut Frame, app: &mut App) {
    fill(frame, frame.area());
    match app.tag() {
        ScreenTag::Menu => menu::draw_menu(frame, app),
        ScreenTag::Create => create::draw_create(frame, app),
        ScreenTag::Password => password::draw_password(frame, app),
        ScreenTag::Vault => vault_view::draw_vault(frame, app),
        ScreenTag::Picker => picker_view::draw_picker(frame, app),
        ScreenTag::Info => info::draw_info(frame, app),
        ScreenTag::Help => help::draw_help(frame, app),
    }
    if app.op.is_some() {
        progress::draw_progress(frame, app);
    }
    toast::draw_toast(frame, app);
}
