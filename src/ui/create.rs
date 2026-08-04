use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use crate::app::{App, Screen};
use crate::crypto::KdfParams;
use crate::theme;

fn field<'a>(
    label: &'a str,
    editor: &'a crate::input::LineEditor,
    focused: bool,
) -> Line<'a> {
    let label_style = if focused {
        theme::accent()
    } else {
        theme::muted()
    };
    let val = editor.display();
    let prefix = if focused { "> " } else { "  " };
    let mut spans = vec![
        Span::styled(format!("{prefix}{label} "), label_style),
        Span::styled(val, theme::item()),
    ];
    if focused {
        spans.push(Span::styled(" ▌", theme::accent()));
    }
    Line::from(spans)
}

pub(crate) fn draw_create(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let vert = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(10),
        Constraint::Length(3),
    ])
    .split(area);
    let title = Paragraph::new(Line::from("Create a new vault").style(theme::title()))
        .alignment(Alignment::Center);
    frame.render_widget(title, vert[0]);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::muted().fg(theme::ORANGE_DIM))
        .title(" meow, tell me the details ")
        .title_style(theme::accent());
    let inner = block.inner(vert[1]);
    frame.render_widget(block, vert[1]);
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Length(2),
        Constraint::Min(2),
    ])
    .split(inner);
    let Screen::Create(c) = &app.screen else {
        return;
    };
    frame.render_widget(
        Paragraph::new(field("Path    ", &c.path, c.focus == 0)),
        chunks[0],
    );
    frame.render_widget(
        Paragraph::new(field("Name    ", &c.name, c.focus == 1)),
        chunks[1],
    );
    frame.render_widget(
        Paragraph::new(field("Password", &c.pass, c.focus == 2)),
        chunks[2],
    );
    frame.render_widget(
        Paragraph::new(field("Confirm ", &c.confirm, c.focus == 3)),
        chunks[3],
    );
    let kdf_focus = c.focus == 4;
    let prof = KdfParams::PROFILES[c.kdf_idx.min(2)];
    let (ops, mem, par) = (prof.ops, prof.mem_kib, prof.par);
    let profile_desc = match prof.label() {
        "Fast" => "quick to unlock, use for low-risk data",
        "Recommended" => "good balance of speed and safety",
        "Maximum" => "slower unlock, maximum brute-force resistance",
        _ => "",
    };
    let kdf_line = Line::from(vec![
        Span::styled(
            if kdf_focus {
                "> KDF     "
            } else {
                "  KDF     "
            },
            if kdf_focus {
                theme::accent()
            } else {
                theme::muted()
            },
        ),
        Span::styled(
            format!(
                "{}   ({} passes · {} MiB · {} lanes)   {}",
                prof.label(),
                ops,
                mem / 1024,
                par,
                profile_desc
            ),
            if kdf_focus {
                theme::item()
            } else {
                theme::dimmed()
            },
        ),
    ]);
    frame.render_widget(Paragraph::new(kdf_line), chunks[4]);
    let strength = c.password_strength();
    let (strength_label, strength_style) = if strength < 0.25 {
        ("weak", theme::danger())
    } else if strength < 0.5 {
        ("fair", theme::warning())
    } else if strength < 0.75 {
        ("good", theme::accent())
    } else {
        ("strong", theme::success())
    };
    let bar_width = inner.width.saturating_sub(4) as usize;
    let filled = ((strength * bar_width as f64) as usize).min(bar_width);
    let bar = format!(
        "[{}{}] {}",
        "█".repeat(filled),
        "░".repeat(bar_width - filled),
        strength_label
    );
    frame.render_widget(Paragraph::new(Line::from(bar).style(strength_style)), chunks[5]);
    let footer = Paragraph::new(
        Line::from("Tab/↑/↓ move · Enter advance / submit · ←/→ KDF · Esc back")
            .style(theme::muted()),
    );
    frame.render_widget(footer, vert[2]);
}
