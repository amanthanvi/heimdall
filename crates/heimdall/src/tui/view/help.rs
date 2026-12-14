//! The keyboard reference uses the body of the terminal. No half-visible
//! commands from the view behind it compete with the list of shortcuts.

use super::{DIGITS, Frame, Key, Line, Paragraph, Rect, Span, Theme, cells, wrap_text};
use crate::tui::model::Reading;

/// The key bindings are exercised by `every_footer_and_help_key_is_bound`.
pub(super) const SHORTCUTS: &[(&[Key], &str, &str)] = &[
    (DIGITS, "1 / 2", "Overview / Destinations"),
    (&[], "3 / 4", "Profiles / Activity"),
    (&[], "5 / 6", "Projects / Environments"),
    (&[], "7 / 8", "Identities / Settings"),
    (&[Key::Tab], "Tab", "Next view"),
    (&[Key::BackTab], "Shift-Tab", "Previous view"),
    (&[Key::Up, Key::Down], "Up / Down", "Move one row"),
    (
        &[Key::PageUp, Key::PageDown],
        "PgUp / PgDn",
        "Move one page",
    ),
    (
        &[Key::Home, Key::End],
        "Home / End",
        "First / last list item",
    ),
    (&[Key::Enter], "Enter", "Open item or change setting"),
    (
        &[Key::Char('/')],
        "/",
        "Find a destination or filter Profiles. Search never probes.",
    ),
    (&[Key::Esc], "Enter / Esc", "Keep / clear a search"),
    (
        &[Key::Char('c')],
        "c",
        "Connect to the selected destination with ssh",
    ),
    (
        &[Key::Char('p')],
        "p",
        "Choose a probe for the selected destination",
    ),
    (&[Key::Char('s')], "s", "Pause or stop access"),
    (
        &[Key::Char('r'), Key::Char('k')],
        "r / k",
        "Retry or keep a held setup",
    ),
    (&[Key::Char('x')], "x", "Cancel the open operation"),
    (
        &[Key::Char('w'), Key::Char('h')],
        "w / h",
        "Project status / policy history",
    ),
    (
        &[Key::Char('R')],
        "R",
        "Refresh and repeat the passive static pass",
    ),
    (&[Key::Char('S')], "S", "Start or reconnect to the runtime"),
    (
        &[Key::Esc, Key::Char('q')],
        "Esc / q",
        "Go back from a detail",
    ),
    (
        &[Key::Char('q'), Key::CtrlC],
        "q / Ctrl-C",
        "Quit from a main view",
    ),
    (&[Key::Char('?')], "?", "Open this key help"),
];

pub(super) fn render(frame: &mut Frame<'_>, body: Rect, reading: &Reading, theme: Theme) {
    let width = usize::from(body.width);
    let mut rows = Vec::new();
    let column = if width >= 60 { 18 } else { 13 };
    for &(_, key, description) in SHORTCUTS {
        if width < 32 || cells(key) >= column {
            rows.push(Line::styled(key, theme.selected()));
            rows.extend(wrap_text(description, width).into_iter().map(Line::raw));
        } else {
            for (i, line) in wrap_text(description, width - column)
                .into_iter()
                .enumerate()
            {
                let label = if i == 0 { key } else { "" };
                rows.push(Line::from(vec![
                    Span::styled(format!("{label:<column$}"), theme.selected()),
                    Span::raw(line),
                ]));
            }
        }
    }
    rows.push(Line::default());
    let note = "Read every row before typing yes to confirm. Any other answer sends nothing.";
    rows.extend(wrap_text(note, width).into_iter().map(Line::raw));

    let height = usize::from(body.height.saturating_sub(1));
    let top = reading.scroll.min(rows.len().saturating_sub(height));
    reading.record(0, rows.len(), height, top);
    let title = if reading.scrollable() && height > 0 {
        format!("Keys   {}–{} of {}", top + 1, top + height, rows.len())
    } else {
        "Keys".to_owned()
    };
    let mut visible = vec![Line::styled(title, theme.bold())];
    visible.extend(rows.into_iter().skip(top).take(height));
    frame.render_widget(Paragraph::new(visible), body);
}
