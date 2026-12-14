//! Searchable lists. Keep the query and result count in view while the
//! selection moves. Row indices always refer to the original catalog.

use super::{
    App, Frame, Line, Paragraph, Rect, Runtime, Span, Tab, Theme, cells, elide, failure_lines,
    marker_style, pad, plain, render_window, row,
};
use crate::tui::data::{Destination, Known, Profile, subject};

pub(super) fn render(frame: &mut Frame<'_>, app: &App, tab: Tab, mut area: Rect, theme: Theme) {
    let catalog = app.catalog();
    let (subject, what, total, empty) = match tab {
        Tab::Destinations => (
            subject::DESTINATIONS,
            "destination",
            catalog.destinations.len(),
            "No catalog destinations.",
        ),
        Tab::Profiles => (
            subject::PROFILES,
            "profile",
            catalog.profiles.len(),
            "No profiles.",
        ),
        _ => return,
    };
    let shown = app.shown(tab);
    let known = catalog.known(&[subject]);
    let width = usize::from(area.width);
    // In a single remaining row, the selection takes priority over the title.
    if area.height > 1 || shown == 0 {
        let title = search_line(app, tab, shown, total, known, width);
        frame.render_widget(Paragraph::new(Line::styled(title, theme.bold())), area);
        area.y += 1;
        area.height = area.height.saturating_sub(1);
    }
    let mut header = Vec::new();
    if let Some(failure) = catalog.failure(subject) {
        header = failure_lines(app, what, failure, area.width, theme);
    } else if known == Known::Unread {
        header.push(plain(match app.runtime() {
            Runtime::NotRunning => "Press S to start the runtime.",
            Runtime::Failed(_) => "Press S to reconnect.",
            _ => "Reading the catalog…",
        }));
    } else if total == 0 {
        header.push(plain(empty));
    }
    if shown == 0 && total > 0 {
        header.push(plain("No matches. Esc clears the filter."));
    }

    let selected = app.selection(tab);
    render_window(frame, area, header, shown, selected, |i| {
        let selected = selected == Some(i);
        match tab {
            Tab::Destinations => app
                .visible_destination(i)
                .map(|d| destination(app, d, width, selected, theme)),
            Tab::Profiles => app
                .visible_profile(i)
                .map(|p| profile(p, width, selected, theme)),
            _ => None,
        }
        .unwrap_or_default()
    });
}

fn search_line(
    app: &App,
    tab: Tab,
    shown: usize,
    total: usize,
    known: Known,
    width: usize,
) -> String {
    let scope = app.scope().filter(|_| tab == Tab::Destinations);
    let count = match known {
        Known::Unread => "not read".to_owned(),
        Known::Stale => format!("{total} (stale)"),
        Known::Fresh => total.to_string(),
    };
    if let Some(search) = app.search(tab).filter(|s| s.editing || !s.text.is_empty()) {
        let (label, cursor) = if search.editing {
            ("Search", "_")
        } else {
            ("Filter", "")
        };
        let results = if known == Known::Unread {
            count
        } else if scope.is_some() {
            format!("{shown} in finding")
        } else {
            format!("{shown} of {count}")
        };
        let mut suffix = format!("{cursor}  ({results})");
        if !search.editing && scope.is_none() {
            let used = label.len() + 2 + cells(&search.text) + cells(&suffix);
            suffix.push_str(if used + 12 <= width {
                " · Esc clear"
            } else {
                " · Esc"
            });
        }
        let space = width.saturating_sub(label.len() + 2 + cells(&suffix));
        // Keep the insertion point and the most recently typed characters visible.
        let query = elide(&search.text, space, 0);
        return format!("{label}: {query}{suffix}");
    }
    if known == Known::Unread {
        return "Catalog not read".to_owned();
    }
    if let Some(scope) = scope {
        let summary = format!("Finding: {shown} of {count} · Esc all");
        let full = format!("{summary} · {}", scope.label);
        return if cells(&full) <= width { full } else { summary };
    }
    let mut line = format!("{count} total · / to search");
    if cells(&line) + 15 <= width {
        line.push_str(" (never probes)");
    }
    line
}

fn destination(
    app: &App,
    d: &Destination,
    width: usize,
    selected: bool,
    theme: Theme,
) -> Line<'static> {
    let marker = match app.alias_findings(&d.alias) {
        (1.., _) => "[!!]",
        (_, 1..) => "[ !]",
        _ if app.doctor().is_none_or(|doc| {
            !doc.report
                .levels_performed
                .contains(&heimdall_contract::provider::ProbeLevel::Static)
        }) =>
        {
            "[??]"
        }
        _ => "[OK]",
    };
    let source = if d.is_managed() {
        "managed"
    } else {
        "observed"
    };
    // Give the alias the full row before shortening it. A difference in
    // the middle of two names matters more than their source or label.
    let room = app.alias_room.get();
    let name = cells(&d.alias);
    let column = match width {
        _ if name + 10 > room => room,
        0..30 => room,
        30..60 => room - 10,
        _ => (width / 4).min(34).max(name),
    };
    let alias = elide(&d.alias, column, column / 2);
    let mut spans = vec![
        Span::styled(marker, marker_style(marker, theme)),
        Span::raw(" "),
        Span::raw(pad(&alias, column)),
    ];
    if column < room {
        spans.push(Span::styled(format!("  {source:<8}"), theme.dim()));
    }
    if width >= 60 && room > column + 12 {
        let label = d.label.as_deref().unwrap_or_default();
        let mut target = if d.is_managed() {
            format!(
                "{}:{} as {}",
                d.hostname.as_deref().unwrap_or("?"),
                d.port.as_deref().unwrap_or("22"),
                d.account.as_deref().unwrap_or("?")
            )
        } else {
            String::new()
        };
        if !label.is_empty() && label != d.alias {
            if !target.is_empty() {
                target.push_str(" · ");
            }
            target.push_str(label);
        }
        if !target.is_empty() {
            let space = room.saturating_sub(column + 12);
            spans.push(Span::raw(format!("  {}", elide(&target, space, space / 2))));
        }
    }
    row(selected, theme, spans)
}

fn profile(p: &Profile, width: usize, selected: bool, theme: Theme) -> Line<'static> {
    if width < 24 {
        let room = width.saturating_sub(2);
        return row(
            selected,
            theme,
            vec![Span::raw(elide(&p.id, room, room / 2))],
        );
    }
    let n = p.pairs.len();
    let mut pairs = if n == 1 {
        "1 pair".to_owned()
    } else {
        format!("{n} pairs")
    };
    if width >= 60 {
        pairs.push_str(&format!("  rev {}", p.revision.as_deref().unwrap_or("?")));
    }
    let room = width.saturating_sub(4 + cells(&pairs));
    let column = (width / 4).min(34).min(room);
    let id = elide(&p.id, column, column / 2);
    let label_width = room.saturating_sub(column + 2);
    let label = elide(
        p.label.as_deref().unwrap_or(""),
        label_width,
        label_width / 2,
    );
    row(
        selected,
        theme,
        vec![
            Span::raw(pad(&id, column)),
            Span::raw(format!("  {}", pad(&label, label_width))),
            Span::styled(format!("  {pairs}"), theme.dim()),
        ],
    )
}
