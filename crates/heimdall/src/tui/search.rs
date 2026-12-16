//! Local search for destinations and profiles. No key here issues a request.
//! The row numbers belong to a single listing and, for destinations, one finding.

use std::cell::OnceCell;

use super::keys::Key;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Search {
    pub editing: bool,
    pub text: String,
    current: OnceCell<Matches>,
    previous: Option<Matches>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Matches {
    needle: String,
    rows: Vec<usize>,
}

impl Search {
    /// Drop both sets together when the listing or its scope changes. A refresh
    /// keeps the user's text, including a search still being typed.
    pub fn invalidate(&mut self) {
        self.current.take();
        self.previous = None;
    }

    pub fn edit(&mut self, key: Key) {
        match key {
            Key::Char(c) if self.text.chars().count() < 64 => self.text.push(c),
            Key::Backspace if !self.text.is_empty() => {
                self.text.pop();
            }
            Key::Enter | Key::Down | Key::Tab => {
                self.editing = false;
                return;
            }
            Key::Esc | Key::CtrlC => {
                self.editing = false;
                self.text.clear();
            }
            _ => return,
        }
        // Swap back to an exact hit. When several edits arrive between
        // frames, keep the last usable prefix until we draw again.
        let needle = self.text.to_lowercase();
        let current = self.current.take();
        if let Some(hit) = self.previous.take_if(|p| p.needle == needle) {
            self.current = OnceCell::from(hit);
            self.previous = current;
        } else if let Some(last) = current
            && (needle.starts_with(&last.needle)
                || self
                    .previous
                    .as_ref()
                    .is_none_or(|p| !needle.starts_with(&p.needle)))
        {
            self.previous = Some(last);
        }
    }

    pub fn indices<T>(&self, rows: &[T], matches: impl Fn(&T, &str) -> bool) -> &[usize] {
        &self
            .current
            .get_or_init(|| {
                let needle = self.text.to_lowercase();
                let matches_at = |&i: &usize| matches(&rows[i], &needle);
                // Compare the normalized strings. Unicode lowercasing can change
                // the previous final character when a letter is appended.
                let rows = match &self.previous {
                    Some(prior) if needle.starts_with(&prior.needle) => {
                        prior.rows.iter().copied().filter(matches_at).collect()
                    }
                    _ => (0..rows.len()).filter(matches_at).collect(),
                };
                Matches { needle, rows }
            })
            .rows
    }

    #[cfg(test)]
    pub fn cached(&self) -> bool {
        self.current.get().is_some()
    }
}

/// The query is already lowercase. Most aliases and hostnames are lowercase
/// ASCII, so they need no allocation. Match each field separately.
pub(super) fn contains(field: &str, needle: &str) -> bool {
    if field
        .bytes()
        .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
    {
        field.contains(needle)
    } else {
        field.to_lowercase().contains(needle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn edits_visit_only_previous_matches_and_undo_without_rescanning() {
        let mut search = Search::default();
        let fields = ["alpha", "beta", "Alpine", "γ"];
        let visits = Cell::new(0);
        let matches = |field: &&str, needle: &str| {
            visits.set(visits.get() + 1);
            contains(field, needle)
        };
        for c in "al".chars() {
            search.edit(Key::Char(c));
        }
        assert_eq!(search.indices(&fields, matches), [0, 2]);
        assert_eq!(visits.take(), fields.len());
        for c in "ph".chars() {
            search.edit(Key::Char(c));
        }
        assert_eq!(search.indices(&fields, matches), [0]);
        assert_eq!(visits.take(), 2);
        search.edit(Key::Backspace);
        search.edit(Key::Backspace);
        assert_eq!(search.indices(&fields, matches), [0, 2]);
        assert_eq!(visits.get(), 0);
        // A refresh may replace, remove or reorder the rows in both sets.
        search.invalidate();
        assert!(search.indices(&["beta"], matches).is_empty());
    }

    #[test]
    fn a_greek_final_sigma_can_change_on_the_next_keystroke() {
        let mut search = Search::default();
        let fields = ["ΟΣ", "ΟΣΑ"];
        let matches = |field: &&str, needle: &str| contains(field, needle);
        search.edit(Key::Char('Ο'));
        search.edit(Key::Char('Σ'));
        assert_eq!(search.indices(&fields, matches), [0]);
        search.edit(Key::Char('Α'));
        assert_eq!(search.indices(&fields, matches), [1]);
        search.edit(Key::Backspace);
        assert_eq!(search.indices(&fields, matches), [0]);
    }
}
