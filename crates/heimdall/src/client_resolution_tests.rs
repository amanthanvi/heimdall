//! ⟨rev7⟩ m07-plan U3 (ADR-0013 §6.3, S3): `no_internal_resolution_traverses`, a source check
//! over `crates/heimdall/src` and `crates/app/src`.
//!
//! Every production read of a list subject names `InspectSubject::<List>` in the statement
//! that sends it. A statement that reads through the point lookup (`client::lookup`, or a
//! helper named `lookup…` over it) is a resolution. ⟨PC4b⟩ A statement that reads through a
//! traversal (`client::traverse_on`, or a helper named `travers…` over it, `traversal_of`
//! included) is an enumeration that pages ([`TRAVERSALS`] lists the ones that must). Any
//! other is a whole read, allowed only at a site in [`ENUMERATIONS`], each with its reason:
//! since PC4b (ADR-0013 §6.1, ruled 2026-11-28) only the whole reads that carry what no page
//! carries ("needs whole-read metadata"), and the runner view. Patterns
//! (`InspectSubject::X =>`, `| InspectSubject::X`) and comparisons serve or route a request
//! and read nothing. Test modules and `*_tests.rs` files are not production code. The TUI
//! (`crates/heimdall/src/tui/`) names its subjects in a table, not in the statement that
//! sends them, so it is out of this check's scope; its worker's own tests check which of its
//! listings traverse.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The list subjects (`select` and `page` apply to these only).
const LIST_SUBJECTS: &[&str] = &[
    "Environments",
    "Profiles",
    "Destinations",
    "Grants",
    "Bindings",
    "Operations",
    "Decisions",
    "Identities",
    "Projections",
    "Enrollments",
    "Connections",
    "Policies",
];

/// `(file, function, subject, reason)`: the sites that still read a whole list, each with its
/// reason. ⟨PC4b⟩ Every other enumeration traverses ([`TRAVERSALS`]).
const ENUMERATIONS: &[(&str, &str, &str, &str)] = &[
    (
        "app/src/remote_env.rs",
        "runner_view",
        "Environments",
        "the runner view shows the runner's own environments listing as its role reads it (one record); a runner may be an older runtime without pages/1",
    ),
    (
        "heimdall/src/cli.rs",
        "status",
        "Operations",
        "needs whole-read metadata: `counts` (every state's count, settled ones included), which no page carries",
    ),
    (
        "heimdall/src/launch_flow.rs",
        "projection_record",
        "Projections",
        "needs whole-read metadata: the projection `record`, which no page carries (ruled 2026-11-25; until U3-3's typed `projections` view)",
    ),
    (
        "heimdall/src/m05_cmd.rs",
        "policies",
        "Policies",
        "needs whole-read metadata: `default_profiles` (this environment's default profile), which no page carries; the policies themselves are listed by traversal (`policy_items`)",
    ),
    (
        "heimdall/src/setup_cmd.rs",
        "offer_personal_default",
        "Policies",
        "needs whole-read metadata: `default_profiles` (the evident profile), which no page carries; the same read's policies are searched by content",
    ),
    (
        "heimdall/src/setup_cmd.rs",
        "offer_personal_default",
        "Environments",
        "needs whole-read metadata: this environment's own ID (`environment_id`); the hello carries it, but the `Session` seam this flow runs on does not expose it",
    ),
    (
        "heimdall/src/setup_cmd.rs",
        "status",
        "Projections",
        "needs whole-read metadata: `setup status` shows the projection `record`, which no page carries, beside the resources",
    ),
    (
        "heimdall/src/uninstall_cmd.rs",
        "uninstall_after_recovery",
        "Projections",
        "needs whole-read metadata: whether anything is installed is the projection `record`, which no page carries (the wait for the cleaner traverses the resources)",
    ),
];

/// ⟨PC4b⟩ `(file, function, subject)`: the enumerations that read their whole list by
/// traversal (ADR-0013 §6.1): the list commands, `status`, the searches by content, setup,
/// uninstall and WSL. Each must be found reading through a traversal.
const TRAVERSALS: &[(&str, &str, &str)] = &[
    (
        "heimdall/src/catalog_cmd.rs",
        "destination_flow",
        "Destinations",
    ),
    ("heimdall/src/catalog_cmd.rs", "identity_flow", "Identities"),
    ("heimdall/src/catalog_cmd.rs", "profile_flow", "Profiles"),
    ("heimdall/src/cli.rs", "run_client", "Decisions"),
    ("heimdall/src/cli.rs", "status", "Decisions"),
    ("heimdall/src/cli.rs", "status", "Environments"),
    ("heimdall/src/cli.rs", "status", "Bindings"),
    ("heimdall/src/cli.rs", "status", "Grants"),
    ("heimdall/src/cli.rs", "status", "Policies"),
    (
        "heimdall/src/connect_cmd.rs",
        "covering_profile",
        "Profiles",
    ),
    ("heimdall/src/connections_cmd.rs", "list", "Connections"),
    ("heimdall/src/container_cmd.rs", "resolve", "Environments"),
    ("heimdall/src/enroll_cmd.rs", "status", "Enrollments"),
    (
        "heimdall/src/launch_flow.rs",
        "fresh_identities",
        "Identities",
    ),
    ("heimdall/src/m05_cmd.rs", "pending_extension", "Decisions"),
    ("heimdall/src/m05_cmd.rs", "personal_delta", "Profiles"),
    ("heimdall/src/m05_cmd.rs", "policy_items", "Policies"),
    (
        "heimdall/src/setup_cmd.rs",
        "offer_personal_default",
        "Profiles",
    ),
    ("heimdall/src/setup_cmd.rs", "status", "Operations"),
    (
        "heimdall/src/uninstall_cmd.rs",
        "uninstall_after_recovery",
        "Operations",
    ),
    (
        "heimdall/src/uninstall_cmd.rs",
        "uninstall_after_recovery",
        "Projections",
    ),
    ("heimdall/src/wsl_cmd.rs", "status", "Environments"),
    (
        "heimdall/src/wsl_cmd.rs",
        "uninstall_distributions",
        "Environments",
    ),
];

/// `crates/`, through the repository root the tests are given (HM_REPO_ROOT; ADR-0007
/// §12.32 item 3), never the compile-time root.
fn crates_dir() -> PathBuf {
    heimdall_testkit::repo::repo_path("crates")
}

/// Every production source file under `dir` (recursively), as `(path under crates/, text)`.
fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("a source directory")
        .map(|e| e.expect("an entry").path())
        .collect();
    entries.sort();
    for path in entries {
        let rel = path
            .strip_prefix(crates_dir())
            .expect("under crates/")
            .to_string_lossy()
            .replace('\\', "/");
        if path.is_dir() {
            if rel != "heimdall/src/tui" {
                sources(&path, out);
            }
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !name.ends_with(".rs") || name.ends_with("_tests.rs") || name == "tests.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .expect("a source file")
            .replace("\r\n", "\n");
        out.push((rel, production(&text)));
    }
}

/// `text` without its `#[cfg(test)]` modules (inline ones end at the first column-0 `}`).
fn production(text: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() == "#[cfg(test)]" {
            let mut j = i + 1;
            while j < lines.len() && lines[j].trim_start().starts_with("#[") {
                j += 1;
            }
            let item = lines.get(j).copied().unwrap_or("");
            let item = item
                .strip_prefix("pub(crate) ")
                .or_else(|| item.strip_prefix("pub "))
                .unwrap_or(item);
            if item.starts_with("mod ") && item.ends_with(';') {
                i = j + 1;
                continue;
            }
            if item.starts_with("mod ") && item.ends_with('{') {
                let mut k = j + 1;
                while k < lines.len() && lines[k] != "}" {
                    k += 1;
                }
                i = k + 1;
                continue;
            }
        }
        out.push(lines[i]);
        i += 1;
    }
    out.join("\n")
}

/// A site that names a list subject.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Site {
    file: String,
    function: String,
    subject: String,
    lookup: bool,
    /// ⟨PC4b⟩ It reads through a traversal.
    traversal: bool,
}

/// The name of the last `fn` before byte `at` of `text`.
fn function_at(text: &str, at: usize) -> String {
    let before = &text[..at];
    let mut name = String::from("?");
    let mut rest = before;
    while let Some(i) = rest.find("fn ") {
        let boundary = i == 0
            || !rest.as_bytes()[i - 1].is_ascii_alphanumeric() && rest.as_bytes()[i - 1] != b'_';
        let tail = &rest[i + 3..];
        let ident: String = tail
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if boundary && !ident.is_empty() {
            name = ident;
        }
        rest = &rest[i + 3..];
    }
    name
}

/// Whether the statement fragment reads through a point lookup (`lookup(` or `lookup_one(`).
fn is_lookup(fragment: &str) -> bool {
    fragment.contains("lookup(") || fragment.contains("lookup_one(")
}

/// ⟨PC4b⟩ Whether the statement fragment reads through a traversal: it calls a function whose
/// name starts `travers` (`traverse_on(`, `traverse_request(`, `traversal_of(`, a
/// `traverse_…` helper), not where one is defined.
fn is_traversal(fragment: &str) -> bool {
    let mut rest = fragment;
    while let Some(i) = rest.find("travers") {
        let before = rest[..i].trim_end();
        let ident_start = i == 0 || {
            let b = rest.as_bytes()[i - 1];
            !b.is_ascii_alphanumeric() && b != b'_'
        };
        let tail = &rest[i..];
        let ident: String = tail
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if ident_start && !before.ends_with("fn") && tail[ident.len()..].starts_with('(') {
            return true;
        }
        rest = &rest[i + "travers".len()..];
    }
    false
}

/// Every site of `(file, text)` that names a list subject in a read.
fn sites(file: &str, text: &str) -> Vec<Site> {
    const TOKEN: &str = "InspectSubject::";
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = text[from..].find(TOKEN) {
        let start = from + i;
        let end = start + TOKEN.len();
        from = end;
        let subject: String = text[end..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        if !LIST_SUBJECTS.contains(&subject.as_str()) {
            continue;
        }
        let after = text[end + subject.len()..].trim_start();
        let before = text[..start].trim_end();
        if after.starts_with("=>")
            || after.starts_with('|')
            || after.starts_with("if ")
            || before.ends_with('|')
            || before.ends_with("==")
            || before.ends_with("!=")
            || before.ends_with("matches!(")
        {
            continue;
        }
        let statement = text[..start].rfind([';', '{', '}']).map_or(0, |k| k + 1);
        // A traversal's request may be a struct literal (`traverse_read(s, InspectRequest {`):
        // its statement runs back to the last `;` or `}`.
        let call = text[..start].rfind([';', '}']).map_or(0, |k| k + 1);
        out.push(Site {
            file: file.to_owned(),
            function: function_at(text, start),
            subject,
            lookup: is_lookup(&text[statement..start]),
            traversal: is_traversal(&text[call..start]),
        });
    }
    out
}

/// `no_internal_resolution_traverses` (module docs).
#[test]
fn no_internal_resolution_traverses() {
    let mut files = Vec::new();
    sources(&crates_dir().join("heimdall/src"), &mut files);
    sources(&crates_dir().join("app/src"), &mut files);
    assert!(
        files
            .iter()
            .any(|(f, _)| f == "heimdall/src/connect_cmd.rs"),
        "the scan reads the CLI's sources"
    );
    let mut whole: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut traversed: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut lookups = 0usize;
    for (file, text) in &files {
        for site in sites(file, text) {
            if site.lookup {
                lookups += 1;
            } else if site.traversal {
                traversed.insert((site.file, site.function, site.subject));
            } else {
                whole.insert((site.file, site.function, site.subject));
            }
        }
        if file != "heimdall/src/client.rs" {
            // Every `select` is the point lookup's.
            assert!(
                !text.contains("select: Some("),
                "{file}: a select built outside client::lookup"
            );
        }
    }
    // ⟨PC4b⟩ A traversal is an enumeration, never a resolution: each one is listed, and each
    // listed enumeration traverses.
    let must: BTreeSet<(String, String, String)> = TRAVERSALS
        .iter()
        .map(|(f, func, s)| ((*f).to_owned(), (*func).to_owned(), (*s).to_owned()))
        .collect();
    let missing: Vec<_> = must.difference(&traversed).collect();
    assert!(
        missing.is_empty(),
        "enumerations that no longer traverse: {missing:#?}"
    );
    let unlisted: Vec<_> = traversed.difference(&must).collect();
    assert!(
        unlisted.is_empty(),
        "traversals outside the enumeration list (a resolution must use client::lookup): {unlisted:#?}"
    );
    let allowed: BTreeSet<(String, String, String)> = ENUMERATIONS
        .iter()
        .map(|(f, func, s, reason)| {
            assert!(!reason.is_empty(), "every enumeration names its reason");
            ((*f).to_owned(), (*func).to_owned(), (*s).to_owned())
        })
        .collect();
    let unexplained: Vec<_> = whole.difference(&allowed).collect();
    assert!(
        unexplained.is_empty(),
        "whole reads outside the enumeration allow-list (a resolution must use client::lookup): {unexplained:#?}"
    );
    let stale: Vec<_> = allowed.difference(&whole).collect();
    assert!(
        stale.is_empty(),
        "allow-list entries that no longer read a whole list: {stale:#?}"
    );
    // The resolutions this unit migrated (connect's alias and hop, the binding re-check, the
    // decision, profile, destination, enrollment and environment lookups) are point lookups.
    assert!(lookups >= 12, "{lookups} point lookups found");
}

/// The scanner itself: a whole read, a lookup, a pattern, ⟨PC4b⟩ a traversal (through a struct
/// literal), a whole read in a function named `traverse…`, and a test module.
#[test]
fn the_scanner_tells_lookups_from_whole_reads() {
    let text = production(
        "fn a(s: &mut S) {\n    let x = inspect(s, InspectSubject::Profiles).await;\n}\n\
         fn b(s: &mut S) {\n    let y = crate::client::lookup(\n        s,\n        InspectSubject::Bindings,\n        &[],\n    );\n}\n\
         fn c(r: R) {\n    match r {\n        InspectSubject::Grants => 1,\n        InspectSubject::Capabilities | InspectSubject::Decisions => 2,\n    }\n}\n\
         fn e(s: &mut S) {\n    let z = traverse_read(\n        s,\n        InspectRequest {\n            subject: InspectSubject::Decisions,\n        },\n    );\n}\n\
         fn traverse_f(s: &mut S) {\n    let w = inspect(s, InspectSubject::Operations).await;\n}\n\
         #[cfg(test)]\nmod tests {\n    fn d() { inspect(s, InspectSubject::Policies); }\n}\n",
    );
    let found = sites("f.rs", &text);
    let short: Vec<(&str, &str, bool, bool)> = found
        .iter()
        .map(|s| {
            (
                s.function.as_str(),
                s.subject.as_str(),
                s.lookup,
                s.traversal,
            )
        })
        .collect();
    assert_eq!(
        short,
        [
            ("a", "Profiles", false, false),
            ("b", "Bindings", true, false),
            ("e", "Decisions", false, true),
            ("traverse_f", "Operations", false, false),
        ]
    );
}
