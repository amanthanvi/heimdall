//! ⟨M08 U6b; ADR-0014 §5.1, §7 H1; m08-plan U6b⟩ `heimdall support bundle [--preview] --out
//! <file> [--include-identifiers]`: the support bundle, a disclosure boundary over the U6a
//! collector (`heimdall_support`).
//!
//! **Opt-in, local, attended.** A bundle exists only when this command runs, and nothing sends
//! it anywhere. The command collects, builds the bundle's bytes **once**, in memory
//! (`heimdall_support::build`), and shows them: the preview is the manifest digest, the size,
//! the withheld count and then exactly the bytes. `--preview` stops there and writes nothing.
//! With `--out`, the owner is asked at this terminal, and only a typed `yes` writes **those
//! same bytes** to the new file (created exclusively, owner-only), with the inverse map beside
//! it (`<file>.inverse-map.json`, owner-only), which the bundle does not contain and must not
//! be sent. Nothing is collected again between the preview and the write; the written file is
//! read back and compared with the previewed bytes. `--non-interactive`, or a standard input
//! that is not a terminal, refuses `INTERACTION_REQUIRED` after the preview, writing nothing.
//! Both output names are checked before anything is collected: neither may exist.
//!
//! **It works when Heimdall is broken.** The runtime is never started and never asked for
//! anything by this module. ⟨M08 W4-RF3b, item 10; W4F-R-1⟩ Its doctor pass contacts no runtime
//! either (`RuntimeContact::Never`): what only a running runtime could say, the issuer's status,
//! is recorded as not collected. A store that will not open is reported by its integrity code
//! only, and the rest of the bundle is still built.
//!
//! **What it reads**, each read-only, each section left empty or reported by a code when its
//! source cannot be read:
//! * the build, from this binary's compile-time enumerations (version, target, profile,
//!   features; no commit is recorded in the build yet: ADR-0014 H7 is U3's);
//! * the platform (`heimdall_localenv::sys`) and the selected `ssh` client's version, from the
//!   doctor's client observation;
//! * the doctor's static pass (`crate::doctor_cmd`, as `heimdall doctor` runs it, local queries
//!   on, but with no runtime contact): its findings, its projection and Git observations and its
//!   providers;
//! * the capability and claim tables of this build (`heimdall_contract::ipc::capability`,
//!   `heimdall_domain::claims`), the claims judged against this host;
//! * the store, **through SQLite, read-only, as a family** ([`read_store`]): the pointer is
//!   followed (`heimdall_store::layout::locate`), the database is opened with
//!   `Store::open_read_only_quiescent` (with a write-ahead log present, the log is read
//!   through SQLite's read-only index; with none, the database file is the whole family, and a
//!   log that appears during the read makes it read again through the log), and it writes no
//!   file of the family. The main file is never read alone. It contributes the schema
//!   version, the integrity result, row counts, the open and unresolved operations, and the
//!   projection record and resources. **No `meta` value is read** (in particular not the page
//!   tokens' key, `page_token_hmac_key`, which M07 keeps there): the one `meta` row the reads
//!   touch is the installation's environment ID, as the key of the projection reads, and it is
//!   not exported;
//! * `config.toml`, through the runtime's own parser: the keys, and the values of the
//!   non-identifying settings;
//! * the log (`heimdall.log` and `heimdall.log.1`): per-level counts with first and last
//!   times, never a line.
//!
//! **The mapping** ([`VIEWS`]): every frozen view the bundle reads has a declaration, one
//! [`FieldDecl`] per field, naming its **declared export type** ([`Export`]), and the mapping
//! applies the declaration and nothing else ([`walk`]). **A field is free text unless its
//! declaration says otherwise**: a field the declaration does not name is withheld and
//! counted (`undeclared`). Three rules hold by construction:
//! * **Codes come only from enumerations.** Every [`heimdall_support::Code`] is made in one
//!   place, [`code`], from a `&'static str` of this binary: an entry of an [`Enumeration`]
//!   (a value read from data selects an entry by equality and is never itself written) or a
//!   literal of this module. A code-shaped string that arrives as data (a host name in a
//!   finding's code, an unknown result code) is not an entry, so it is free text.
//! * **Identifier inclusion needs an enumerated kind.** An identifier is declared with its
//!   kind ([`Export::Ident`]); only the six kinds of `IdentKind::INCLUDABLE` (user, host,
//!   alias, path, fingerprint, Heimdall ID) are ever written as themselves with
//!   `--include-identifiers`. A resource reference's ID takes its kind from the reference's
//!   own kind through [`SUBJECT_ID_KINDS`]; any other kind is a label, which stays a pseudonym.
//!   Random-looking path segments fail the identifier checks and are withheld.
//! * **A new field fails the build.** Every declared view is also named field by field in an
//!   exhaustive pattern ([`guards`]), so adding a field to a view does not compile until the
//!   field is named there, and the tests then require its declaration.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use heimdall_contract::doctor::{
    ClientObservation, ConfigProvenance, DoctorReport, Finding as DoctorFinding, GitObservation,
    GitSshSelection, ProjectionObservation, finding,
};
use heimdall_contract::envelope::{EffectStatus, Envelope, NextAction, ResourceRef, reason};
use heimdall_contract::provider::ProviderStatus;
use heimdall_contract::views::catalog::{
    ProjectionItemRecordView, ProjectionRecordItemsView, ProjectionRecordView,
    ProjectionResourceView,
};
use heimdall_contract::views::operations::{CancellationView, OperationCountView, OperationView};
use heimdall_contract::{Code as ResultCode, ExitCode, Timestamp};
use heimdall_runtime::Paths;
use heimdall_runtime::config::{Config, ConfigError, RetentionConfig, SessionConfig, SetupConfig};
use heimdall_store::StoreError;
use heimdall_store::ext::TableCounts;
use heimdall_support::{
    BuildInfo, Bundle, BundleInput, Field, FreeText, Ident, IdentKind, LogRecord, Operation,
    Options, PlatformInfo, RowCount, Safe, Secret, Setting, SshClient, StatusRow, StoreContents,
    StoreInput, Value, Version,
};

use crate::cli::{Prompter, SupportCommand};
use crate::client::Ctx;
use crate::output;
use crate::prompt::Answer;
use crate::setup_cmd::{Outcome, failure, non_interactive_reason, usage};

// --- the command ------------------------------------------------------------------------------

/// The suffix of the inverse map's file name: `<out>.inverse-map.json`.
pub(crate) const INVERSE_MAP_SUFFIX: &str = ".inverse-map.json";

/// `support bundle`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Args {
    /// `--preview`: show the bundle and write nothing.
    pub(crate) preview: bool,
    /// `--out`: the new file to write.
    pub(crate) out: Option<PathBuf>,
    /// `--include-identifiers`.
    pub(crate) include_identifiers: bool,
}

/// Where a shown text goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stream {
    /// Standard output (the human rendering).
    Stdout,
    /// Standard error (the preview before a confirmation under `--json`, whose standard output
    /// carries only the envelope).
    Stderr,
}

/// What the command needs from outside: the doctor's report, a place to show the preview,
/// and the owner's confirmation. The terminal ([`Terminal`]) in production; a fixture in the
/// tests, which never run the doctor against the account's real SSH configuration.
pub(crate) trait BundleIo {
    /// The doctor's static report, or `None` when the doctor cannot run.
    async fn doctor(&mut self, ctx: &Ctx) -> Option<DoctorReport>;
    /// Show `text` exactly (it already passed the terminal sanitizer unchanged). ⟨M08 W4-RF1,
    /// W4U-01⟩ An error (a write or a flush that failed) means the owner may not have seen it
    /// whole.
    fn show(&mut self, stream: Stream, text: &str) -> std::io::Result<()>;
    /// Ask the owner to confirm the write (a typed `yes`; default No).
    async fn confirm(&mut self, text: &str) -> Answer;
}

/// The terminal: the doctor as `heimdall doctor` runs it, the standard streams, the prompt.
pub(crate) struct Terminal;

impl BundleIo for Terminal {
    async fn doctor(&mut self, ctx: &Ctx) -> Option<DoctorReport> {
        doctor_report(ctx).await
    }

    fn show(&mut self, stream: Stream, text: &str) -> std::io::Result<()> {
        // Raw bytes, so the shown text is exactly the bundle's (no formatting in between).
        match stream {
            Stream::Stdout => {
                let mut out = std::io::stdout().lock();
                out.write_all(text.as_bytes()).and_then(|()| out.flush())
            }
            Stream::Stderr => {
                let mut err = std::io::stderr().lock();
                err.write_all(text.as_bytes()).and_then(|()| err.flush())
            }
        }
    }

    async fn confirm(&mut self, text: &str) -> Answer {
        crate::prompt::ask(text).await
    }
}

/// A prompter for the doctor's passive run, which never asks (only the real-tree levels do).
struct NoPrompt;

impl Prompter for NoPrompt {
    async fn ask(&mut self, _text: &str) -> Answer {
        Answer::No
    }
}

/// Handle `support bundle` (module docs).
pub(crate) fn run(ctx: &Ctx, command: SupportCommand) -> ExitCode {
    let SupportCommand::Bundle {
        preview,
        out,
        include_identifiers,
    } = command;
    let args = Args {
        preview,
        out,
        include_identifiers,
    };
    crate::setup_cmd::block(ctx, bundle(ctx, &args, &mut Terminal))
}

/// The doctor's static report, run exactly as `heimdall doctor` runs it without flags
/// (`DoctorRequest::passive`: the static level, local queries on, nothing asked).
async fn doctor_report(ctx: &Ctx) -> Option<DoctorReport> {
    let mut local =
        crate::doctor_cmd::local_context(ctx, crate::doctor_cmd::open_store_holding_instance_lock)
            .ok()?;
    local.managed =
        crate::doctor_cmd::managed_facts(ctx, crate::doctor_cmd::open_store_holding_instance_lock);
    let request = heimdall_localenv::doctor::DoctorRequest::passive();
    // ⟨M08 W4-RF1, W4U-06⟩ No runtime contact (ADR-0014 §5.1): what only a running runtime
    // could say (the issuer's status) is recorded as not collected ([`issuer_not_collected`]).
    let outcome = crate::doctor_cmd::doctor_with(
        ctx,
        &local,
        request,
        &mut NoPrompt,
        crate::doctor_cmd::RuntimeContact::Never,
    )
    .await;
    if !outcome.env.code.is_success() {
        return None;
    }
    serde_json::from_value(outcome.env.data).ok()
}

/// Collect, build once, show, and (only on a typed `yes`) write the same bytes.
pub(crate) async fn bundle<I: BundleIo>(ctx: &Ctx, args: &Args, io: &mut I) -> Outcome {
    let paths = match ctx.paths() {
        Ok(p) => p,
        Err(e) => return Outcome::of(output::error_value(*e)),
    };
    // The output names are checked before anything is read: neither may exist.
    let target = if args.preview {
        None
    } else {
        let Some(out) = &args.out else {
            return usage("support bundle needs --out <file>, or --preview to show it only");
        };
        match Target::check(out) {
            Ok(t) => Some(t),
            Err(o) => return o,
        }
    };
    let doctor = io.doctor(ctx).await;
    let input = collect(&paths, doctor.as_ref());
    let options = Options {
        include_identifiers: args.include_identifiers,
    };
    let bundle = match heimdall_support::build(&input, options) {
        Ok(b) => b,
        Err(e) => {
            return Outcome::of(failure(
                ResultCode::InternalError,
                &format!("{e}; nothing was written"),
                None,
            ));
        }
    };
    let preview = bundle.preview();
    // The preview is shown exactly. Every byte of it is printable (the bundle's strings
    // passed their checks, and JSON escapes control characters), so the terminal sanitizer
    // leaves it unchanged; if it would not, nothing is shown or written.
    if output::sanitize_for_terminal(preview) != preview {
        return Outcome::of(failure(
            ResultCode::InternalError,
            "the support bundle could not be shown exactly; nothing was written",
            None,
        ));
    }
    let Some(target) = target else {
        if !ctx.json
            && let Err(e) = io.show(Stream::Stdout, preview)
        {
            return preview_failed(e.kind());
        }
        return summary(
            &bundle,
            args.include_identifiers,
            None,
            ctx.json.then_some(preview),
        );
    };
    if !ctx.interactive() {
        // ⟨M08 W4-RF1, W4U-11⟩ Under `--json` no preview is shown; the refusal says so.
        let shown = !ctx.json && io.show(Stream::Stdout, preview).is_ok();
        return not_confirmed(non_interactive_reason(ctx), shown);
    }
    let shown = io.show(
        if ctx.json {
            Stream::Stderr
        } else {
            Stream::Stdout
        },
        preview,
    );
    // ⟨M08 W4-RF1, W4U-01⟩ The owner confirms only a bundle shown whole: a preview that could
    // not be written refuses before the prompt.
    if let Err(e) = shown {
        return not_shown(e.kind());
    }
    let question = format!(
        "Write exactly these bytes to {} (manifest SHA-256 {}), and the inverse map to {}, \
         beside the bundle; keep both off shared storage (the map stays on this machine and \
         must not be sent)?\n",
        output::quoted_field(&target.out.to_string_lossy()),
        bundle.manifest_sha256(),
        output::quoted_field(&target.inverse.to_string_lossy()),
    );
    let answer = io.confirm(&question).await;
    if answer != Answer::Yes {
        return not_confirmed(answer.reason(), true);
    }
    match target.write(&bundle) {
        Ok(()) => summary(&bundle, args.include_identifiers, Some(&target), None),
        Err(o) => o,
    }
}

/// The success answer: the digest, the size, the withheld count, how identifiers were
/// treated, and either where the files were written or (with `--preview` under `--json`) the
/// preview itself.
fn summary(
    bundle: &Bundle,
    include_identifiers: bool,
    written: Option<&Target>,
    preview: Option<&str>,
) -> Outcome {
    use heimdall_contract::lifecycle::{BundleIdentifiers, SupportBundleResult};
    // ⟨M08 W4-RF1, U6b ruling 3⟩ The data is the declared `support-bundle` type.
    let data = SupportBundleResult {
        written: written.is_some(),
        manifest_sha256: bundle.manifest_sha256().to_owned(),
        bytes: u64::try_from(bundle.bytes().len()).unwrap_or(u64::MAX),
        withheld_total: bundle.withheld_total(),
        identifiers: if include_identifiers {
            BundleIdentifiers::Included
        } else {
            BundleIdentifiers::Pseudonymized
        },
        pseudonyms: u64::try_from(bundle.inverse_map().len()).unwrap_or(u64::MAX),
        out: written.map(|t| t.out.to_string_lossy().into_owned()),
        inverse_map: written.map(|t| t.inverse.to_string_lossy().into_owned()),
        preview: preview.map(str::to_owned),
    };
    let human = match written {
        Some(t) => format!(
            "Wrote the support bundle to {} ({} bytes, manifest SHA-256 {}, as the preview \
             showed).\nThe inverse map is {}, beside the bundle: keep it on this machine, keep \
             both off shared storage, and do not send the map.\n",
            output::quoted_field(&t.out.to_string_lossy()),
            bundle.bytes().len(),
            bundle.manifest_sha256(),
            output::quoted_field(&t.inverse.to_string_lossy()),
        ),
        None => format!(
            "Nothing was written. Manifest SHA-256 {}. To write this bundle, run `heimdall \
             support bundle --out <file>` at a terminal and confirm.\n",
            bundle.manifest_sha256()
        ),
    };
    Outcome::of(Envelope::ok(
        serde_json::to_value(&data).unwrap_or(serde_json::Value::Null),
    ))
    .with_human(human)
}

/// "Not confirmed": nothing was written (exit 3, effect `none`). ⟨M08 W4-RF1, W4U-11⟩ The
/// message says whether the bundle was `shown` (it is not under `--json` without a terminal).
fn not_confirmed(why: &str, shown: bool) -> Outcome {
    let what = if shown {
        "the support bundle was shown and nothing was written"
    } else {
        "nothing was shown or written (`--preview` shows the bundle)"
    };
    let e = heimdall_app::OpError::new(
        ResultCode::InteractionRequired,
        format!(
            "not confirmed ({why}): {what}; to write it, run the command at a terminal and type \
             yes"
        ),
    )
    .with_effect(EffectStatus::None);
    Outcome::of(output::error_value(e.into_envelope()))
}

/// ⟨M08 W4-RF1, W4U-01⟩ The preview could not be shown whole (the error's kind only): the
/// owner is not asked, and nothing is written (exit 3, effect `none`).
fn not_shown(kind: std::io::ErrorKind) -> Outcome {
    let e = heimdall_app::OpError::new(
        ResultCode::InteractionRequired,
        format!(
            "the support bundle could not be shown whole ({kind:?}), so it was not offered for \
             writing: nothing was written"
        ),
    )
    .with_effect(EffectStatus::None);
    Outcome::of(output::error_value(e.into_envelope()))
}

/// ⟨M08 W4-RF1, W4U-01⟩ `--preview` could not show the bundle (the error's kind only).
fn preview_failed(kind: std::io::ErrorKind) -> Outcome {
    let e = heimdall_app::OpError::new(
        ResultCode::InternalError,
        format!("the support bundle preview could not be shown ({kind:?}): nothing was written"),
    )
    .with_effect(EffectStatus::None);
    Outcome::of(output::error_value(e.into_envelope()))
}

/// The two files a confirmed bundle is written to.
#[derive(Debug, Clone)]
pub(crate) struct Target {
    /// The bundle (`--out`).
    pub(crate) out: PathBuf,
    /// The inverse map beside it ([`inverse_map_path`]).
    pub(crate) inverse: PathBuf,
    /// ⟨M08 W4-RF1, W4U-02⟩ The directory both are in, where their temporary files go.
    pub(crate) dir: PathBuf,
}

/// `<out>.inverse-map.json`; `None` when `out` names no file.
pub(crate) fn inverse_map_path(out: &Path) -> Option<PathBuf> {
    let mut name = out.file_name()?.to_os_string();
    name.push(INVERSE_MAP_SUFFIX);
    Some(out.with_file_name(name))
}

impl Target {
    /// Both names are new and their directory exists (checked before anything is read).
    /// ⟨M08 W4-RF1b⟩ An inverse map at its name without its bundle is named in the refusal: a
    /// write that stopped between its two renames (the map is put first) leaves it so.
    fn check(out: &Path) -> Result<Target, Outcome> {
        let Some(inverse) = inverse_map_path(out) else {
            return Err(usage("--out must name a file"));
        };
        // ⟨M08 W4-RF1b⟩ The no-replace rename takes each name as text. ⟨M08 W4-RF3b, item 9⟩ The
        // refusal says so.
        if inverse
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .is_none()
        {
            return Err(usage(
                "--out must name a file whose name is valid UTF-8: the bundle and its inverse map \
                 are put at their names by a rename that takes names as text; nothing was read or \
                 written",
            ));
        }
        if std::fs::symlink_metadata(out).is_ok() {
            return Err(usage(
                "--out, or the inverse map beside it (<file>.inverse-map.json), names an \
                 existing file; the support bundle never replaces one",
            ));
        }
        if std::fs::symlink_metadata(&inverse).is_ok() {
            return Err(usage(&format!(
                "the inverse map {} exists without its bundle: a support bundle write that \
                 stopped between putting the map and then the bundle at their names leaves it so \
                 (a hidden `.heimdall-support-….tmp` file beside it may hold the unfinished \
                 bundle). Remove it, or choose another --out; the support bundle never replaces \
                 a file",
                output::quoted_field(&inverse.to_string_lossy())
            )));
        }
        let dir = match out.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        };
        if !dir.is_dir() {
            return Err(usage("the directory of --out does not exist"));
        }
        Ok(Target {
            out: out.to_path_buf(),
            inverse,
            dir,
        })
    }

    /// ⟨M08 W4-RF1, W4U-02, W4U-04⟩ Write the bundle and its inverse map, owner-only and never
    /// replacing anything, so that a failure leaves nothing at either final name:
    ///
    /// 1. each is written to a new temporary file in the target directory, created
    ///    owner-only ([`heimdall_localenv::sys::create_owner_only_exclusive`]) and fsynced,
    ///    the map first; the map's owner-only permissions are read back from the file
    ///    ([`map_owner_only`]), and a volume where they cannot be confirmed refuses the write
    ///    before the bundle is written;
    /// 2. both are read back, and must be the bytes shown;
    /// 3. ⟨M08 W4-RF1b⟩ each is renamed to its final name without replacing anything
    ///    ([`Temps::rename_noreplace`], `localenv`'s reviewed no-replace rename, which fails on
    ///    an existing name), the map first, then the bundle. A filesystem without that rename
    ///    refuses the write, and the message says to write to a local disk, then copy. A stop
    ///    between the two renames leaves the map without its bundle; a retry to the same `--out`
    ///    is then refused with the map's name ([`Target::check`]);
    /// 4. the directory is fsynced.
    ///
    /// Every failure says what it left (an effect of `none` when nothing is at the final
    /// names: what this call put there is removed again), so a retry to the same `--out`
    /// works. An error names its kind only, never a path.
    fn write(&self, bundle: &Bundle) -> Result<(), Outcome> {
        let refused = |message: String, effect: EffectStatus| {
            let e =
                heimdall_app::OpError::new(ResultCode::InternalError, message).with_effect(effect);
            Outcome::of(output::error_value(e.into_envelope()))
        };
        let nothing = |what: &str, kind: std::io::ErrorKind| {
            refused(
                format!(
                    "the support bundle could not be written ({what}: {kind:?}); nothing was written"
                ),
                EffectStatus::None,
            )
        };
        let map_bytes = bundle.inverse_map().file_bytes();
        let mut temps = Temps::default();
        let map_tmp = temps
            .write(&self.dir, map_bytes, true)
            .map_err(|e| match e {
                TempFailure::NotOwnerOnly => refused(
                    "the inverse map's owner-only permissions could not be confirmed on that \
                     volume (it may keep no per-file permissions, as exFAT and some network \
                     shares do not); nothing was written: write the bundle to a local directory \
                     only you can read, and keep both files off shared storage"
                        .to_owned(),
                    EffectStatus::None,
                ),
                TempFailure::Io(kind) => nothing("the inverse map", kind),
            })?;
        let bundle_tmp = temps
            .write(&self.dir, bundle.bytes(), false)
            .map_err(|e| match e {
                TempFailure::NotOwnerOnly => nothing("the bundle", std::io::ErrorKind::Other),
                TempFailure::Io(kind) => nothing("the bundle", kind),
            })?;
        for (path, bytes) in [(&map_tmp, map_bytes), (&bundle_tmp, bundle.bytes())] {
            let mut back = Vec::new();
            let read = crate::input_file::open_regular(path)
                .and_then(|mut f| f.read_to_end(&mut back).map(drop));
            if read.is_err() || back != bytes {
                return Err(refused(
                    "the support bundle does not read back as the previewed bytes; nothing was \
                     written"
                        .to_owned(),
                    EffectStatus::None,
                ));
            }
        }
        // ⟨M08 W4-RF1b⟩ A filesystem without the no-replace rename: nothing is at either name.
        let unsupported = || {
            refused(
                "the support bundle could not be put at its names: this filesystem has no rename \
                 that never replaces a file, so nothing was written; write the bundle to a local \
                 disk, then copy it"
                    .to_owned(),
                EffectStatus::None,
            )
        };
        if let Err(e) = temps.rename_noreplace(&self.dir, &map_tmp, &self.inverse) {
            return Err(if heimdall_localenv::sys::rename_unsupported(&e) {
                unsupported()
            } else {
                nothing("the inverse map's name", e.kind())
            });
        }
        if let Err(e) = temps.rename_noreplace(&self.dir, &bundle_tmp, &self.out) {
            // The map was put there by this call alone (the rename never replaces a name).
            return Err(if std::fs::remove_file(&self.inverse).is_ok() {
                if heimdall_localenv::sys::rename_unsupported(&e) {
                    unsupported()
                } else {
                    nothing("the bundle's name", e.kind())
                }
            } else {
                refused(
                    format!(
                        "the support bundle could not be written ({:?}), and its inverse map, \
                         already at its name, could not be removed",
                        e.kind()
                    ),
                    EffectStatus::Partial,
                )
            });
        }
        if !temps.remove_all() {
            return Err(refused(
                "the support bundle and its inverse map were written, but a temporary copy \
                 beside them could not be removed (a hidden `.heimdall-support-…` file): \
                 remove it, and keep it off shared storage"
                    .to_owned(),
                EffectStatus::Partial,
            ));
        }
        if let Err(e) = sync_dir(&self.dir) {
            return Err(refused(
                format!(
                    "the support bundle and its inverse map were written, but their directory \
                     could not be synced ({:?}): they may not survive a crash",
                    e.kind()
                ),
                EffectStatus::Unknown,
            ));
        }
        Ok(())
    }
}

/// ⟨M08 W4-RF1, W4U-04⟩ Whether a file just created owner-only is confirmed so, read back from
/// the file ([`heimdall_localenv::sys::owner_only_confirmed`]); an error is not a confirmation.
fn map_owner_only(file: &std::fs::File) -> bool {
    #[cfg(test)]
    if tests::OWNER_ONLY_UNCONFIRMED.with(std::cell::Cell::get) {
        return false;
    }
    heimdall_localenv::sys::owner_only_confirmed(file).unwrap_or(false)
}

/// Why a temporary file was not written.
enum TempFailure {
    /// Its owner-only permissions could not be confirmed (it was removed).
    NotOwnerOnly,
    /// The error's kind (the file, when created, was removed).
    Io(std::io::ErrorKind),
}

/// ⟨M08 W4-RF1, W4U-02⟩ The temporary files of one write, removed when it is dropped unless
/// [`Temps::remove_all`] already did. Each is a new owner-only file in the target directory
/// with a fresh hidden name, so neither the names nor their lengths depend on `--out`.
#[derive(Default)]
struct Temps {
    made: Vec<PathBuf>,
}

impl Temps {
    /// Write `bytes` to a new temporary file in `dir`, fsynced; with `confirm`, its
    /// owner-only permissions are read back first.
    fn write(&mut self, dir: &Path, bytes: &[u8], confirm: bool) -> Result<PathBuf, TempFailure> {
        let mut attempt = 0u64;
        let (path, mut file) = loop {
            let path = dir.join(temp_name(attempt));
            match heimdall_localenv::sys::create_owner_only_exclusive(&path) {
                Ok(file) => break (path, file),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 8 => {
                    attempt += 1;
                }
                Err(e) => return Err(TempFailure::Io(e.kind())),
            }
        };
        self.made.push(path.clone());
        // ⟨M08 W4-RF1, W4U-04⟩ The map's permissions fail closed.
        if confirm && !map_owner_only(&file) {
            return Err(TempFailure::NotOwnerOnly);
        }
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| TempFailure::Io(e.kind()))?;
        Ok(path)
    }

    /// ⟨M08 W4-RF1b, W4U-02⟩ Rename the temporary file `from` to `to`, both in `dir`, never
    /// replacing a name: `localenv`'s reviewed no-replace rename
    /// ([`heimdall_localenv::sys::rename_noreplace`]: Linux `RENAME_NOREPLACE`, macOS
    /// `RENAME_EXCL`, Windows `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING`). An existing
    /// `to` is `AlreadyExists`, and [`heimdall_localenv::sys::rename_unsupported`] says when the
    /// filesystem has no such rename. Once renamed, `from` is no longer a temporary file.
    fn rename_noreplace(&mut self, dir: &Path, from: &Path, to: &Path) -> std::io::Result<()> {
        fn name(p: &Path) -> std::io::Result<&str> {
            p.file_name()
                .and_then(std::ffi::OsStr::to_str)
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))
        }
        let (from_name, to_name) = (name(from)?, name(to)?);
        #[cfg(unix)]
        {
            use std::os::fd::AsFd as _;
            let dir = std::fs::File::open(dir)?;
            heimdall_localenv::sys::rename_noreplace(dir.as_fd(), from_name, dir.as_fd(), to_name)?;
        }
        #[cfg(windows)]
        heimdall_localenv::sys::rename_noreplace(dir, from_name, dir, to_name)?;
        self.made.retain(|p| p != from);
        Ok(())
    }

    /// Remove every temporary file; whether all are gone.
    fn remove_all(&mut self) -> bool {
        let mut gone = true;
        for path in self.made.drain(..) {
            gone &= std::fs::remove_file(&path).is_ok();
        }
        gone
    }
}

impl Drop for Temps {
    fn drop(&mut self) {
        self.remove_all();
    }
}

/// A fresh hidden temporary name: this process's ID, the time and a per-process count,
/// hashed (uniqueness only; the file is created exclusively).
fn temp_name(attempt: u64) -> String {
    use std::hash::{BuildHasher as _, Hasher as _};
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    h.write_u64(COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    h.write_u64(attempt);
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    format!(".heimdall-support-{:016x}.tmp", h.finish())
}

/// Fsync a directory, so the names just made in it survive a crash (Unix; a Windows
/// directory has no such call, its metadata is journaled).
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

// --- collection -------------------------------------------------------------------------------

/// Everything the bundle holds, read now (module docs). `doctor` is the doctor's report, when
/// it could run.
pub(crate) fn collect(paths: &Paths, doctor: Option<&DoctorReport>) -> BundleInput {
    let store = read_store(&paths.state_dir);
    let ssh = doctor.and_then(selected_ssh);
    let mut projections = Vec::new();
    let mut capabilities = capability_rows();
    capabilities.push(issuer_not_collected());
    let findings = match doctor {
        Some(report) => {
            if let Some(p) = &report.projection {
                projections.push(observation_row(
                    "managed_projection",
                    &PROJECTION_OBSERVATION,
                    p,
                    "state",
                ));
            }
            if let Some(git) = &report.git {
                projections.push(observation_row(
                    "git_ssh_selection",
                    &GIT_OBSERVATION,
                    git,
                    "selection.classification",
                ));
            }
            capabilities.extend(report.providers.iter().map(provider_row));
            report.findings.iter().map(doctor_finding).collect()
        }
        None => vec![heimdall_support::Finding {
            code: code(DOCTOR_UNAVAILABLE),
            severity: Some(code("warning")),
            fields: Vec::new(),
        }],
    };
    projections.extend(store.resources);
    BundleInput {
        build: build_info(),
        platform: platform_info(ssh.as_ref()),
        doctor: findings,
        capabilities,
        claims: claim_rows(ssh.as_ref()),
        setup: store.setup,
        projections,
        config: config_settings(paths),
        store: store.input,
        log: log_records(&paths.log_dir),
    }
}

/// The bundle's own finding code for a doctor that could not run.
const DOCTOR_UNAVAILABLE: &str = "doctor_unavailable";

/// ⟨M08 W4-RF1, W4U-06⟩ The issuer's row: its status comes only from a running runtime, which
/// the bundle never contacts, so it is not collected (`capabilities.json`).
fn issuer_not_collected() -> StatusRow {
    StatusRow {
        key: code("issuer_status"),
        state: code("not_collected"),
        fields: vec![Field::new(
            "reason",
            Value::Code(code("runtime_not_contacted")),
        )],
    }
}

/// The selected `ssh` client: what the bundle exports of it, and the version the claim table
/// is judged against (read here, never written).
#[derive(Debug, Clone)]
struct SelectedSsh {
    /// `openssh` when the reported version has OpenSSH's form, else `unknown`.
    implementation: &'static str,
    /// The exported version: [`CLIENT_OBSERVATION`]'s `version` as its declaration exports it,
    /// or an empty version (withheld as malformed) when it does not have OpenSSH's form.
    exported: Version,
    /// The version part (`9.9p1`) for the claim table's client range.
    for_claims: Option<String>,
}

/// The doctor's selected `ssh` (consumer `ssh`, `selected`), mapped through
/// [`CLIENT_OBSERVATION`]'s declaration: only its version is exported.
fn selected_ssh(report: &DoctorReport) -> Option<SelectedSsh> {
    let client = report.clients.iter().find(|c| {
        c.selected && matches!(c.consumer, heimdall_contract::request::ConsumerKind::Ssh)
    })?;
    let mut fields = Vec::new();
    walk(&CLIENT_OBSERVATION, &to_json(client), &mut fields);
    let exported = fields.into_iter().find_map(|f| match f.value {
        Value::Safe(Safe::Version(v)) if f.name == "version" => Some(v),
        _ => None,
    });
    let for_claims = client
        .version
        .as_deref()
        .and_then(|v| v.strip_prefix(OPENSSH_PREFIX))
        .map(str::to_owned);
    Some(SelectedSsh {
        implementation: if exported.is_some() {
            "openssh"
        } else {
            UNKNOWN
        },
        exported: exported.unwrap_or_else(|| Version::new("")),
        for_claims,
    })
}

/// The prefix of the doctor's client version (`OpenSSH_9.9p1`).
const OPENSSH_PREFIX: &str = "OpenSSH_";

fn build_info() -> BuildInfo {
    let mut features = Vec::new();
    for (enabled, feature) in [
        (cfg!(feature = "iroh"), "iroh"),
        (cfg!(feature = "test-config"), "test-config"),
    ] {
        if enabled && let Some(f) = FEATURES.lookup(feature) {
            features.push(code(f));
        }
    }
    BuildInfo {
        version: Version::new(env!("CARGO_PKG_VERSION")),
        // Not recorded in the build until H7 (U3).
        commit: None,
        target: code(TARGETS.lookup(TARGET).unwrap_or(UNKNOWN)),
        profile: Some(code(if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        })),
        features,
    }
}

/// The code of a value no enumeration lists, where a slot needs one.
const UNKNOWN: &str = "unknown";

/// This build's target triple, from its compile-time configuration (an entry of [`TARGETS`]).
const TARGET: &str = target_triple();

const fn target_triple() -> &'static str {
    if cfg!(all(target_arch = "aarch64", target_os = "macos")) {
        "aarch64-apple-darwin"
    } else if cfg!(all(target_arch = "x86_64", target_os = "macos")) {
        "x86_64-apple-darwin"
    } else if cfg!(all(
        target_arch = "x86_64",
        target_os = "linux",
        target_env = "gnu"
    )) {
        "x86_64-unknown-linux-gnu"
    } else if cfg!(all(
        target_arch = "aarch64",
        target_os = "linux",
        target_env = "gnu"
    )) {
        "aarch64-unknown-linux-gnu"
    } else if cfg!(all(
        target_arch = "x86_64",
        target_os = "linux",
        target_env = "musl"
    )) {
        "x86_64-unknown-linux-musl"
    } else if cfg!(all(
        target_arch = "aarch64",
        target_os = "linux",
        target_env = "musl"
    )) {
        "aarch64-unknown-linux-musl"
    } else if cfg!(all(target_arch = "x86_64", target_os = "windows")) {
        "x86_64-pc-windows-msvc"
    } else if cfg!(all(target_arch = "aarch64", target_os = "windows")) {
        "aarch64-pc-windows-msvc"
    } else {
        UNKNOWN
    }
}

fn platform_info(ssh: Option<&SelectedSsh>) -> PlatformInfo {
    PlatformInfo {
        os: code(
            OPERATING_SYSTEMS
                .lookup(heimdall_localenv::sys::claim_platform_os())
                .unwrap_or(UNKNOWN),
        ),
        os_version: heimdall_localenv::sys::os_release()
            .as_deref()
            .and_then(release_numbers)
            .map(Version::new),
        arch: code(
            ARCHITECTURES
                .lookup(std::env::consts::ARCH)
                .unwrap_or(UNKNOWN),
        ),
        ssh_client: ssh.map(|s| SshClient {
            implementation: code(
                SSH_IMPLEMENTATIONS
                    .lookup(s.implementation)
                    .unwrap_or(UNKNOWN),
            ),
            // A version that is not OpenSSH's form is withheld (and counted), never written.
            version: Some(s.exported.clone()),
        }),
    }
}

/// The numbers of an OS release, and nothing after them: the macOS `ProductVersion` and the
/// Windows `major.minor.build.UBR` whole, a Linux kernel release up to its ABI number
/// (`6.8.0-147-generic` is `6.8.0-147`). A kernel's flavour is a word its builder chose, so it is
/// not exported (the claim table is judged on the whole release, which is not written).
fn release_numbers(release: &str) -> Option<String> {
    let numbers = release
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .map_or(release, |end| &release[..end]);
    if numbers.is_empty() || !numbers.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let abi: String = release[numbers.len()..]
        .strip_prefix('-')
        .map(|rest| rest.chars().take_while(char::is_ascii_digit).collect())
        .unwrap_or_default();
    Some(if abi.is_empty() {
        numbers.to_owned()
    } else {
        format!("{numbers}-{abi}")
    })
}

/// One doctor finding, through [`FINDING`]'s declaration. Its code and severity fill the
/// record's slots; a code no enumeration lists is written as `unlisted`, and the value is
/// withheld as free text (`fields.code`).
fn doctor_finding(f: &DoctorFinding) -> heimdall_support::Finding {
    let mut fields = Vec::new();
    walk(&FINDING, &to_json(f), &mut fields);
    let code_slot = take_code(&mut fields, "code").unwrap_or_else(|| code(UNLISTED));
    let severity = take_code(&mut fields, "severity");
    heimdall_support::Finding {
        code: code_slot,
        severity,
        fields,
    }
}

/// The slot code of a record whose code no enumeration lists.
const UNLISTED: &str = "unlisted";

/// A status row from one of the doctor's observations: `key` (a literal of this module), its
/// state taken from the field `state_field` of the walk.
fn observation_row<T: serde::Serialize>(
    key: &'static str,
    decl: &'static ViewDecl,
    value: &T,
    state_field: &'static str,
) -> StatusRow {
    let mut fields = Vec::new();
    walk(decl, &to_json(value), &mut fields);
    let state = take_code(&mut fields, state_field).unwrap_or_else(|| code(UNLISTED));
    StatusRow {
        key: code(key),
        state,
        fields,
    }
}

/// A provider's status as a capability row: `provider.<kind>`, its availability.
fn provider_row(p: &ProviderStatus) -> StatusRow {
    let json = to_json(p);
    let mut fields = Vec::new();
    walk(&PROVIDER_STATUS, &json, &mut fields);
    // The kind is the row's key: [`PROVIDER_KEYS`]' entry for the kind's code.
    let _ = take_code(&mut fields, "provider");
    let key = keyed(
        PROVIDER_KEYS,
        json.get("provider").and_then(serde_json::Value::as_str),
    )
    .unwrap_or("provider.unlisted");
    let state = take_code(&mut fields, "availability").unwrap_or_else(|| code(UNLISTED));
    StatusRow {
        key: code(key),
        state,
        fields,
    }
}

/// The provider kinds and their capability keys.
static PROVIDER_KEYS: &[(&str, &str)] = &[
    ("native_agent", "provider.native_agent"),
    ("onepassword", "provider.onepassword"),
    ("unknown", "provider.unknown"),
];

/// Every capability this build's contract defines, with its code-shaped key and its state:
/// `offered` (this build's base offer), `conditional` (offered where the runtime serves it: a
/// runner, the routes and transport, the request epoch) or `declared` (declared, not offered).
fn capability_rows() -> Vec<StatusRow> {
    use heimdall_contract::ipc::capability;
    let offered = heimdall_ipc::session::server_capabilities();
    let mut rows = Vec::new();
    for (name, key) in CAPABILITY_KEYS {
        let state = if offered.contains(*name) {
            "offered"
        } else if capability::ALL.contains(name) {
            "conditional"
        } else if capability::REVISION_7_DECLARED.contains(name) {
            "declared"
        } else {
            continue;
        };
        rows.push(StatusRow {
            key: code(key),
            state: code(state),
            fields: Vec::new(),
        });
    }
    rows
}

/// The contract's capability names and their code-shaped keys (`/` is never in a code).
static CAPABILITY_KEYS: &[(&str, &str)] = {
    use heimdall_contract::ipc::capability as c;
    &[
        (c::OPERATIONS_V1, "capability.operations.v1"),
        (c::EVENTS_V1, "capability.events.v1"),
        (c::OWNER_POLICY_V1, "capability.owner-policy.v1"),
        (c::SCHEMA_DISCOVERY_V1, "capability.schema-discovery.v1"),
        (c::SERVICE_CONTROL_V1, "capability.service-control.v1"),
        (c::SETUP_V1, "capability.setup.v1"),
        (c::ISSUER_V1, "capability.issuer.v1"),
        (c::ENROLLMENT_V1, "capability.enrollment.v1"),
        (
            c::MANAGED_CREDENTIALS_V1,
            "capability.managed-credentials.v1",
        ),
        (c::CONNECTIONS_V1, "capability.connections.v1"),
        (c::ENVIRONMENTS_V1, "capability.environments.v1"),
        (c::TRUSTED_WORK_V1, "capability.trusted-work.v1"),
        (c::REMOTE_CONTROL_V1, "capability.remote-control.v1"),
        (c::RUNNER_V1, "capability.runner.v1"),
        (c::ROUTES_V1, "capability.routes.v1"),
        (c::TRANSPORT_IROH_V1, "capability.transport-iroh.v1"),
        (c::REQUEST_EPOCH_V1, "capability.request-epoch.v1"),
        (c::PAGES_V1, "capability.pages.v1"),
    ]
};

/// The claim table judged on this host (`heimdall_domain::claims`): one row per claimed field,
/// its state the value an applicable entry gives it, else `unknown` (`not_verified` for a
/// custody field). Field and value are the table's own `&'static str`s.
fn claim_rows(ssh: Option<&SelectedSsh>) -> Vec<StatusRow> {
    use heimdall_domain::claims;
    let host = claims::HostFacts {
        platform: claims::Platform {
            os: heimdall_localenv::sys::claim_platform_os(),
            arch: std::env::consts::ARCH,
        },
        os_release: heimdall_localenv::sys::os_release(),
        client_version: ssh.and_then(|s| s.for_claims.clone()),
        signer_build: claims::SIGNER_BUILD.to_owned(),
    };
    let applicable = claims::applicable(claims::CLAIMS, &host);
    let mut fields: Vec<&'static str> = claims::CUSTODY_FIELDS.to_vec();
    for claim in claims::CLAIMS {
        if !fields.contains(&claim.field) {
            fields.push(claim.field);
        }
    }
    fields
        .into_iter()
        .map(|field| {
            let value = applicable
                .iter()
                .find(|c| c.field == field)
                .map(|c| c.value);
            let state = value.unwrap_or(if claims::CUSTODY_FIELDS.contains(&field) {
                "not_verified"
            } else {
                UNKNOWN
            });
            StatusRow {
                key: code(field),
                state: code(state),
                fields: Vec::new(),
            }
        })
        .collect()
}

/// `config.toml`, through the runtime's parser (`service_cmd::load_config`): whether it was
/// absent, valid or refused (with the refusal's category), and then the values of the
/// non-identifying settings, typed ([`CONFIG`] and its parts declare each).
fn config_settings(paths: &Paths) -> Vec<Setting> {
    let present = std::fs::symlink_metadata(paths.config_dir.join("config.toml")).is_ok();
    let loaded = crate::service_cmd::load_config(paths);
    let file = match (&loaded, present) {
        (Ok(_), false) => "absent",
        (Ok(_), true) => "ok",
        (Err(_), _) => "invalid",
    };
    let mut out = vec![Setting {
        key: code("config.file"),
        value: Value::Code(code(file)),
    }];
    match &loaded {
        Ok(config) => out.extend(config_values(config)),
        Err(e) => out.push(Setting {
            key: code("config.error"),
            value: Value::Code(code(config_error(e))),
        }),
    }
    out
}

/// The category of a refused `config.toml` (the variant, never its text).
fn config_error(e: &ConfigError) -> &'static str {
    match e {
        ConfigError::Parse(_) => "parse",
        ConfigError::RetiredStrictDisconnect => "retired_key",
        ConfigError::UnsupportedVersion(_) => "unsupported_version",
        ConfigError::Duration { .. } => "invalid_duration",
        ConfigError::OutOfRange { .. } => "out_of_range",
        ConfigError::ForbiddenKey(_) => "forbidden_key",
        ConfigError::NoHome => "no_home",
        ConfigError::Io(_) => "unreadable",
    }
}

/// The settings of a valid configuration, field by field as [`CONFIG`], [`SESSION_CONFIG`],
/// [`RETENTION_CONFIG`] and [`SETUP_CONFIG`] declare them. The durations are the runtime's own
/// parse of each value (`Config::max_window`, …), never the text; the free-form `[x]` table
/// contributes its number of entries only.
fn config_values(config: &Config) -> Vec<Setting> {
    let Config {
        schema_version,
        session,
        retention,
        setup,
        x,
    } = config;
    let SessionConfig {
        max_window: _,
        lock_behavior,
    } = session;
    let RetentionConfig {
        operations: _,
        events: _,
    } = retention;
    let SetupConfig {
        declaration_validity_days,
    } = setup;
    let duration = |d: Result<std::time::Duration, ConfigError>| match d {
        Ok(d) => Value::Safe(Safe::Duration(d)),
        Err(_) => Value::Text(FreeText::new("")),
    };
    vec![
        setting(
            &CONFIG,
            "schema_version",
            Value::Safe(Safe::Count(u64::from(*schema_version))),
        ),
        setting(&SESSION_CONFIG, "max_window", duration(config.max_window())),
        setting(
            &SESSION_CONFIG,
            "lock_behavior",
            enumerated(&LOCK_BEHAVIORS, &to_json(lock_behavior)),
        ),
        setting(
            &RETENTION_CONFIG,
            "operations",
            duration(config.retention_operations()),
        ),
        setting(
            &RETENTION_CONFIG,
            "events",
            duration(config.retention_events()),
        ),
        setting(
            &SETUP_CONFIG,
            "declaration_validity_days",
            Value::Safe(Safe::Count(u64::from(*declaration_validity_days))),
        ),
        setting(
            &CONFIG,
            "x",
            Value::Safe(Safe::Count(x.as_ref().map_or(0, |m| m.len() as u64))),
        ),
    ]
}

/// A setting named as `decl` declares `field` (a field it does not declare is free text).
/// ⟨M08 W4-RF1, W4U-10⟩ Its value is exported only as the type the declaration names; a
/// value of another type is withheld as free text.
fn setting(decl: &'static ViewDecl, field: &str, value: Value) -> Setting {
    match declared(decl, field) {
        Some(d) if exports_as(d.export, &value) => Setting {
            key: code(d.name),
            value,
        },
        Some(d) => Setting {
            key: code(d.name),
            value: Value::Text(FreeText::new("")),
        },
        None => Setting {
            key: code(UNDECLARED),
            value: Value::Text(FreeText::new("")),
        },
    }
}

/// ⟨M08 W4-RF1, W4U-10⟩ Whether `value` is of the type `export` declares.
fn exports_as(export: Export, value: &Value) -> bool {
    matches!(
        (export, value),
        (Export::Count | Export::Length, Value::Safe(Safe::Count(_)))
            | (Export::Duration, Value::Safe(Safe::Duration(_)))
            | (Export::Bool, Value::Safe(Safe::Bool(_)))
            | (Export::Timestamp, Value::Safe(Safe::Timestamp(_)))
            | (Export::Code(_), Value::Code(_))
    )
}

/// `decl`'s declaration of `field`.
fn declared(decl: &'static ViewDecl, field: &str) -> Option<&'static FieldDecl> {
    decl.fields.iter().find(|d| d.field == field)
}

// --- the store, read through SQLite, read-only, as a family --------------------------------

/// What the store contributes: its section, the setup rows (the projection record) and the
/// projection resources.
#[derive(Debug)]
pub(crate) struct StoreRead {
    /// `store.json` and `operations.json`.
    pub(crate) input: StoreInput,
    /// One row per projection item of the record.
    pub(crate) setup: Vec<StatusRow>,
    /// One row per projection resource.
    pub(crate) resources: Vec<StatusRow>,
}

impl StoreRead {
    fn unreadable(integrity: &'static str) -> StoreRead {
        StoreRead {
            input: StoreInput::Unreadable {
                integrity: code(integrity),
            },
            setup: Vec::new(),
            resources: Vec::new(),
        }
    }
}

/// The store of `state_dir`, read-only (module docs). A store that cannot be located, opened
/// or read contributes its integrity code only.
pub(crate) fn read_store(state_dir: &Path) -> StoreRead {
    if !state_dir.is_dir() {
        return StoreRead::unreadable("absent");
    }
    let located = match heimdall_store::layout::locate(state_dir) {
        Ok(l) => l,
        Err(e) => return StoreRead::unreadable(integrity_of(&e)),
    };
    let db = located.db();
    match std::fs::symlink_metadata(db) {
        Ok(m) if m.is_file() => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return StoreRead::unreadable("absent");
        }
        _ => return StoreRead::unreadable("unopenable"),
    }
    // Without a write-ahead log the database file is the whole family (an immutable open);
    // ⟨M08 W4-RF1, W4U-07⟩ no runtime can start under the read when no runtime held the
    // instance lock (the read holds it), and in a home where none ever started a log that
    // appears meanwhile makes the read run again through it.
    let wal_before = wal_present(db);
    let read = match read_family(state_dir, db) {
        Ok(r) => r,
        Err(e) => return StoreRead::unreadable(integrity_of(&e)),
    };
    if !wal_before && wal_present(db) {
        return read_family(state_dir, db)
            .unwrap_or_else(|e| StoreRead::unreadable(integrity_of(&e)));
    }
    read
}

/// ⟨M08 W4-RF1, W4U-08⟩ How many settled operations the bundle lists (ADR-0014 §5.1, the
/// last operations): the newest, after the open and unresolved ones.
const SETTLED_OPERATIONS: u32 = 20;

/// Whether `<db>-wal` exists.
fn wal_present(db: &Path) -> bool {
    let mut wal = db.as_os_str().to_owned();
    wal.push("-wal");
    std::fs::symlink_metadata(PathBuf::from(wal)).is_ok()
}

/// One read of the family, then every read in one transaction. ⟨M08 W4-RF1, W4U-07⟩ Opened as
/// every diagnostic read is ([`crate::doctor_cmd::open_db_holding_instance_lock`], its
/// integrity check included): quiescent under the instance lock, held for the read, when no
/// runtime holds the lock; the normal read-only family read when one does. ⟨M08 W4-RF1b⟩ The
/// store, and with it the lock, is dropped when this returns: never held across the prompt.
fn read_family(state_dir: &Path, db: &Path) -> Result<StoreRead, StoreError> {
    let store = crate::doctor_cmd::open_db_holding_instance_lock(state_dir, db)?;
    let read = store.transaction(|tx| {
        let counts = tx.table_counts()?;
        let by_state = tx.operation_counts()?;
        let mut operations = tx.open_operations()?;
        operations.extend(tx.unresolved_operations()?);
        // ⟨M08 W4-RF1, W4U-08⟩ Then the last settled ones, newest first.
        operations.extend(tx.recent_settled_operations(SETTLED_OPERATIONS)?);
        let (record, resources) = match tx.self_environment()? {
            Some(environment) => (
                tx.projection_record(&environment)?,
                tx.projection_resources(&environment)?,
            ),
            None => (None, Vec::new()),
        };
        Ok((counts, by_state, operations, record, resources))
    })?;
    let (counts, by_state, operations, record, resources) = read;
    let mut rows = table_rows(&counts);
    // [`OPERATION_COUNT`]: the state selects its table ([`OPERATION_STATE_TABLES`]), the
    // count is a count.
    for (state, count) in by_state {
        let view = to_json(&OperationCountView { state, count });
        let table = keyed(
            OPERATION_STATE_TABLES,
            view.get("state").and_then(serde_json::Value::as_str),
        )
        .unwrap_or("operations.unlisted");
        // ⟨M08 W4-RF1, W4U-10⟩ The count as [`OPERATION_COUNT`] declares it (absent, withheld).
        let mut fields = Vec::new();
        walk(&OPERATION_COUNT, &view, &mut fields);
        let count = fields
            .into_iter()
            .find(|f| f.name == "count")
            .map_or_else(|| Value::Text(FreeText::new("")), |f| f.value);
        rows.push(RowCount {
            table: code(table),
            count,
        });
    }
    let operations = operations.iter().filter_map(operation).collect();
    let setup = record
        .and_then(|r| serde_json::from_value::<ProjectionRecordView>(to_json(&r)).ok())
        .map(|r| setup_rows(&r))
        .unwrap_or_default();
    let resources = resources
        .iter()
        .filter_map(|r| serde_json::from_value::<ProjectionResourceView>(to_json(r)).ok())
        .map(|r| resource_row(&r))
        .collect();
    Ok(StoreRead {
        input: StoreInput::Readable(StoreContents {
            schema_version: u64::from(heimdall_store::SCHEMA_VERSION),
            integrity: code("ok"),
            rows,
            operations,
        }),
        setup,
        resources,
    })
}

/// The integrity code of a store that would not open or be located.
fn integrity_of(e: &StoreError) -> &'static str {
    match e {
        StoreError::Corrupt(_) | StoreError::Json(_) => "corrupt",
        StoreError::NewerSchema { .. } => "newer_than_build",
        StoreError::OlderSchema { .. } => "older_than_build",
        StoreError::AdoptionFenced => "adoption_fenced",
        StoreError::Layout(_) => "layout_unreadable",
        _ => "unopenable",
    }
}

/// The row counts of [`TableCounts`], every field named (a new count fails the build here).
fn table_rows(counts: &TableCounts) -> Vec<RowCount> {
    let TableCounts {
        operations,
        grants,
        decisions,
        identities,
        destinations,
        profiles,
        events,
        idempotency,
    } = *counts;
    [
        ("operations", operations),
        ("grants", grants),
        ("decisions", decisions),
        ("identities", identities),
        ("destinations", destinations),
        ("profiles", profiles),
        ("events", events),
        ("idempotency", idempotency),
    ]
    .into_iter()
    .map(|(field, count)| count_row(&TABLE_COUNTS, field, count))
    .collect()
}

/// ⟨M08 W4-RF1, W4U-10⟩ One row count of `field` as `decl` declares it: written as a count only
/// when the declaration types the field as one; a count it does not declare is withheld.
fn count_row(decl: &'static ViewDecl, field: &str, n: u64) -> RowCount {
    match declared(decl, field) {
        Some(d) if matches!(d.export, Export::Count) => RowCount {
            table: code(d.name),
            count: Value::Safe(Safe::Count(n)),
        },
        Some(d) => RowCount {
            table: code(d.name),
            count: Value::Text(FreeText::new("")),
        },
        None => RowCount {
            table: code(UNDECLARED),
            count: Value::Text(FreeText::new("")),
        },
    }
}

/// The operation-count tables, one per state.
static OPERATION_STATE_TABLES: &[(&str, &str)] = &[
    ("queued", "operations.queued"),
    ("running", "operations.running"),
    ("awaiting_approval", "operations.awaiting_approval"),
    ("succeeded", "operations.succeeded"),
    ("failed", "operations.failed"),
    ("cancelled", "operations.cancelled"),
    ("outcome_unknown", "operations.outcome_unknown"),
];

/// One stored operation as the frozen [`OperationView`] shows it (the fields `observe` and
/// `inspect operations` build from the record), mapped through [`OPERATION`]; `None` for a
/// record that does not read as the view.
fn operation(op: &heimdall_domain::operation::OperationRecord) -> Option<Operation> {
    let view: OperationView = serde_json::from_value(serde_json::json!({
        "operation_id": op.id,
        "kind": op.kind,
        "state": op.state,
        "code": op.code,
        "effect_status": op.effect_status,
        "created_at": op.created_at,
        "updated_at": op.updated_at,
        "cancellation": op.cancellation,
        "result": op.result,
    }))
    .ok()?;
    let mut fields = Vec::new();
    walk(&OPERATION, &to_json(&view), &mut fields);
    let kind = take_code(&mut fields, "kind").unwrap_or_else(|| code(UNLISTED));
    let state = take_code(&mut fields, "state").unwrap_or_else(|| code(UNLISTED));
    let effect = take_code(&mut fields, "effect_status");
    let created = take_time(&mut fields, "created_at");
    let updated = take_time(&mut fields, "updated_at");
    Some(Operation {
        kind,
        state,
        effect,
        created,
        updated,
        fields,
    })
}

/// One setup row per projection item the record declares: `committed` with the item's typed
/// fields, or `not_committed`.
fn setup_rows(record: &ProjectionRecordView) -> Vec<StatusRow> {
    let json = to_json(record);
    let Some(FieldDecl {
        export: Export::View(items_decl),
        ..
    }) = declared(&PROJECTION_RECORD, "items")
    else {
        return Vec::new();
    };
    let items = json.get("items");
    items_decl
        .fields
        .iter()
        .map(|item| {
            let value = items.and_then(|i| i.get(item.field));
            let mut fields = Vec::new();
            let state = match (value, item.export) {
                (Some(v), Export::View(decl)) if !v.is_null() => {
                    walk(decl, v, &mut fields);
                    "committed"
                }
                _ => "not_committed",
            };
            StatusRow {
                key: code(item.name),
                state: code(state),
                fields,
            }
        })
        .collect()
}

/// One projection resource as a row: its kind, its observed state, its typed fields.
fn resource_row(resource: &ProjectionResourceView) -> StatusRow {
    let mut fields = Vec::new();
    walk(&PROJECTION_RESOURCE, &to_json(resource), &mut fields);
    let key = take_code(&mut fields, "kind").unwrap_or_else(|| code(UNLISTED));
    let state = take_code(&mut fields, "observed").unwrap_or_else(|| code(UNLISTED));
    StatusRow { key, state, fields }
}

// --- the log ------------------------------------------------------------------------------------

/// The log files, oldest first.
const LOG_FILES: [&str; 2] = ["heimdall.log.1", heimdall_runtime::telemetry::LOG_FILE];

/// The most read of one log file: its rotation bound and a margin (a larger file is read up to
/// this, and the rest is not).
const LOG_READ_MAX_BYTES: u64 = heimdall_runtime::telemetry::LOG_FILE_MAX_BYTES + 64 * 1024;

/// One record per log line: its level (a code of [`LOG_LEVELS`]) and its time, and the line
/// itself only as "withheld". A line without a time and a level (a continuation) is
/// `unparsed`, at the time of the line before it, or the file's.
fn log_records(log_dir: &Path) -> Vec<LogRecord> {
    let mut out = Vec::new();
    for name in LOG_FILES {
        let path = log_dir.join(name);
        let Ok(file) = crate::input_file::open_regular(&path) else {
            continue;
        };
        let modified = file
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| Timestamp::try_from(t).ok())
            .unwrap_or(Timestamp::UNIX_EPOCH);
        let mut bytes = Vec::new();
        if file
            .take(LOG_READ_MAX_BYTES)
            .read_to_end(&mut bytes)
            .is_err()
        {
            continue;
        }
        let mut last = modified;
        for line in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            let (level, at) = log_head(line);
            let at = at.unwrap_or(last);
            last = at;
            out.push(LogRecord {
                code: code(level.unwrap_or("unparsed")),
                at,
                line: Some(FreeText::new("")),
            });
        }
    }
    out
}

/// A log line's level (an entry of [`LOG_LEVELS`]) and time, from its first two words
/// (`2026-11-27T10:00:00.123456Z  WARN heimdall_runtime::…: …`).
fn log_head(line: &[u8]) -> (Option<&'static str>, Option<Timestamp>) {
    let head = String::from_utf8_lossy(&line[..line.len().min(96)]);
    let mut words = head.split_whitespace();
    let at = words.next().and_then(|w| w.parse::<Timestamp>().ok());
    let level = words.next().and_then(|w| LOG_LEVELS.lookup(w));
    match (level, at) {
        (Some(level), Some(at)) => (Some(level), Some(at)),
        _ => (None, None),
    }
}

// --- the declared export types --------------------------------------------------------------

/// The only place this module makes a code: `code` is a `&'static str` of this binary, an
/// entry of an [`Enumeration`] or a literal here, never a string read from data.
fn code(code: &'static str) -> heimdall_support::Code {
    heimdall_support::Code::new(code)
}

/// An enumeration: the values a code may take, as this binary's own `&'static str`s. A value
/// read from data selects one by equality ([`Enumeration::lookup`]); the entry, not the value,
/// is what is written.
pub(crate) struct Enumeration {
    /// Its name (in the mapping table and the tests).
    pub(crate) name: &'static str,
    values: fn() -> &'static [&'static str],
}

impl Enumeration {
    /// Every value.
    pub(crate) fn values(&self) -> &'static [&'static str] {
        (self.values)()
    }

    /// The entry equal to `value`, if any.
    pub(crate) fn lookup(&self, value: &str) -> Option<&'static str> {
        self.values().iter().copied().find(|v| *v == value)
    }
}

/// How the bundle exports one field of a frozen view: its **declared export type**.
#[derive(Clone, Copy)]
pub(crate) enum Export {
    /// An enumerated code: the field's value must equal an entry, and the entry is written;
    /// any other value is free text.
    Code(&'static Enumeration),
    /// A count (an unsigned integer).
    Count,
    /// A boolean.
    Bool,
    /// A timestamp.
    Timestamp,
    /// A duration, written as whole milliseconds: only `config.toml`'s, which
    /// [`config_values`] takes from the runtime's own parse (a walk withholds it).
    Duration,
    /// The OpenSSH client's reported version (`OpenSSH_<version>`): the version part, as a
    /// version (its shape is checked when the bundle is built).
    OpensshVersion,
    /// A public identifier of this kind (pseudonymized; written as itself with identifier
    /// inclusion only for a kind of `IdentKind::INCLUDABLE`).
    Ident(IdentKind),
    /// A resource reference's ID: an identifier whose kind is the one [`SUBJECT_ID_KINDS`]
    /// gives the reference's `kind`, a label for every other kind.
    SubjectId,
    /// The number of entries of a list or a table; the entries are not collected.
    Length,
    /// A nested view, mapped by its own declaration.
    View(&'static ViewDecl),
    /// A tagged object (`{"kind": …}`): its tag, as a code; nothing else of it.
    Tag(&'static Enumeration),
    /// Free text: never written; counted as withheld.
    Text,
    /// A secret: never written; counted as withheld. (No field of a view the bundle reads is
    /// a secret today: none carries one.)
    #[cfg_attr(not(test), allow(dead_code))]
    Secret,
    /// Not collected: the bundle neither writes nor notes it (ADR-0014 §5.1 "Never collected",
    /// or a value only read to select a record).
    Omitted,
}

impl std::fmt::Debug for Export {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Export::Code(e) => write!(f, "code ({})", e.name),
            Export::Count => f.write_str("count"),
            Export::Bool => f.write_str("boolean"),
            Export::Timestamp => f.write_str("timestamp"),
            Export::Duration => f.write_str("duration (milliseconds)"),
            Export::OpensshVersion => f.write_str("version (after OpenSSH_)"),
            Export::Ident(k) => write!(f, "identifier ({})", k.prefix()),
            Export::SubjectId => f.write_str("identifier (kind by subject kind; else label)"),
            Export::Length => f.write_str("count of entries"),
            Export::View(d) => write!(f, "view {}", d.view),
            Export::Tag(e) => write!(f, "code of the tag ({})", e.name),
            Export::Text => f.write_str("free text (withheld)"),
            Export::Secret => f.write_str("secret (withheld)"),
            Export::Omitted => f.write_str("not collected"),
        }
    }
}

/// One field of a view and how it is exported.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FieldDecl {
    /// The view's field, as it is on the wire.
    pub(crate) field: &'static str,
    /// The bundle's field name (code-shaped, at most 40 bytes).
    pub(crate) name: &'static str,
    /// Its declared export type.
    pub(crate) export: Export,
}

/// Where a view's published schema is (read by the tests only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum SchemaRef {
    /// A public or declared contract schema (`schema show <name>`): the view is the document
    /// itself or one of its `$defs`.
    Contract(&'static str),
    /// `config.toml`'s schema (`schemas/configuration/config.schema.json`).
    Configuration,
    /// None: a store type, checked by its exhaustive pattern only.
    None,
}

/// A view's declaration: every field, each with its export type.
#[derive(Debug)]
pub(crate) struct ViewDecl {
    /// The view's type name (its schema's title or `$defs` key).
    pub(crate) view: &'static str,
    /// Where its schema is.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) schema: SchemaRef,
    /// Its fields.
    pub(crate) fields: &'static [FieldDecl],
}

const fn f(field: &'static str, name: &'static str, export: Export) -> FieldDecl {
    FieldDecl {
        field,
        name,
        export,
    }
}

/// The name under which every field a declaration does not name is withheld.
const UNDECLARED: &str = "undeclared";

/// Map one record of a frozen view (its serde form) by `decl`. Every field of the record is
/// looked up in the declaration and exported as declared; **a field the declaration does not
/// name is free text**, withheld and counted once under [`UNDECLARED`].
pub(crate) fn walk(decl: &ViewDecl, json: &serde_json::Value, out: &mut Vec<Field>) {
    let Some(map) = json.as_object() else {
        // Not the view's shape: withheld whole, as free text.
        if !out.iter().any(|f| f.name == UNDECLARED) {
            out.push(Field::new(UNDECLARED, Value::Text(FreeText::new(""))));
        }
        return;
    };
    let mut undeclared = false;
    for (key, value) in map {
        let Some(field) = decl.fields.iter().find(|d| d.field == key) else {
            undeclared = true;
            continue;
        };
        if value.is_null() {
            continue;
        }
        match field.export {
            Export::View(nested) => walk(nested, value, out),
            Export::Omitted => {}
            export => {
                if let Some(v) = exported(export, value, map) {
                    out.push(Field::new(field.name, v));
                }
            }
        }
    }
    if undeclared && !out.iter().any(|f| f.name == UNDECLARED) {
        out.push(Field::new(UNDECLARED, Value::Text(FreeText::new(""))));
    }
}

/// One field's value as its declared type exports it (`record` is the object it is in).
fn exported(
    export: Export,
    value: &serde_json::Value,
    record: &serde_json::Map<String, serde_json::Value>,
) -> Option<Value> {
    let text = || Value::Text(FreeText::new(""));
    Some(match export {
        Export::Code(e) => enumerated(e, value),
        Export::Count => value
            .as_u64()
            .map_or_else(text, |n| Value::Safe(Safe::Count(n))),
        Export::Bool => value
            .as_bool()
            .map_or_else(text, |b| Value::Safe(Safe::Bool(b))),
        Export::Timestamp => value
            .as_str()
            .and_then(|s| s.parse::<Timestamp>().ok())
            .map_or_else(text, |t| Value::Safe(Safe::Timestamp(t))),
        Export::OpensshVersion => value
            .as_str()
            .and_then(|s| s.strip_prefix(OPENSSH_PREFIX))
            .map_or_else(text, |v| Value::Safe(Safe::Version(Version::new(v)))),
        Export::Ident(kind) => value
            .as_str()
            .map_or_else(text, |s| Value::Ident(Ident::new(kind, s))),
        Export::SubjectId => {
            let kind = record
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .and_then(|k| SUBJECT_ID_KINDS.iter().find(|(s, _)| *s == k))
                .map_or(IdentKind::Label, |(_, kind)| *kind);
            value
                .as_str()
                .map_or_else(text, |s| Value::Ident(Ident::new(kind, s)))
        }
        Export::Length => match value {
            serde_json::Value::Array(a) => Value::Safe(Safe::Count(a.len() as u64)),
            serde_json::Value::Object(o) => Value::Safe(Safe::Count(o.len() as u64)),
            _ => text(),
        },
        Export::Tag(e) => value
            .get("kind")
            .map_or_else(text, |tag| enumerated(e, tag)),
        // A duration's text is parsed by the runtime only ([`config_values`]).
        Export::Duration | Export::Text => text(),
        Export::Secret => Value::Secret(Secret::new("")),
        Export::View(_) | Export::Omitted => return None,
    })
}

/// `value` as a code of `e` when it is a string equal to one of its entries; free text
/// otherwise.
fn enumerated(e: &'static Enumeration, value: &serde_json::Value) -> Value {
    match value.as_str().and_then(|s| e.lookup(s)) {
        Some(entry) => Value::Code(code(entry)),
        None => Value::Text(FreeText::new("")),
    }
}

/// The key a pair table gives the wire value `value` (an enumeration whose entries are
/// `(wire, key)`; the key, a `&'static str` of this binary, is what is written).
fn keyed(
    table: &'static [(&'static str, &'static str)],
    value: Option<&str>,
) -> Option<&'static str> {
    let value = value?;
    table
        .iter()
        .find(|(wire, _)| *wire == value)
        .map(|(_, key)| *key)
}

/// Take the field `name` out of `fields` when it is a code (a slot of the record); a withheld
/// one stays in `fields` as its note.
fn take_code(fields: &mut Vec<Field>, name: &str) -> Option<heimdall_support::Code> {
    let at = fields
        .iter()
        .position(|f| f.name == name && matches!(f.value, Value::Code(_)))?;
    match fields.remove(at).value {
        Value::Code(c) => Some(c),
        _ => None,
    }
}

/// Take the field `name` out of `fields` when it is a timestamp.
fn take_time(fields: &mut Vec<Field>, name: &str) -> Option<Timestamp> {
    let at = fields
        .iter()
        .position(|f| f.name == name && matches!(f.value, Value::Safe(Safe::Timestamp(_))))?;
    match fields.remove(at).value {
        Value::Safe(Safe::Timestamp(t)) => Some(t),
        _ => None,
    }
}

/// A view's serde form (`Null` if it cannot be serialized, which every walk withholds).
fn to_json<T: serde::Serialize>(value: &T) -> serde_json::Value {
    serde_json::to_value(value).unwrap_or(serde_json::Value::Null)
}

// --- the enumerations -------------------------------------------------------------------------

macro_rules! fixed {
    ($name:literal, [$($v:expr),* $(,)?]) => {
        Enumeration {
            name: $name,
            values: || &[$($v),*],
        }
    };
}

macro_rules! built {
    ($name:literal, $build:expr) => {
        Enumeration {
            name: $name,
            values: || {
                static VALUES: OnceLock<Vec<&'static str>> = OnceLock::new();
                VALUES.get_or_init($build).as_slice()
            },
        }
    };
}

/// Every finding code the doctor and the bundle report: `finding::ALL`, `M03`, `M04`, the
/// findings `doctor_cmd` and the static pass add, and the bundle's own.
pub(crate) static FINDING_CODES: Enumeration = built!("finding_code", || {
    let mut v: Vec<&'static str> = Vec::new();
    v.extend_from_slice(finding::ALL);
    v.extend_from_slice(finding::M03);
    v.extend_from_slice(finding::M04);
    v.extend_from_slice(&[
        heimdall_contract::lifecycle::EXECUTABLE_MOVED,
        // ⟨W-RC1, ruling 17⟩ A removal's or rollback's unmarked line.
        finding::ENROLLMENT_UNMARKED_LINE_REMAINS,
        crate::doctor_cmd::STATE_UNAVAILABLE_FINDING,
        crate::doctor_cmd::TRANSPORT_SERVE_PORT_UNBINDABLE,
        crate::doctor_cmd::CUTOFF_FIRED_UNDER_UNCERTAIN_TIME,
        crate::doctor_cmd::RUNNER_SSH_STRICT_MODES,
        crate::doctor_cmd::RUNNER_SSHD_POLICY_UNVERIFIABLE,
        crate::doctor_cmd::RUNNER_DOWNGRADE_UNRECORDED,
        // ⟨M08 W4-RF1, W4U-09⟩ SEC-3b-F's over-limit report finding.
        crate::doctor_cmd::RUNNER_REPORT_OVER_LIMIT,
        heimdall_localenv::projection::plan::ROUTES_NOT_USED_BY_ORDINARY_SSH,
        reason::HOST_PIN_DEFEATED,
        DOCTOR_UNAVAILABLE,
    ]);
    v
});

/// Every reason the contract defines: the reason table's (`heimdall_contract::reasons`), the
/// M01/M02 group, the reasons that are not error reasons, the M04 findings' sub-reasons, the
/// probes' decline reasons, the setup manual reasons and the managed directory's.
pub(crate) static REASONS: Enumeration = built!("reason", || {
    let mut v: Vec<&'static str> = heimdall_contract::reasons::rows()
        .into_iter()
        .map(|r| r.reason)
        .collect();
    v.extend_from_slice(reason::ALL);
    v.extend_from_slice(heimdall_contract::reasons::NOT_ERROR_REASONS);
    v.extend(finding::M04_REASONS.iter().map(|(r, _)| *r));
    v.extend_from_slice(heimdall_contract::doctor::decline_reason::ALL);
    v.extend_from_slice(heimdall_contract::setup::manual_reason::ALL);
    v.push(heimdall_localenv::sys::MANAGED_DIR_UNSAFE);
    v.sort_unstable();
    v.dedup();
    v
});

/// Every next action: each code's default, the reason table's, and the doctor's own.
pub(crate) static NEXT_ACTIONS: Enumeration = built!("next_action", || {
    let mut v: Vec<&'static str> = ResultCode::all()
        .iter()
        .map(ResultCode::default_next_action)
        .collect();
    v.extend(
        heimdall_contract::reasons::rows()
            .into_iter()
            .map(|r| r.next_action),
    );
    v.extend_from_slice(&[
        "none",
        "change_client",
        "interact",
        "review_config",
        "review_host_trust",
        "setup_apply",
        "setup_repair",
        "reconcile",
        "release_binding",
    ]);
    v.sort_unstable();
    v.dedup();
    v
});

/// The contract's result codes (`Code::all`; an unknown code is not an entry).
pub(crate) static RESULT_CODES: Enumeration = built!("result_code", || {
    ResultCode::all().iter().map(ResultCode::as_str).collect()
});

pub(crate) static SEVERITIES: Enumeration =
    fixed!("finding_severity", ["info", "warning", "problem"]);

pub(crate) static PROBE_LEVELS: Enumeration = fixed!(
    "probe_level",
    [
        "static",
        "evaluate",
        "agent",
        "network",
        "host_verification",
        "authentication",
    ]
);

/// A resource reference's kinds (`ResourceRef.kind`'s documented list and the doctor's).
pub(crate) static SUBJECT_KINDS: Enumeration = fixed!(
    "subject_kind",
    [
        "operation",
        "binding",
        "grant",
        "policy",
        "destination",
        "environment",
        "endpoint",
        "config",
        "store",
        "clock",
        "decision",
        "projection",
        "identity",
        "provider",
        "executable",
        "directory",
        "enrollment",
    ]
);

/// The identifier kind of a resource reference's ID, by the reference's kind. Every kind not
/// listed (an environment variable's name, a policy, a provider, a clock, a projection) is a
/// label: pseudonymized, and never written as itself.
pub(crate) static SUBJECT_ID_KINDS: &[(&str, IdentKind)] = &[
    ("destination", IdentKind::Alias),
    ("config", IdentKind::Path),
    ("endpoint", IdentKind::Path),
    ("directory", IdentKind::Path),
    ("executable", IdentKind::Path),
    ("store", IdentKind::Path),
    ("operation", IdentKind::HeimdallId),
    ("binding", IdentKind::HeimdallId),
    ("grant", IdentKind::HeimdallId),
    ("decision", IdentKind::HeimdallId),
    ("enrollment", IdentKind::HeimdallId),
    ("identity", IdentKind::HeimdallId),
];

pub(crate) static PROJECTION_STATES: Enumeration = fixed!(
    "projection_state",
    ["absent", "healthy", "conflict", "manual", "conditional"]
);

pub(crate) static CONFLICT_KINDS: Enumeration = fixed!(
    "conflict_kind",
    [
        "user_config_changed",
        "managed_file_edited",
        "marker_edited",
        "marker_duplicated",
        "include_conditional",
        "unmanageable_file",
        "alias_collision",
        "concurrent_writer",
        "git_config_locked",
        "projection_held",
        "verified_client_unavailable",
    ]
);

pub(crate) static GIT_SCOPES: Enumeration = fixed!(
    "git_scope",
    ["system", "global", "local", "worktree", "command"]
);

pub(crate) static GIT_SSH_SOURCES: Enumeration = fixed!(
    "git_ssh_source",
    ["env_git_ssh_command", "config", "env_git_ssh", "default"]
);

pub(crate) static GIT_SSH_CLASSIFICATIONS: Enumeration = fixed!(
    "git_ssh_classification",
    ["verified_client", "bundled_msys", "other", "undetermined"]
);

pub(crate) static PROVIDER_KINDS: Enumeration =
    fixed!("provider_kind", ["native_agent", "onepassword", "unknown"]);

pub(crate) static PROVIDER_AVAILABILITY: Enumeration = fixed!(
    "provider_availability",
    ["available", "locked", "unavailable", "unknown"]
);

pub(crate) static INTERACTION_KINDS: Enumeration = fixed!(
    "interaction_kind",
    [
        "none",
        "provider_approval",
        "provider_unlock",
        "hardware_presence",
        "passphrase",
        "unknown",
    ]
);

pub(crate) static EVIDENCE_BASES: Enumeration = fixed!(
    "evidence_basis",
    ["observed", "documented", "inferred", "declared"]
);

pub(crate) static OPERATION_KINDS: Enumeration = fixed!(
    "operation_kind",
    [
        "ensure",
        "bind",
        "delegate",
        "cancel",
        "release",
        "revoke",
        "policy",
        "probe",
        "setup.apply",
        "setup.rollback",
        "setup.repair",
        "catalog",
        "enrollment.apply",
        "enrollment.verify",
        "enrollment.remove",
    ]
);

pub(crate) static OPERATION_STATES: Enumeration = fixed!(
    "operation_state",
    [
        "queued",
        "running",
        "awaiting_approval",
        "succeeded",
        "failed",
        "cancelled",
        "outcome_unknown",
    ]
);

pub(crate) static EFFECT_STATUSES: Enumeration =
    fixed!("effect_status", ["none", "applied", "partial", "unknown"]);

pub(crate) static RESOURCE_KINDS: Enumeration = fixed!(
    "resource_kind",
    [
        "endpoint",
        "process",
        "config_projection",
        "trust_entry",
        "certificate",
        "route_helper",
        "remote_enrollment",
        "materialized_file",
        "connection",
        "login_entry",
    ]
);

pub(crate) static RESOURCE_OWNERS: Enumeration = fixed!(
    "resource_owner",
    ["binding", "grant", "runtime", "projection"]
);

pub(crate) static RESOURCE_STATES: Enumeration =
    fixed!("resource_state", ["present", "absent", "unknown"]);

pub(crate) static LOCK_BEHAVIORS: Enumeration = fixed!("lock_behavior", ["continue", "revoke"]);

pub(crate) static TARGETS: Enumeration = fixed!(
    "target",
    [
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-musl",
        "x86_64-pc-windows-msvc",
        "aarch64-pc-windows-msvc",
    ]
);

pub(crate) static FEATURES: Enumeration = fixed!("feature", ["iroh", "test-config"]);

pub(crate) static OPERATING_SYSTEMS: Enumeration =
    fixed!("operating_system", ["macos", "linux", "windows", "wsl"]);

pub(crate) static ARCHITECTURES: Enumeration = fixed!("architecture", ["aarch64", "x86_64"]);

pub(crate) static SSH_IMPLEMENTATIONS: Enumeration = fixed!("ssh_implementation", ["openssh"]);

/// The levels of the log's lines (tracing's, as the log writes them).
pub(crate) static LOG_LEVELS: Enumeration =
    fixed!("log_level", ["ERROR", "WARN", "INFO", "DEBUG", "TRACE"]);

// --- the view declarations (the mapping table) ------------------------------------------------

/// Every view the bundle reads, declared field by field (the tests hold each to its published
/// schema and its exhaustive pattern).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) static VIEWS: &[&ViewDecl] = &[
    &DOCTOR_REPORT,
    &FINDING,
    &FINDING_SUBJECT,
    &FINDING_PROVENANCE,
    &FINDING_NEXT,
    &CLIENT_OBSERVATION,
    &PROJECTION_OBSERVATION,
    &GIT_OBSERVATION,
    &GIT_SELECTION,
    &PROVIDER_STATUS,
    &OPERATION,
    &OPERATION_CANCELLATION,
    &OPERATION_COUNT,
    &PROJECTION_RECORD,
    &PROJECTION_RECORD_ITEMS,
    &PROJECTION_ITEM,
    &PROJECTION_RESOURCE,
    &CONFIG,
    &SESSION_CONFIG,
    &RETENTION_CONFIG,
    &SETUP_CONFIG,
    &TABLE_COUNTS,
];

/// `heimdall doctor`'s report: its findings, the selected client's version, the projection
/// and Git observations and the providers are mapped; the rest is never collected (alias
/// behaviour and configuration files are configuration text and its digests; the probes are
/// the static pass's own record).
// The report's parts are taken in `collect`, field by field as declared here.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) static DOCTOR_REPORT: ViewDecl = ViewDecl {
    view: "DoctorReport",
    schema: SchemaRef::Contract("doctor-report"),
    fields: &[
        f("levels_performed", "levels_performed", Export::Omitted),
        f("levels_declined", "levels_declined", Export::Omitted),
        f("clients", "clients", Export::View(&CLIENT_OBSERVATION)),
        f("config_files", "config_files", Export::Omitted),
        f("aliases", "aliases", Export::Omitted),
        f("providers", "providers", Export::View(&PROVIDER_STATUS)),
        f(
            "projection",
            "projection",
            Export::View(&PROJECTION_OBSERVATION),
        ),
        f("git", "git", Export::View(&GIT_OBSERVATION)),
        f("findings", "findings", Export::View(&FINDING)),
        f("probes", "probes", Export::Omitted),
    ],
};

/// One doctor finding (`doctor.json`).
pub(crate) static FINDING: ViewDecl = ViewDecl {
    view: "Finding",
    schema: SchemaRef::Contract("doctor-report"),
    fields: &[
        f("code", "code", Export::Code(&FINDING_CODES)),
        f("severity", "severity", Export::Code(&SEVERITIES)),
        f("subject", "subject", Export::View(&FINDING_SUBJECT)),
        f("level", "level", Export::Code(&PROBE_LEVELS)),
        f(
            "provenance",
            "provenance",
            Export::View(&FINDING_PROVENANCE),
        ),
        f("message", "message", Export::Text),
        f("next", "next", Export::View(&FINDING_NEXT)),
        f("reason", "reason", Export::Code(&REASONS)),
    ],
};

/// A finding's subject.
pub(crate) static FINDING_SUBJECT: ViewDecl = ViewDecl {
    view: "ResourceRef",
    schema: SchemaRef::Contract("doctor-report"),
    fields: &[
        f("kind", "subject.kind", Export::Code(&SUBJECT_KINDS)),
        f("id", "subject.id", Export::SubjectId),
    ],
};

/// A finding's configuration location.
pub(crate) static FINDING_PROVENANCE: ViewDecl = ViewDecl {
    view: "ConfigProvenance",
    schema: SchemaRef::Contract("doctor-report"),
    fields: &[
        f(
            "path_display",
            "provenance.path",
            Export::Ident(IdentKind::Path),
        ),
        f("line", "provenance.line", Export::Count),
    ],
};

/// A finding's next action.
pub(crate) static FINDING_NEXT: ViewDecl = ViewDecl {
    view: "NextAction",
    schema: SchemaRef::Contract("doctor-report"),
    fields: &[
        f("action", "next.action", Export::Code(&NEXT_ACTIONS)),
        f(
            "operation_id",
            "next.operation",
            Export::Ident(IdentKind::HeimdallId),
        ),
        f(
            "binding_id",
            "next.binding",
            Export::Ident(IdentKind::HeimdallId),
        ),
        f(
            "decision_ref",
            "next.decision",
            Export::Ident(IdentKind::HeimdallId),
        ),
        f("retry_after_ms", "next.retry_after_ms", Export::Count),
        f("cursor", "next.cursor", Export::Text),
        f(
            "provider_interaction",
            "next.provider_interaction",
            Export::Text,
        ),
        f("groups", "next.groups", Export::Length),
    ],
};

/// A client the doctor found: only the selected `ssh`'s version is exported (the platform's
/// `ssh_client`); its consumer and `selected` only choose it.
pub(crate) static CLIENT_OBSERVATION: ViewDecl = ViewDecl {
    view: "ClientObservation",
    schema: SchemaRef::Contract("doctor-report"),
    fields: &[
        f("consumer", "consumer", Export::Omitted),
        f("path_display", "path", Export::Omitted),
        f("source", "source", Export::Omitted),
        f("version", "version", Export::OpensshVersion),
        f("sha256", "sha256", Export::Omitted),
        f("selected", "selected", Export::Omitted),
    ],
};

/// The managed projection as the doctor sees it (a `projections` row, `managed_projection`).
pub(crate) static PROJECTION_OBSERVATION: ViewDecl = ViewDecl {
    view: "ProjectionObservation",
    schema: SchemaRef::Contract("doctor-report"),
    fields: &[
        f("state", "state", Export::Code(&PROJECTION_STATES)),
        f("generation", "generation", Export::Count),
        f("conflict", "conflict", Export::Code(&CONFLICT_KINDS)),
    ],
};

/// Git's SSH selection as the doctor sees it (a `projections` row, `git_ssh_selection`);
/// the observed values (digests of configuration values) are counted only.
pub(crate) static GIT_OBSERVATION: ViewDecl = ViewDecl {
    view: "GitObservation",
    schema: SchemaRef::Contract("doctor-report"),
    fields: &[
        f("selection", "selection", Export::View(&GIT_SELECTION)),
        f("values", "values", Export::Length),
    ],
};

pub(crate) static GIT_SELECTION: ViewDecl = ViewDecl {
    view: "GitSshSelection",
    schema: SchemaRef::Contract("doctor-report"),
    fields: &[
        f("source", "selection.source", Export::Code(&GIT_SSH_SOURCES)),
        f("scope", "selection.scope", Export::Code(&GIT_SCOPES)),
        f(
            "classification",
            "selection.classification",
            Export::Code(&GIT_SSH_CLASSIFICATIONS),
        ),
    ],
};

/// A credential provider's status (a `capabilities` row, `provider.<kind>`).
pub(crate) static PROVIDER_STATUS: ViewDecl = ViewDecl {
    view: "ProviderStatus",
    schema: SchemaRef::Contract("doctor-report"),
    fields: &[
        f("provider", "provider", Export::Code(&PROVIDER_KINDS)),
        f(
            "availability",
            "availability",
            Export::Code(&PROVIDER_AVAILABILITY),
        ),
        f(
            "interaction",
            "interaction",
            Export::Code(&INTERACTION_KINDS),
        ),
        f(
            "observed_level",
            "observed_level",
            Export::Code(&PROBE_LEVELS),
        ),
        f("observed_at", "observed_at", Export::Timestamp),
        f("basis", "basis", Export::Code(&EVIDENCE_BASES)),
    ],
};

/// One operation (`operations.json`): `observe`'s view of the stored record.
pub(crate) static OPERATION: ViewDecl = ViewDecl {
    view: "OperationView",
    schema: SchemaRef::Contract("inspect-operations"),
    fields: &[
        f(
            "operation_id",
            "operation",
            Export::Ident(IdentKind::HeimdallId),
        ),
        f("kind", "kind", Export::Code(&OPERATION_KINDS)),
        f("state", "state", Export::Code(&OPERATION_STATES)),
        f("code", "code", Export::Code(&RESULT_CODES)),
        f(
            "effect_status",
            "effect_status",
            Export::Code(&EFFECT_STATUSES),
        ),
        f("created_at", "created_at", Export::Timestamp),
        f("updated_at", "updated_at", Export::Timestamp),
        f(
            "cancellation",
            "cancellation",
            Export::View(&OPERATION_CANCELLATION),
        ),
        f("result", "result", Export::Text),
    ],
};

pub(crate) static OPERATION_CANCELLATION: ViewDecl = ViewDecl {
    view: "CancellationView",
    schema: SchemaRef::Contract("inspect-operations"),
    fields: &[
        f(
            "requested_at",
            "cancellation.requested_at",
            Export::Timestamp,
        ),
        f(
            "may_have_external_effect",
            "cancellation.may_have_external_effect",
            Export::Bool,
        ),
    ],
};

/// The operations counted by state (`store.json`'s rows, `operations.<state>`: the state
/// selects its table in [`OPERATION_STATE_TABLES`], the count is a count; `read_family`).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) static OPERATION_COUNT: ViewDecl = ViewDecl {
    view: "OperationCountView",
    schema: SchemaRef::Contract("inspect-operations"),
    fields: &[
        f("state", "state", Export::Code(&OPERATION_STATES)),
        f("count", "count", Export::Count),
    ],
};

/// The projection record: one `setup` row per item. Its environment is this installation's
/// identity and is never collected.
pub(crate) static PROJECTION_RECORD: ViewDecl = ViewDecl {
    view: "ProjectionRecordView",
    schema: SchemaRef::Contract("inspect-projections"),
    fields: &[
        f("environment", "environment", Export::Omitted),
        f("items", "items", Export::View(&PROJECTION_RECORD_ITEMS)),
    ],
};

/// The record's items: each declared item is a `setup` row keyed by its name.
pub(crate) static PROJECTION_RECORD_ITEMS: ViewDecl = ViewDecl {
    view: "ProjectionRecordItemsView",
    schema: SchemaRef::Contract("inspect-projections"),
    fields: &[
        f("ssh", "projection.ssh", Export::View(&PROJECTION_ITEM)),
        f("git", "projection.git", Export::View(&PROJECTION_ITEM)),
        f(
            "login_entry",
            "projection.login_entry",
            Export::View(&PROJECTION_ITEM),
        ),
        f(
            "distribution_git",
            "projection.distribution_git",
            Export::View(&PROJECTION_ITEM),
        ),
        f(
            "distribution_projection",
            "projection.distribution_projection",
            Export::View(&PROJECTION_ITEM),
        ),
    ],
};

/// One projection item's last commit: the files and aliases are counted only.
pub(crate) static PROJECTION_ITEM: ViewDecl = ViewDecl {
    view: "ProjectionItemRecordView",
    schema: SchemaRef::Contract("inspect-projections"),
    fields: &[
        f("generation", "generation", Export::Count),
        f("files", "files", Export::Length),
        f("aliases", "aliases", Export::Length),
        f(
            "include_file",
            "include_file",
            Export::Ident(IdentKind::Path),
        ),
        f(
            "operation",
            "operation",
            Export::Ident(IdentKind::HeimdallId),
        ),
        f("committed_at", "committed_at", Export::Timestamp),
    ],
};

/// One projection resource (a `projections` row keyed by its kind). Its locator is canonical
/// JSON with a path and digests: free text.
pub(crate) static PROJECTION_RESOURCE: ViewDecl = ViewDecl {
    view: "ProjectionResourceView",
    schema: SchemaRef::Contract("inspect-projections"),
    fields: &[
        f("id", "resource", Export::Ident(IdentKind::HeimdallId)),
        f("kind", "kind", Export::Code(&RESOURCE_KINDS)),
        f("owner", "owner", Export::Tag(&RESOURCE_OWNERS)),
        f("generation", "generation", Export::Count),
        f("desired", "desired", Export::Code(&RESOURCE_STATES)),
        f("observed", "observed", Export::Code(&RESOURCE_STATES)),
        f(
            "last_operation",
            "last_operation",
            Export::Ident(IdentKind::HeimdallId),
        ),
        f("locator", "locator", Export::Text),
        f("updated_at", "updated_at", Export::Timestamp),
    ],
};

/// `config.toml` (`config.json`'s settings; [`config_values`] maps it by hand, because its
/// durations are the runtime's parse of the text).
pub(crate) static CONFIG: ViewDecl = ViewDecl {
    view: "Config",
    schema: SchemaRef::Configuration,
    fields: &[
        f("schema_version", "schema_version", Export::Count),
        f("session", "session", Export::View(&SESSION_CONFIG)),
        f("retention", "retention", Export::View(&RETENTION_CONFIG)),
        f("setup", "setup", Export::View(&SETUP_CONFIG)),
        f("x", "x.entries", Export::Length),
    ],
};

pub(crate) static SESSION_CONFIG: ViewDecl = ViewDecl {
    view: "SessionConfig",
    schema: SchemaRef::Configuration,
    fields: &[
        f("max_window", "session.max_window", Export::Duration),
        f(
            "lock_behavior",
            "session.lock_behavior",
            Export::Code(&LOCK_BEHAVIORS),
        ),
    ],
};

pub(crate) static RETENTION_CONFIG: ViewDecl = ViewDecl {
    view: "RetentionConfig",
    schema: SchemaRef::Configuration,
    fields: &[
        f("operations", "retention.operations", Export::Duration),
        f("events", "retention.events", Export::Duration),
    ],
};

pub(crate) static SETUP_CONFIG: ViewDecl = ViewDecl {
    view: "SetupConfig",
    schema: SchemaRef::Configuration,
    fields: &[f(
        "declaration_validity_days",
        "setup.declaration_validity_days",
        Export::Count,
    )],
};

/// The store's row counts (`store.json`'s rows; [`table_rows`]).
pub(crate) static TABLE_COUNTS: ViewDecl = ViewDecl {
    view: "TableCounts",
    schema: SchemaRef::None,
    fields: &[
        f("operations", "operations", Export::Count),
        f("grants", "grants", Export::Count),
        f("decisions", "decisions", Export::Count),
        f("identities", "identities", Export::Count),
        f("destinations", "destinations", Export::Count),
        f("profiles", "profiles", Export::Count),
        f("events", "events", Export::Count),
        f("idempotency", "idempotency", Export::Count),
    ],
};

/// ⟨The build-failure check⟩ Every declared view named field by field in an exhaustive
/// pattern (no rest pattern): a field added to a view does not compile here until it is
/// named, and `a_new_view_field_without_a_declared_type_fails_the_build` then requires the
/// field's declaration in [`VIEWS`]. Each returns the view's declaration and the names its
/// pattern binds. Called only by the tests; compiled, and so checked, in every build.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod guards {
    use super::*;

    /// One guard: the declaration and the fields its pattern names.
    pub(crate) type Guard = (&'static ViewDecl, &'static [&'static str]);

    pub(crate) fn doctor_report() -> Guard {
        fn named(
            DoctorReport {
                levels_performed: _,
                levels_declined: _,
                clients: _,
                config_files: _,
                aliases: _,
                providers: _,
                projection: _,
                git: _,
                findings: _,
                probes: _,
            }: &DoctorReport,
        ) {
        }
        let _ = named;
        (
            &DOCTOR_REPORT,
            &[
                "levels_performed",
                "levels_declined",
                "clients",
                "config_files",
                "aliases",
                "providers",
                "projection",
                "git",
                "findings",
                "probes",
            ],
        )
    }

    pub(crate) fn finding() -> Guard {
        fn named(
            DoctorFinding {
                code: _,
                severity: _,
                subject: _,
                level: _,
                provenance: _,
                message: _,
                next: _,
                reason: _,
            }: &DoctorFinding,
        ) {
        }
        let _ = named;
        (
            &FINDING,
            &[
                "code",
                "severity",
                "subject",
                "level",
                "provenance",
                "message",
                "next",
                "reason",
            ],
        )
    }

    pub(crate) fn resource_ref() -> Guard {
        fn named(ResourceRef { kind: _, id: _ }: &ResourceRef) {}
        let _ = named;
        (&FINDING_SUBJECT, &["kind", "id"])
    }

    pub(crate) fn config_provenance() -> Guard {
        fn named(
            ConfigProvenance {
                path_display: _,
                line: _,
            }: &ConfigProvenance,
        ) {
        }
        let _ = named;
        (&FINDING_PROVENANCE, &["path_display", "line"])
    }

    pub(crate) fn next_action() -> Guard {
        fn named(
            NextAction {
                action: _,
                operation_id: _,
                binding_id: _,
                decision_ref: _,
                retry_after_ms: _,
                cursor: _,
                provider_interaction: _,
                groups: _,
            }: &NextAction,
        ) {
        }
        let _ = named;
        (
            &FINDING_NEXT,
            &[
                "action",
                "operation_id",
                "binding_id",
                "decision_ref",
                "retry_after_ms",
                "cursor",
                "provider_interaction",
                "groups",
            ],
        )
    }

    pub(crate) fn client_observation() -> Guard {
        fn named(
            ClientObservation {
                consumer: _,
                path_display: _,
                source: _,
                version: _,
                sha256: _,
                selected: _,
            }: &ClientObservation,
        ) {
        }
        let _ = named;
        (
            &CLIENT_OBSERVATION,
            &[
                "consumer",
                "path_display",
                "source",
                "version",
                "sha256",
                "selected",
            ],
        )
    }

    pub(crate) fn projection_observation() -> Guard {
        fn named(
            ProjectionObservation {
                state: _,
                generation: _,
                conflict: _,
            }: &ProjectionObservation,
        ) {
        }
        let _ = named;
        (
            &PROJECTION_OBSERVATION,
            &["state", "generation", "conflict"],
        )
    }

    pub(crate) fn git_observation() -> Guard {
        fn named(
            GitObservation {
                selection: _,
                values: _,
            }: &GitObservation,
        ) {
        }
        let _ = named;
        (&GIT_OBSERVATION, &["selection", "values"])
    }

    pub(crate) fn git_selection() -> Guard {
        fn named(
            GitSshSelection {
                source: _,
                scope: _,
                classification: _,
            }: &GitSshSelection,
        ) {
        }
        let _ = named;
        (&GIT_SELECTION, &["source", "scope", "classification"])
    }

    pub(crate) fn provider_status() -> Guard {
        fn named(
            ProviderStatus {
                provider: _,
                availability: _,
                interaction: _,
                observed_level: _,
                observed_at: _,
                basis: _,
            }: &ProviderStatus,
        ) {
        }
        let _ = named;
        (
            &PROVIDER_STATUS,
            &[
                "provider",
                "availability",
                "interaction",
                "observed_level",
                "observed_at",
                "basis",
            ],
        )
    }

    pub(crate) fn operation_view() -> Guard {
        fn named(
            OperationView {
                operation_id: _,
                kind: _,
                state: _,
                code: _,
                effect_status: _,
                created_at: _,
                updated_at: _,
                cancellation: _,
                result: _,
            }: &OperationView,
        ) {
        }
        let _ = named;
        (
            &OPERATION,
            &[
                "operation_id",
                "kind",
                "state",
                "code",
                "effect_status",
                "created_at",
                "updated_at",
                "cancellation",
                "result",
            ],
        )
    }

    pub(crate) fn cancellation_view() -> Guard {
        fn named(
            CancellationView {
                requested_at: _,
                may_have_external_effect: _,
            }: &CancellationView,
        ) {
        }
        let _ = named;
        (
            &OPERATION_CANCELLATION,
            &["requested_at", "may_have_external_effect"],
        )
    }

    pub(crate) fn operation_count_view() -> Guard {
        fn named(OperationCountView { state: _, count: _ }: &OperationCountView) {}
        let _ = named;
        (&OPERATION_COUNT, &["state", "count"])
    }

    pub(crate) fn projection_record_view() -> Guard {
        fn named(
            ProjectionRecordView {
                environment: _,
                items: _,
            }: &ProjectionRecordView,
        ) {
        }
        let _ = named;
        (&PROJECTION_RECORD, &["environment", "items"])
    }

    pub(crate) fn projection_record_items_view() -> Guard {
        fn named(
            ProjectionRecordItemsView {
                ssh: _,
                git: _,
                login_entry: _,
                distribution_git: _,
                distribution_projection: _,
            }: &ProjectionRecordItemsView,
        ) {
        }
        let _ = named;
        (
            &PROJECTION_RECORD_ITEMS,
            &[
                "ssh",
                "git",
                "login_entry",
                "distribution_git",
                "distribution_projection",
            ],
        )
    }

    pub(crate) fn projection_item_record_view() -> Guard {
        fn named(
            ProjectionItemRecordView {
                generation: _,
                files: _,
                aliases: _,
                include_file: _,
                operation: _,
                committed_at: _,
            }: &ProjectionItemRecordView,
        ) {
        }
        let _ = named;
        (
            &PROJECTION_ITEM,
            &[
                "generation",
                "files",
                "aliases",
                "include_file",
                "operation",
                "committed_at",
            ],
        )
    }

    pub(crate) fn projection_resource_view() -> Guard {
        fn named(
            ProjectionResourceView {
                id: _,
                kind: _,
                owner: _,
                generation: _,
                desired: _,
                observed: _,
                last_operation: _,
                locator: _,
                updated_at: _,
            }: &ProjectionResourceView,
        ) {
        }
        let _ = named;
        (
            &PROJECTION_RESOURCE,
            &[
                "id",
                "kind",
                "owner",
                "generation",
                "desired",
                "observed",
                "last_operation",
                "locator",
                "updated_at",
            ],
        )
    }

    pub(crate) fn config() -> Guard {
        fn named(
            Config {
                schema_version: _,
                session: _,
                retention: _,
                setup: _,
                x: _,
            }: &Config,
        ) {
        }
        let _ = named;
        (
            &CONFIG,
            &["schema_version", "session", "retention", "setup", "x"],
        )
    }

    pub(crate) fn session_config() -> Guard {
        fn named(
            SessionConfig {
                max_window: _,
                lock_behavior: _,
            }: &SessionConfig,
        ) {
        }
        let _ = named;
        (&SESSION_CONFIG, &["max_window", "lock_behavior"])
    }

    pub(crate) fn retention_config() -> Guard {
        fn named(
            RetentionConfig {
                operations: _,
                events: _,
            }: &RetentionConfig,
        ) {
        }
        let _ = named;
        (&RETENTION_CONFIG, &["operations", "events"])
    }

    pub(crate) fn setup_config() -> Guard {
        fn named(
            SetupConfig {
                declaration_validity_days: _,
            }: &SetupConfig,
        ) {
        }
        let _ = named;
        (&SETUP_CONFIG, &["declaration_validity_days"])
    }

    pub(crate) fn table_counts() -> Guard {
        fn named(
            TableCounts {
                operations: _,
                grants: _,
                decisions: _,
                identities: _,
                destinations: _,
                profiles: _,
                events: _,
                idempotency: _,
            }: &TableCounts,
        ) {
        }
        let _ = named;
        (
            &TABLE_COUNTS,
            &[
                "operations",
                "grants",
                "decisions",
                "identities",
                "destinations",
                "profiles",
                "events",
                "idempotency",
            ],
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    //! The mapping's checks (m08-plan U6b): every view field has a declared export type, codes
    //! come only from enumerations, identifier inclusion needs an enumerated kind, a new field
    //! fails the build; and the command's own flow, in this process, with a fixture doctor (the
    //! doctor never runs here: this process's environment names the account's real SSH
    //! configuration). **No planted value is printed or written:** a failure names the field
    //! and the first 16 hex digits of the planted value's SHA-256. Planted values are made per
    //! run; canaries are `HEIMDALL_CANARY_` and a per-run suffix.

    use std::collections::{BTreeMap, BTreeSet};
    use std::hash::{BuildHasher, Hasher};
    use std::sync::Arc;

    use heimdall_store::NoFaults;

    use super::*;

    /// This file's production part: everything before its test module.
    fn production_source() -> &'static str {
        let source = include_str!("support_cmd.rs");
        let marker = ["#[cfg(test)]", "\n#[allow(clippy::unwrap_used"].concat();
        &source[..source.find(&marker).expect("the test module")]
    }

    /// `n` hex digits drawn for this run only (std's `RandomState`).
    fn run_hex(n: usize) -> String {
        let state = std::collections::hash_map::RandomState::new();
        let mut out = String::new();
        let mut i = 0u64;
        while out.len() < n {
            let mut h = state.build_hasher();
            h.write_u64(i);
            out.push_str(&format!("{:016x}", h.finish()));
            i += 1;
        }
        out.truncate(n);
        out
    }

    /// A word-like name every identifier check accepts, made for this run.
    fn run_word() -> String {
        const WORDS: &[&str] = &["amber", "falcon", "maple", "orbit", "velvet", "harbor"];
        let h = run_hex(8);
        let n = u64::from_str_radix(&h, 16).unwrap();
        format!(
            "{}{}-{}",
            WORDS[(n % 6) as usize],
            WORDS[((n / 6) % 6) as usize],
            n % 1000
        )
    }

    fn canary(tag: &str) -> String {
        format!(
            "{}_{}_{}{tag}",
            "HEIMDALL",
            "CANARY",
            run_hex(12).to_uppercase()
        )
    }

    /// The first 16 hex digits of the SHA-256 of a planted value: all a report shows of it.
    fn digest(planted: &str) -> String {
        heimdall_domain::projection::Sha256Hex::of(planted.as_bytes()).as_str()[..16].to_owned()
    }

    /// Panic naming `field` and a digest when `planted`, or a piece of 10 characters of it, is
    /// in `text`.
    fn assert_absent(text: &str, field: &str, planted: &str) {
        let chars: Vec<char> = planted.chars().collect();
        let pieces = chars.windows(10.min(chars.len()).max(1));
        for piece in pieces {
            let piece: String = piece.iter().collect();
            assert!(
                !text.contains(&piece),
                "{field}: the planted value (sha256 {}) reached the output",
                digest(planted)
            );
        }
    }

    /// A fixture doctor report (no doctor runs in this process).
    fn report(json: serde_json::Value) -> DoctorReport {
        serde_json::from_value(json).expect("a fixture doctor report")
    }

    fn base_report(findings: serde_json::Value) -> DoctorReport {
        report(serde_json::json!({
            "levels_performed": ["static"],
            "clients": [{
                "consumer": "ssh",
                "path_display": "/usr/bin/ssh",
                "source": "path",
                "version": "OpenSSH_9.9p1",
                "sha256": "ab".repeat(32),
                "selected": true,
            }],
            "providers": [{
                "provider": "native_agent",
                "availability": "available",
                "interaction": "none",
                "observed_level": "static",
                "observed_at": "2026-11-27T10:00:00Z",
                "basis": "observed",
            }],
            "projection": {"state": "healthy", "generation": 3},
            "git": {"selection": {"source": "default", "classification": "verified_client"}},
            "findings": findings,
        }))
    }

    /// A scratch Heimdall home with nothing in it.
    struct Scratch {
        dir: tempfile::TempDir,
    }

    impl Scratch {
        fn new() -> Scratch {
            Scratch {
                dir: tempfile::tempdir().unwrap(),
            }
        }

        fn home(&self) -> PathBuf {
            self.dir.path().join("hh")
        }

        fn paths(&self) -> Paths {
            Paths::under(&self.home())
        }

        fn ctx(&self, json: bool, interactive: bool) -> Ctx {
            Ctx {
                json,
                non_interactive: !interactive,
                home: Some(self.home()),
                stdin_tty: interactive,
                request_epoch: None,
            }
        }

        /// Every file and directory under the scratch root, with its bytes.
        fn snapshot(&self) -> BTreeMap<PathBuf, Vec<u8>> {
            fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
                for e in std::fs::read_dir(dir).unwrap() {
                    let p = e.unwrap().path();
                    if p.is_dir() {
                        out.insert(p.clone(), Vec::new());
                        walk(&p, out);
                    } else {
                        out.insert(p.clone(), std::fs::read(&p).unwrap());
                    }
                }
            }
            let mut out = BTreeMap::new();
            walk(self.dir.path(), &mut out);
            out
        }
    }

    /// The command's outside, scripted: a fixture report, what was shown, one answer, and a
    /// check run at the moment the owner is asked.
    struct FakeIo {
        report: Option<DoctorReport>,
        shown: Vec<(Stream, String)>,
        answer: Answer,
        asked: usize,
        at_prompt: Box<dyn FnMut()>,
        /// The last question the owner was asked.
        question: Option<String>,
        /// ⟨M08 W4-RF1, W4U-01⟩ Showing fails (a write or flush error).
        fail_show: bool,
    }

    impl FakeIo {
        fn new(report: Option<DoctorReport>, answer: Answer) -> FakeIo {
            FakeIo {
                report,
                shown: Vec::new(),
                answer,
                asked: 0,
                at_prompt: Box::new(|| {}),
                question: None,
                fail_show: false,
            }
        }
    }

    impl BundleIo for FakeIo {
        async fn doctor(&mut self, _ctx: &Ctx) -> Option<DoctorReport> {
            self.report.clone()
        }

        fn show(&mut self, stream: Stream, text: &str) -> std::io::Result<()> {
            if self.fail_show {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
            }
            self.shown.push((stream, text.to_owned()));
            Ok(())
        }

        async fn confirm(&mut self, text: &str) -> Answer {
            self.asked += 1;
            self.question = Some(text.to_owned());
            (self.at_prompt)();
            self.answer
        }
    }

    fn run_bundle(ctx: &Ctx, args: &Args, io: &mut FakeIo) -> Outcome {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(bundle(ctx, args, io))
    }

    /// The bundle bytes between the preview's two marker lines.
    fn bytes_of(preview: &str) -> &str {
        let begin = format!("{}\n", heimdall_support::PREVIEW_BEGIN);
        let start = preview.find(&begin).expect("the begin marker") + begin.len();
        let end = preview
            .rfind(&format!("{}\n", heimdall_support::PREVIEW_END))
            .expect("the end marker");
        &preview[start..end]
    }

    /// The bundle's files, by name, as JSON.
    fn files(bundle: &str) -> BTreeMap<String, serde_json::Value> {
        let mut rest = bundle
            .strip_prefix("heimdall-support-bundle 1\n")
            .expect("the container header");
        let mut out = BTreeMap::new();
        while rest != "end\n" {
            let (line, after) = rest.split_once('\n').expect("a section line");
            let mut words = line.split(' ');
            assert_eq!(words.next(), Some("file"));
            let name = words.next().expect("a name").to_owned();
            let len: usize = words.next().expect("a length").parse().unwrap();
            out.insert(name, serde_json::from_str(&after[..len]).expect("JSON"));
            rest = &after[len..];
        }
        out
    }

    fn built(input: &BundleInput, include: bool) -> String {
        let b = heimdall_support::build(
            input,
            Options {
                include_identifiers: include,
            },
        )
        .unwrap();
        String::from_utf8(b.bytes().to_vec()).unwrap()
    }

    // --- every view field has a declared export type ----------------------------------------

    /// The view's schema object (its document, or the document's `$defs` entry).
    fn schema_of(decl: &ViewDecl) -> Option<serde_json::Value> {
        let doc = match decl.schema {
            SchemaRef::Contract(name) => heimdall_contract::schema::public_schemas()
                .into_iter()
                .chain(heimdall_contract::schema::declared_schemas())
                .find(|s| s.name == name)
                .map(|s| serde_json::to_value(&s.schema).unwrap()),
            SchemaRef::Configuration => Some(serde_json::to_value(Config::json_schema()).unwrap()),
            SchemaRef::None => None,
        }?;
        let defs = doc.get("$defs").cloned().unwrap_or_default();
        if doc["title"] == decl.view {
            Some(doc)
        } else {
            defs.get(decl.view).cloned()
        }
        .map(|mut v| {
            v["$defs_of_document"] = defs;
            v
        })
    }

    /// The `$defs` name a property's schema refers to (directly, through `anyOf`/`oneOf` with
    /// `null`, or through `items`).
    fn ref_of(property: &serde_json::Value) -> Option<String> {
        if let Some(r) = property.get("$ref").and_then(|r| r.as_str()) {
            return r.rsplit('/').next().map(str::to_owned);
        }
        for key in ["anyOf", "oneOf", "allOf"] {
            if let Some(list) = property.get(key).and_then(|l| l.as_array()) {
                for item in list {
                    if let Some(r) = ref_of(item) {
                        return Some(r);
                    }
                }
            }
        }
        property.get("items").and_then(ref_of)
    }

    /// The variants of an enumerated schema: its `enum`, its `oneOf` constants, or the
    /// `kind` constants of a tagged union.
    fn variants(schema: &serde_json::Value) -> Option<BTreeSet<String>> {
        if let Some(list) = schema.get("enum").and_then(|e| e.as_array()) {
            return Some(
                list.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect(),
            );
        }
        let list = schema.get("oneOf")?.as_array()?;
        let mut out = BTreeSet::new();
        for item in list {
            if let Some(c) = item.get("const").and_then(|c| c.as_str()) {
                out.insert(c.to_owned());
            } else if let Some(c) = item["properties"]["kind"]["const"].as_str() {
                out.insert(c.to_owned());
            } else {
                let e = item.get("enum").and_then(|e| e.as_array())?;
                out.extend(e.iter().filter_map(|v| v.as_str().map(str::to_owned)));
            }
        }
        Some(out)
    }

    /// Every guard of [`guards`], one per declared view.
    fn all_guards() -> Vec<guards::Guard> {
        vec![
            guards::doctor_report(),
            guards::finding(),
            guards::resource_ref(),
            guards::config_provenance(),
            guards::next_action(),
            guards::client_observation(),
            guards::projection_observation(),
            guards::git_observation(),
            guards::git_selection(),
            guards::provider_status(),
            guards::operation_view(),
            guards::cancellation_view(),
            guards::operation_count_view(),
            guards::projection_record_view(),
            guards::projection_record_items_view(),
            guards::projection_item_record_view(),
            guards::projection_resource_view(),
            guards::config(),
            guards::session_config(),
            guards::retention_config(),
            guards::setup_config(),
            guards::table_counts(),
        ]
    }

    /// m08-plan U6b: every field of every view the bundle reads has a declared export type,
    /// and the declaration names no field the view does not have. Checked against each view's
    /// published schema (a field added to a view's type is in its schema, so a declaration
    /// that lacks it fails here) and its exhaustive pattern. Every bundle name is code-shaped
    /// and short enough, and every enumeration of an enumerated field lists exactly its type's
    /// variants.
    #[test]
    fn every_view_field_has_a_declared_export_type() {
        let mut checked_schemas = 0;
        let mut checked_enumerations = 0;
        for decl in VIEWS {
            let fields: BTreeSet<&str> = decl.fields.iter().map(|d| d.field).collect();
            assert_eq!(
                fields.len(),
                decl.fields.len(),
                "{}: a field is declared twice",
                decl.view
            );
            for d in decl.fields {
                assert!(
                    heimdall_support::screen::code_shaped(d.name)
                        && d.name.len() <= heimdall_support::FIELD_NAME_MAX_LEN,
                    "{}.{}: the bundle name is not a short code",
                    decl.view,
                    d.field
                );
            }
            let Some(schema) = schema_of(decl) else {
                assert_eq!(
                    decl.schema,
                    SchemaRef::None,
                    "{}: no schema found",
                    decl.view
                );
                continue;
            };
            checked_schemas += 1;
            let properties = schema["properties"].as_object().expect("properties");
            let published: BTreeSet<&str> = properties.keys().map(String::as_str).collect();
            if let Some(missing) = published.difference(&fields).next() {
                panic!(
                    "{}.{missing}: a view field with no declared export type",
                    decl.view
                );
            }
            if let Some(extra) = fields.difference(&published).next() {
                panic!(
                    "{}.{extra}: declared, but not a field of the view",
                    decl.view
                );
            }
            for d in decl.fields {
                let property = &properties[d.field];
                let target = ref_of(property).map(|r| schema["$defs_of_document"][&r].clone());
                match d.export {
                    Export::Code(e) | Export::Tag(e) => {
                        if let Some(variants) = target.as_ref().and_then(variants) {
                            checked_enumerations += 1;
                            let values: BTreeSet<String> =
                                e.values().iter().map(|v| (*v).to_owned()).collect();
                            assert_eq!(
                                values, variants,
                                "{}.{}: enumeration {} is not the type's variants",
                                decl.view, d.field, e.name
                            );
                        }
                    }
                    Export::View(nested) => {
                        assert_eq!(
                            ref_of(property).as_deref(),
                            Some(nested.view),
                            "{}.{}: the nested declaration is not the field's type",
                            decl.view,
                            d.field
                        );
                    }
                    _ => {}
                }
            }
        }
        assert!(checked_schemas >= 20, "too few views were checked");
        assert!(
            checked_enumerations >= 22,
            "too few enumerations were held to their types"
        );
        // The pair tables list the same states and kinds as their enumerations.
        let states: BTreeSet<&str> = OPERATION_STATES.values().iter().copied().collect();
        let tabled: BTreeSet<&str> = OPERATION_STATE_TABLES.iter().map(|(w, _)| *w).collect();
        assert_eq!(states, tabled);
        let kinds: BTreeSet<&str> = PROVIDER_KINDS.values().iter().copied().collect();
        let keyed: BTreeSet<&str> = PROVIDER_KEYS.iter().map(|(w, _)| *w).collect();
        assert_eq!(kinds, keyed);
        for (_, key) in OPERATION_STATE_TABLES.iter().chain(PROVIDER_KEYS) {
            assert!(heimdall_support::screen::code_shaped(key), "{key}");
        }
    }

    /// m08-plan U6b (a source check): **a new field with no declared type fails the build.**
    /// Every declared view is named in one guard of [`guards`] by an exhaustive pattern with no
    /// rest pattern (`..`), so adding a field to the view's type does not compile until the
    /// field is named there; the names a guard returns are its pattern's, and they are the
    /// declaration's fields, which `every_view_field_has_a_declared_export_type` holds to the
    /// published schema.
    #[test]
    fn a_new_view_field_without_a_declared_type_fails_the_build() {
        let source = production_source();
        let start = source.find("pub(crate) mod guards {").expect("the guards");
        let module = &source[start..];
        let mut patterns = Vec::new();
        for chunk in module.split("fn named(").skip(1) {
            // `<Type> { <field>: _, … }: &<Type>`, however it is laid out.
            let (ty, rest) = chunk.split_once('{').expect("a struct pattern");
            let ty = ty.trim();
            let end = rest.find('}').expect("the pattern's end");
            let (body, after) = rest.split_at(end);
            assert!(
                after[1..].trim_start().starts_with(&format!(": &{ty}")),
                "{ty}: a guard's parameter is not the view's exhaustive pattern"
            );
            assert!(
                !body.contains(".."),
                "{ty}: a guard's pattern has a rest pattern, so a new field would compile"
            );
            let fields: BTreeSet<String> = body
                .split(',')
                .map(|f| f.trim())
                .filter(|f| !f.is_empty())
                .map(|f| {
                    let (name, binding) = f.split_once(':').expect("field: _");
                    assert_eq!(binding.trim(), "_", "a guard binds a field");
                    name.trim().to_owned()
                })
                .collect();
            patterns.push((ty.trim().to_owned(), fields));
        }
        let guards = all_guards();
        assert_eq!(patterns.len(), guards.len(), "every guard is checked");
        assert_eq!(guards.len(), VIEWS.len(), "one guard per declared view");
        for (decl, names) in &guards {
            assert!(
                VIEWS.iter().any(|v| std::ptr::eq(*v, *decl)),
                "{}: a guard of a view that is not declared",
                decl.view
            );
            let returned: BTreeSet<String> = names.iter().map(|n| (*n).to_owned()).collect();
            let declared: BTreeSet<String> =
                decl.fields.iter().map(|d| d.field.to_owned()).collect();
            assert_eq!(
                returned, declared,
                "{}: guard and declaration differ",
                decl.view
            );
            assert!(
                patterns.iter().any(|(_, fields)| *fields == returned),
                "{}: the guard's names are not its pattern's",
                decl.view
            );
        }
        for decl in VIEWS {
            assert_eq!(
                guards
                    .iter()
                    .filter(|(d, _)| std::ptr::eq(*d, *decl))
                    .count(),
                1,
                "{}: not named by exactly one guard",
                decl.view
            );
        }
    }

    // --- codes come only from enumerations -----------------------------------------------------

    /// m08-plan U6b, a source check on the mapping: **codes come only from enumerations.** The
    /// mapping makes a code in one place, [`code`], whose argument is a `&'static str` (so no
    /// string read at run time can become one; nothing here leaks a string to make it
    /// static), and every enumerated declaration names a static [`Enumeration`]. Then the
    /// behaviour: a code-shaped host name planted in a finding's code, a reason and a next
    /// action, and an unknown result code planted in a stored operation's view, never reach
    /// the bundle; the finding is written as `unlisted`, with its code withheld as free text.
    #[test]
    fn codes_are_taken_only_from_enumerations() {
        let source = production_source();
        assert_eq!(
            source.matches("Code::new(").count(),
            1,
            "a code is made outside `code`"
        );
        let definition = "fn code(code: &'static str) -> heimdall_support::Code {\n    \
                          heimdall_support::Code::new(code)\n}";
        assert!(source.contains(definition), "`code` is not the one maker");
        for banned in ["leak(", "forget(", "from_raw", "transmute"] {
            assert!(!source.contains(banned), "the mapping uses `{banned}`");
        }
        // Every enumeration a declaration names is a static `Enumeration` of this module.
        let statics: BTreeSet<&str> = source
            .match_indices("pub(crate) static ")
            .filter_map(|(at, m)| {
                let rest = &source[at + m.len()..];
                let (name, ty) = rest.split_once(':')?;
                ty.trim_start()
                    .starts_with("Enumeration")
                    .then_some(name.trim())
            })
            .collect();
        for prefix in ["Export::Code(&", "Export::Tag(&"] {
            for (at, m) in source.match_indices(prefix) {
                let rest = &source[at + m.len()..];
                let name = &rest[..rest.find(')').unwrap()];
                assert!(statics.contains(name), "{name} is not a static enumeration");
            }
        }
        // Behaviour.
        let host = format!("build-{}.example.invalid", run_word());
        let reason_word = format!("{}_reason", run_word().replace('-', "_"));
        let action = format!("{}_action", run_word().replace('-', "_"));
        let doctor = base_report(serde_json::json!([
            {
                "code": host,
                "severity": "warning",
                "subject": {"kind": "config"},
                "level": "static",
                "message": "fixture",
                "next": {"action": action},
                "reason": reason_word,
            },
            {
                "code": "include_missing",
                "severity": "problem",
                "subject": {"kind": "config"},
                "level": "static",
                "message": "fixture",
                "next": {"action": "review_config"},
            },
        ]));
        let finding = doctor_finding(&doctor.findings[0]);
        let known = doctor_finding(&doctor.findings[1]);
        let mut input = collect(&Scratch::new().paths(), Some(&doctor));
        input.doctor = vec![finding, known];
        // An operation whose stored code is not one the contract knows (a newer peer's).
        let unknown = format!("{}_CODE", run_word().replace('-', "_").to_uppercase());
        let view = serde_json::json!({
            "operation_id": format!("op_{}", run_hex(32)),
            "kind": "ensure",
            "state": "outcome_unknown",
            "code": unknown,
            "effect_status": "unknown",
            "created_at": "2026-11-27T10:00:00Z",
            "updated_at": "2026-11-27T10:00:01Z",
        });
        let mut fields = Vec::new();
        walk(&OPERATION, &view, &mut fields);
        let kind = take_code(&mut fields, "kind").unwrap();
        let state = take_code(&mut fields, "state").unwrap();
        input.store = StoreInput::Readable(StoreContents {
            schema_version: 1,
            integrity: code("ok"),
            rows: Vec::new(),
            operations: vec![Operation {
                kind,
                state,
                effect: None,
                created: None,
                updated: None,
                fields,
            }],
        });
        for include in [false, true] {
            let text = built(&input, include);
            for (field, planted) in [
                ("finding code", &host),
                ("reason", &reason_word),
                ("next action", &action),
                ("result code", &unknown),
            ] {
                assert_absent(&text, field, planted);
            }
            let doc = files(&text);
            let findings = &doc["doctor.json"]["findings"];
            assert!(
                findings[0]["code"] == "unlisted",
                "an unlisted code was written"
            );
            assert!(
                findings[1]["code"] == "include_missing",
                "a listed code was lost"
            );
            let manifest = &doc["manifest.json"]["withheld"];
            for path in [
                "doctor.fields.code",
                "doctor.fields.reason",
                "doctor.fields.next.action",
                "operations.fields.code",
            ] {
                assert!(
                    manifest[path].as_u64() >= Some(1),
                    "{path} was not counted as withheld"
                );
            }
        }
    }

    // --- identifier inclusion needs an enumerated kind -------------------------------------------

    /// m08-plan U6b: **identifier inclusion never exports a word-like value typed as an
    /// identifier unless its type is an enumerated identifier kind.** Every identifier the
    /// declarations name has a kind; a resource reference's ID takes its kind from the
    /// reference's kind, and an ID of any other kind is a label. With `--include-identifiers`
    /// an alias and a path are written as themselves, and the same word under a subject kind
    /// with no enumerated identifier kind (an environment variable's name, a provider) stays a
    /// pseudonym; a random-looking path segment is withheld in both modes.
    #[test]
    fn identifier_inclusion_needs_an_enumerated_kind() {
        // The declarations: every identifier kind they name is deliberate, and the subject
        // table maps only to includable kinds (an unlisted kind is a label).
        for decl in VIEWS {
            for d in decl.fields {
                if let Export::Ident(kind) = d.export {
                    assert!(
                        IdentKind::ALL.contains(&kind),
                        "{}.{}: an unknown identifier kind",
                        decl.view,
                        d.field
                    );
                }
            }
        }
        for (subject, kind) in SUBJECT_ID_KINDS {
            assert!(SUBJECT_KINDS.lookup(subject).is_some(), "{subject}");
            assert!(
                kind.includable(),
                "{subject}: maps to a kind never included"
            );
        }
        // Distinct per-run values (no ten-character piece in common), each passing every
        // identifier check.
        let alias = format!("alias-{}", run_hex(8));
        let env_name = format!("env-{}", run_hex(8));
        let provider = format!("prov-{}", run_hex(8));
        let path = format!("/srv/fixture/{}/config", run_word());
        // A random-looking segment: the planted part is the segment (the rest is the
        // fixture's, shared with `path`).
        let segment = run_hex(32);
        let random = format!("/srv/fixture/{segment}/config");
        let finding = |kind: &str, id: &str| {
            serde_json::json!({
                "code": "include_missing",
                "severity": "warning",
                "subject": {"kind": kind, "id": id},
                "level": "static",
                "message": "fixture",
                "next": {"action": "none"},
            })
        };
        let doctor = base_report(serde_json::json!([
            finding("destination", &alias),
            finding("environment", &env_name),
            finding("provider", &provider),
            finding("config", &path),
            finding("config", &random),
        ]));
        let input = collect(&Scratch::new().paths(), Some(&doctor));
        let subject_ids = |text: &str| -> Vec<serde_json::Value> {
            files(text)["doctor.json"]["findings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f["fields"]["subject.id"].clone())
                .collect()
        };
        let included = built(&input, true);
        let ids = subject_ids(&included);
        assert!(ids[0] == alias.as_str(), "an alias was not included");
        assert!(ids[3] == path.as_str(), "a path was not included");
        for (i, planted, field) in [(1, &env_name, "environment"), (2, &provider, "provider")] {
            let shown = ids[i].as_str().unwrap_or("");
            assert!(
                shown.starts_with("label-"),
                "{field}: an identifier of no enumerated kind was not a label pseudonym"
            );
            assert_absent(&included, field, planted);
        }
        assert!(
            ids[4].is_null(),
            "a random-looking path segment was written"
        );
        assert_absent(&included, "random path segment", &segment);
        let default = built(&input, false);
        for (field, planted) in [
            ("alias", &alias),
            ("environment", &env_name),
            ("provider", &provider),
            ("path", &path),
            ("random path segment", &segment),
        ] {
            assert_absent(&default, field, planted);
        }
        assert!(subject_ids(&default)[4].is_null());
    }

    /// The mapping's default: a field the declaration does not name (a field added on the
    /// wire, read from a newer document) is withheld as free text, and counted.
    #[test]
    fn a_field_the_declaration_does_not_name_is_free_text() {
        let planted = canary("UNDECLARED");
        let mut json = serde_json::json!({
            "state": "healthy",
            "generation": 2,
        });
        json["added_later"] = serde_json::json!(planted);
        let mut fields = Vec::new();
        walk(&PROJECTION_OBSERVATION, &json, &mut fields);
        let names: Vec<&str> = fields.iter().map(|f| f.name).collect();
        assert_eq!(names, ["generation", "state", UNDECLARED]);
        // Free text and secrets export as withheld values, whatever they hold.
        let record = serde_json::Map::new();
        let held = serde_json::json!(planted);
        assert!(matches!(
            exported(Export::Text, &held, &record),
            Some(Value::Text(_))
        ));
        assert!(matches!(
            exported(Export::Secret, &held, &record),
            Some(Value::Secret(_))
        ));
        let input = BundleInput {
            projections: vec![StatusRow {
                key: code("managed_projection"),
                state: code("healthy"),
                fields,
            }],
            ..collect(&Scratch::new().paths(), None)
        };
        let text = built(&input, true);
        assert_absent(&text, "undeclared field", &planted);
        let doc = files(&text);
        assert!(
            doc["manifest.json"]["withheld"]["projections.fields.undeclared"] == 1,
            "the undeclared field was not counted as withheld"
        );
    }

    // --- nothing but the command builds or writes a bundle ------------------------------------

    /// ADR-0014 §5.1 "Opt-in": a bundle exists only when this command runs; nothing collects one
    /// in the background. Structurally: no other workspace crate depends on `heimdall-support`
    /// (the runtime, the application and every other crate of the workspace's member list),
    /// in this binary only this module names it, only the `support` arm of the dispatch calls
    /// this module, and here the bundle is built once and written only after a typed `yes`.
    /// The behaviour, through the real binary, is `e2e_support_bundle`'s
    /// `bundle_writes_nothing_without_the_command`.
    #[test]
    fn no_other_command_or_process_builds_a_bundle() {
        let root = include_str!("../../../Cargo.toml");
        let members: BTreeSet<&str> = root
            .lines()
            .map(str::trim)
            .filter_map(|l| l.strip_prefix("\"crates/"))
            .filter_map(|l| l.strip_suffix("\","))
            .collect();
        let manifests: &[(&str, &str)] = &[
            ("contract", include_str!("../../contract/Cargo.toml")),
            ("domain", include_str!("../../domain/Cargo.toml")),
            ("store", include_str!("../../store/Cargo.toml")),
            ("app", include_str!("../../app/Cargo.toml")),
            ("ipc", include_str!("../../ipc/Cargo.toml")),
            ("runtime", include_str!("../../runtime/Cargo.toml")),
            ("testkit", include_str!("../../testkit/Cargo.toml")),
            ("sshconf", include_str!("../../sshconf/Cargo.toml")),
            ("localenv", include_str!("../../localenv/Cargo.toml")),
            ("adapters", include_str!("../../adapters/Cargo.toml")),
            ("launch", include_str!("../../launch/Cargo.toml")),
            ("registry", include_str!("../../registry/Cargo.toml")),
            ("credential", include_str!("../../credential/Cargo.toml")),
            ("issuer", include_str!("../../issuer/Cargo.toml")),
            ("enroll", include_str!("../../enroll/Cargo.toml")),
            ("wsl", include_str!("../../wsl/Cargo.toml")),
            ("project", include_str!("../../project/Cargo.toml")),
            ("remote", include_str!("../../remote/Cargo.toml")),
            (
                "transport-iroh",
                include_str!("../../transport-iroh/Cargo.toml"),
            ),
            ("stategen", include_str!("../../stategen/Cargo.toml")),
        ];
        let listed: BTreeSet<&str> = manifests
            .iter()
            .map(|(n, _)| *n)
            .chain(["heimdall", "support"])
            .collect();
        assert_eq!(listed, members, "a workspace member is not checked here");
        for (name, manifest) in manifests {
            assert!(
                !manifest.contains("heimdall-support"),
                "{name} depends on the support bundle's crate"
            );
        }
        // In this binary: only this module names the crate, only the dispatch calls it.
        for (name, source) in [
            ("main.rs", include_str!("main.rs")),
            ("service_cmd.rs", include_str!("service_cmd.rs")),
            ("doctor_cmd.rs", include_str!("doctor_cmd.rs")),
            ("setup_cmd.rs", include_str!("setup_cmd.rs")),
            ("uninstall_cmd.rs", include_str!("uninstall_cmd.rs")),
            ("tui/mod.rs", include_str!("tui/mod.rs")),
        ] {
            assert!(
                !source.contains("heimdall_support"),
                "{name} names the crate"
            );
            assert!(
                !source.contains("support_cmd::") || name == "main.rs",
                "{name} calls the bundle command"
            );
        }
        let cli = include_str!("cli.rs");
        assert_eq!(cli.matches("support_cmd::").count(), 1);
        assert!(cli.contains(
            "Some(Command::Support(command)) => return crate::support_cmd::run(&ctx, command),"
        ));
        let source = production_source();
        assert_eq!(source.matches("heimdall_support::build(").count(), 1);
        // ⟨M08 W4-RF1, W4U-02; W4-RF1b⟩ Two files are written, each to a temporary file and
        // then renamed to its name without replacing anything (no hard link).
        assert_eq!(
            source.matches(".write(&self.dir, ").count(),
            2,
            "two files are written"
        );
        assert_eq!(
            source.matches("temps.rename_noreplace(&self.dir, ").count(),
            2,
            "two names are taken"
        );
        assert_eq!(source.matches("hard_link(").count(), 0, "a name is linked");
        assert_eq!(source.matches("target.write(&bundle)").count(), 1);
        let confirmed = source.find("if answer != Answer::Yes {").unwrap();
        let write = source.find("target.write(&bundle)").unwrap();
        assert!(confirmed < write, "the write is not after the confirmation");
    }

    // --- the command's flow -------------------------------------------------------------------

    /// ADR-0014 §5.1 "The preview is the bundle", in this process: the bytes shown are the
    /// bytes written; nothing exists before the typed `yes`; a refusal, `--non-interactive`
    /// and `--preview` write nothing; an existing name is refused before anything is read.
    #[test]
    fn the_shown_bytes_are_the_written_bytes_and_only_a_yes_writes() {
        let scratch = Scratch::new();
        let doctor = base_report(serde_json::json!([{
            "code": "include_missing",
            "severity": "warning",
            "subject": {"kind": "config", "id": "~/.ssh/config"},
            "level": "static",
            "provenance": {"path_display": "~/.ssh/config", "line": 4},
            "message": canary("MESSAGE"),
            "next": {"action": "review_config"},
            "reason": "unreadable",
        }]));
        let out = scratch.dir.path().join("bundle.txt");
        let inverse = inverse_map_path(&out).unwrap();
        let args = Args {
            preview: false,
            out: Some(out.clone()),
            include_identifiers: false,
        };
        // Refusals write nothing.
        let before = scratch.snapshot();
        for (ctx, answer) in [
            (scratch.ctx(false, false), Answer::Yes),
            (scratch.ctx(false, true), Answer::No),
            (scratch.ctx(true, true), Answer::Eof),
        ] {
            let mut io = FakeIo::new(Some(doctor.clone()), answer);
            let outcome = run_bundle(&ctx, &args, &mut io);
            assert_eq!(outcome.exit, ExitCode::InteractionRequired);
            assert!(scratch.snapshot() == before, "a refusal wrote something");
        }
        let preview = Args {
            preview: true,
            out: None,
            include_identifiers: false,
        };
        let mut io = FakeIo::new(Some(doctor.clone()), Answer::Yes);
        let outcome = run_bundle(&scratch.ctx(false, true), &preview, &mut io);
        assert_eq!(outcome.exit, ExitCode::Success);
        assert_eq!(io.asked, 0, "--preview asked");
        assert!(scratch.snapshot() == before, "--preview wrote something");
        // The confirmed write: nothing exists while the owner is asked.
        let (o, i) = (out.clone(), inverse.clone());
        let mut io = FakeIo::new(Some(doctor.clone()), Answer::Yes);
        io.at_prompt = Box::new(move || {
            assert!(
                !o.exists() && !i.exists(),
                "written before the confirmation"
            );
        });
        let outcome = run_bundle(&scratch.ctx(false, true), &args, &mut io);
        assert_eq!(outcome.exit, ExitCode::Success);
        assert_eq!(io.asked, 1);
        let [(Stream::Stdout, shown)] = io.shown.as_slice() else {
            panic!("the preview was not shown once, on standard output");
        };
        let written = std::fs::read_to_string(&out).unwrap();
        assert!(
            bytes_of(shown) == written,
            "the written bytes are not the shown ones"
        );
        let map: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&inverse).unwrap()).unwrap();
        assert!(map["format"] == heimdall_support::INVERSE_MAP_FORMAT);
        let digest = &outcome.env.data["manifest_sha256"];
        assert!(
            &map["bundle_manifest_sha256"] == digest,
            "the map names another bundle"
        );
        assert!(shown.contains(digest.as_str().unwrap()));
        for entry in map["entries"].as_array().unwrap() {
            let value = entry["value"].as_str().unwrap();
            assert!(
                !written.contains(&format!("\"{value}\"")),
                "the inverse map is in the bundle"
            );
        }
        #[cfg(unix)]
        for path in [&out, &inverse] {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "not owner-only");
        }
        // Never replaced: an existing name is refused before anything is read.
        let held = scratch.snapshot();
        let mut io = FakeIo::new(Some(doctor.clone()), Answer::Yes);
        let outcome = run_bundle(&scratch.ctx(false, true), &args, &mut io);
        assert_eq!(outcome.exit, ExitCode::Usage);
        assert!(io.shown.is_empty() && io.asked == 0);
        assert!(scratch.snapshot() == held, "a refused name was written");
        // Under `--json`, the preview goes to standard error before the prompt, and with
        // `--preview` it is the envelope's.
        let other = scratch.dir.path().join("other.txt");
        let mut io = FakeIo::new(Some(doctor.clone()), Answer::Yes);
        let json_args = Args {
            out: Some(other.clone()),
            ..args.clone()
        };
        let outcome = run_bundle(&scratch.ctx(true, true), &json_args, &mut io);
        assert_eq!(outcome.exit, ExitCode::Success);
        assert!(matches!(io.shown.as_slice(), [(Stream::Stderr, _)]));
        assert!(
            bytes_of(&io.shown[0].1) == std::fs::read_to_string(&other).unwrap(),
            "under --json, the written bytes are not the shown ones"
        );
        let mut io = FakeIo::new(Some(doctor), Answer::Yes);
        let outcome = run_bundle(&scratch.ctx(true, true), &preview, &mut io);
        assert!(io.shown.is_empty());
        let carried = outcome.env.data["preview"].as_str().unwrap();
        assert!(carried.contains(heimdall_support::PREVIEW_BEGIN));
        assert_eq!(outcome.env.data["written"], false);
    }

    /// The bundle's own read of the store writes no file of its family: a store with no
    /// write-ahead log is read whole from its database file (an immutable open), and nothing
    /// appears beside it; a damaged database reports its integrity code only.
    #[test]
    fn the_bundles_own_store_read_writes_no_file() {
        let scratch = Scratch::new();
        let paths = scratch.paths();
        paths.ensure().unwrap();
        let db = {
            let _lock = heimdall_runtime::InstanceLock::try_acquire(&paths.state_dir).unwrap();
            heimdall_runtime::state_store::open_locked(
                &paths.state_dir,
                Arc::new(NoFaults),
                Timestamp::now(),
            )
            .unwrap()
            .db
        };
        assert!(!wal_present(&db), "a clean close leaves no log");
        let before = scratch.snapshot();
        let read = read_store(&paths.state_dir);
        assert!(matches!(read.input, StoreInput::Readable(_)));
        assert!(scratch.snapshot() == before, "the store read wrote a file");
        std::fs::write(&db, format!("not a database {}", run_hex(32))).unwrap();
        let read = read_store(&paths.state_dir);
        assert!(matches!(read.input, StoreInput::Unreadable { .. }));
        assert!(read.setup.is_empty() && read.resources.is_empty());
        let input = BundleInput {
            store: read.input,
            ..collect(&scratch.paths(), None)
        };
        let doc = files(&built(&input, false));
        assert!(
            doc["store.json"]["integrity"] == "corrupt",
            "not reported corrupt"
        );
        assert_eq!(read_store(&scratch.dir.path().join("none")).setup.len(), 0);
    }

    /// `config.toml`: the keys and the non-identifying values, as the declarations name them;
    /// the free-form table contributes its number of entries only; a refused file contributes
    /// its category only.
    #[test]
    fn config_settings_follow_their_declarations() {
        let scratch = Scratch::new();
        let paths = scratch.paths();
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let planted = canary("CONFIG");
        std::fs::write(
            paths.config_dir.join("config.toml"),
            format!(
                "schema_version = 1\n[session]\nmax_window = \"8h\"\n[x]\nnote = \"{planted}\"\n\
                 {planted} = 1\n"
            ),
        )
        .unwrap();
        let settings = config_settings(&paths);
        let declared: BTreeSet<&str> = [&CONFIG, &SESSION_CONFIG, &RETENTION_CONFIG, &SETUP_CONFIG]
            .iter()
            .flat_map(|d| d.fields.iter())
            .filter(|d| !matches!(d.export, Export::View(_) | Export::Omitted))
            .map(|d| d.name)
            .collect();
        let input = BundleInput {
            config: settings,
            ..collect(&scratch.paths(), None)
        };
        let text = built(&input, true);
        assert_absent(&text, "config [x]", &planted);
        let doc = files(&text);
        let keys: BTreeSet<String> = doc["config.json"]["settings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["key"].as_str().unwrap().to_owned())
            .collect();
        let mut expected: BTreeSet<String> = declared.iter().map(|k| (*k).to_owned()).collect();
        expected.insert("config.file".to_owned());
        assert!(keys == expected, "the settings are not the declared ones");
        let value = |key: &str| {
            doc["config.json"]["settings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["key"] == key)
                .unwrap()["value"]
                .clone()
        };
        assert!(value("config.file") == "ok", "config.file");
        assert!(
            value("session.max_window") == 8 * 3_600_000,
            "session.max_window"
        );
        assert!(value("x.entries") == 2, "x.entries");
        // A refused file: its category only.
        std::fs::write(
            paths.config_dir.join("config.toml"),
            format!("schema_version = 1\n[session]\nmax_window = \"{planted}\"\n"),
        )
        .unwrap();
        let input = BundleInput {
            config: config_settings(&paths),
            ..collect(&scratch.paths(), None)
        };
        let text = built(&input, false);
        assert_absent(&text, "refused config", &planted);
        let doc = files(&text);
        let settings = doc["config.json"]["settings"].as_array().unwrap();
        assert_eq!(settings.len(), 2);
        assert!(text.contains("\"invalid_duration\""));
    }

    /// The platform's OS version is the release's numbers only: a Linux kernel's flavour (a word
    /// its builder chose) is not exported.
    #[test]
    fn the_os_version_is_its_numbers_only() {
        for (release, expected) in [
            ("27.2.1", Some("27.2.1")),
            ("10.0.26100.1234", Some("10.0.26100.1234")),
            ("6.8.0-147-generic", Some("6.8.0-147")),
            ("6.12.0-custom-workstation", Some("6.12.0")),
            ("5.15.153.1-microsoft-standard-WSL2", Some("5.15.153.1")),
            ("custom", None),
            ("", None),
        ] {
            assert_eq!(release_numbers(release).as_deref(), expected, "{release}");
        }
    }

    /// The log: per-level counts with first and last times, never a line (a canary, a session's
    /// command and output, a key line planted in it never reach the bundle).
    #[test]
    fn log_lines_are_counted_per_level_and_never_exported() {
        let scratch = Scratch::new();
        let paths = scratch.paths();
        std::fs::create_dir_all(&paths.log_dir).unwrap();
        let planted = [
            canary("LOG"),
            format!("ssh fixture-host -- cat /srv/{}", run_word()),
            format!("output {}", run_hex(24)),
        ];
        let mut text = String::new();
        for (i, p) in planted.iter().enumerate() {
            text.push_str(&format!(
                "2026-11-27T10:00:0{i}.123456Z  WARN heimdall_runtime::service: {p}\n"
            ));
        }
        text.push_str("a continuation line with no time\n");
        text.push_str("2026-11-27T10:00:09.000000Z ERROR heimdall_app: failed\n");
        std::fs::write(
            paths.log_dir.join(heimdall_runtime::telemetry::LOG_FILE),
            text,
        )
        .unwrap();
        let input = BundleInput {
            log: log_records(&paths.log_dir),
            ..collect(&scratch.paths(), None)
        };
        let bundle = built(&input, true);
        for (i, p) in planted.iter().enumerate() {
            assert_absent(&bundle, &format!("log line {i}"), p);
        }
        let doc = files(&bundle);
        let log = &doc["log.json"];
        assert!(log["records"] == 5, "records");
        assert!(log["lines_withheld"] == 5, "lines_withheld");
        let codes: BTreeMap<String, u64> = log["codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                (
                    c["code"].as_str().unwrap().to_owned(),
                    c["count"].as_u64().unwrap(),
                )
            })
            .collect();
        assert!(
            codes
                == BTreeMap::from([
                    ("ERROR".to_owned(), 1),
                    ("WARN".to_owned(), 3),
                    ("unparsed".to_owned(), 1),
                ]),
            "the per-level counts"
        );
    }

    // --- ⟨M08 W4-RF1⟩ U6b's review findings (W4U) -----------------------------------------

    /// A store a runtime left at a clean stop in `paths` (the instance lock was held while it
    /// was opened; no write-ahead log is left), with `fill` run in one transaction.
    fn stopped_store(
        paths: &Paths,
        fill: impl FnOnce(&mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()>,
    ) -> PathBuf {
        paths.ensure().unwrap();
        let _lock = heimdall_runtime::InstanceLock::try_acquire(&paths.state_dir).unwrap();
        let opened = heimdall_runtime::state_store::open_locked(
            &paths.state_dir,
            Arc::new(NoFaults),
            Timestamp::now(),
        )
        .unwrap();
        opened.store.transaction(fill).unwrap();
        opened.db
    }

    /// ⟨M08 W4-RF1, W4U-02⟩ A failed write leaves nothing at the final names, says what it
    /// left, and a retry to the same `--out` works. Here another program takes the inverse
    /// map's name between the check and the write: the write is refused, the bundle is not at
    /// its name (no export without its map), the other program's file is untouched, no
    /// temporary file is left, and the effect is `none`. Once that file is gone, the same
    /// `--out` is written whole.
    #[test]
    fn a_failed_write_leaves_nothing_at_the_final_names_and_a_retry_works() {
        let scratch = Scratch::new();
        let input = collect(&scratch.paths(), Some(&base_report(serde_json::json!([]))));
        let bundle = heimdall_support::build(
            &input,
            Options {
                include_identifiers: false,
            },
        )
        .unwrap();
        let out = scratch.dir.path().join("bundle.txt");
        let Ok(target) = Target::check(&out) else {
            panic!("the names were refused");
        };
        let held = format!("held {}", run_hex(16));
        std::fs::write(&target.inverse, &held).unwrap();
        let names = || -> BTreeSet<String> {
            std::fs::read_dir(scratch.dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        };
        let before = names();
        let Err(refused) = target.write(&bundle) else {
            panic!("the write succeeded over a name another program holds");
        };
        let mut wrong = Vec::new();
        if out.exists() {
            wrong.push("the bundle is at its final name without its map".to_owned());
        }
        if std::fs::read_to_string(&target.inverse).unwrap() != held {
            wrong.push("the other program's file was replaced".to_owned());
        }
        if names() != before {
            wrong.push(format!("files were left: {:?}", names()));
        }
        let effect = &refused.env.data["error"]["effect_status"];
        if effect != "none" {
            wrong.push(format!("the effect is {effect}"));
        }
        std::fs::remove_file(&target.inverse).unwrap();
        match Target::check(&out) {
            Ok(retry) => {
                if retry.write(&bundle).is_err() {
                    wrong.push("the retry failed".to_owned());
                } else if std::fs::read(&out).unwrap() != bundle.bytes() || !retry.inverse.exists()
                {
                    wrong.push("the retry did not write both files".to_owned());
                }
            }
            Err(_) => wrong.push("a retry to the same --out was refused".to_owned()),
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// ⟨M08 W4-RF1b, W4-RF1 question 6⟩ A write that stopped between its two renames (the map
    /// is put at its name first) leaves the inverse map without its bundle. A retry to the same
    /// `--out` is refused before anything is read or asked, and the refusal names the leftover
    /// map file; nothing is written.
    #[test]
    fn a_retry_after_a_stop_between_the_renames_names_the_leftover_map() {
        let scratch = Scratch::new();
        let out = scratch.dir.path().join("bundle.txt");
        let inverse = inverse_map_path(&out).unwrap();
        std::fs::write(&inverse, "{}").unwrap();
        let args = Args {
            preview: false,
            out: Some(out.clone()),
            include_identifiers: false,
        };
        let before = scratch.snapshot();
        let mut io = FakeIo::new(Some(base_report(serde_json::json!([]))), Answer::Yes);
        let outcome = run_bundle(&scratch.ctx(false, true), &args, &mut io);
        assert_eq!(outcome.exit, ExitCode::Usage);
        assert!(
            io.shown.is_empty() && io.asked == 0,
            "the retry got past the name check"
        );
        let message = outcome.env.data["error"]["message"].as_str().unwrap();
        let named = format!(
            "the inverse map {} exists without its bundle",
            output::quoted_field(&inverse.to_string_lossy())
        );
        assert!(
            message.contains(&named) && message.contains("Remove it, or choose another --out"),
            "the refusal does not name the leftover map: {message}"
        );
        assert!(scratch.snapshot() == before, "the refusal wrote");
    }

    /// ⟨M08 W4-RF1, W4U-04⟩ The owner is told where the inverse map goes: beside the bundle,
    /// with both to be kept off shared storage.
    #[test]
    fn the_confirmation_says_the_map_is_beside_the_bundle_and_off_shared_storage() {
        let scratch = Scratch::new();
        let out = scratch.dir.path().join("bundle.txt");
        let args = Args {
            preview: false,
            out: Some(out),
            include_identifiers: false,
        };
        let mut io = FakeIo::new(Some(base_report(serde_json::json!([]))), Answer::No);
        run_bundle(&scratch.ctx(false, true), &args, &mut io);
        let question = io.question.expect("the owner was asked");
        assert!(
            question.contains("beside the bundle")
                && question.contains("keep both off shared storage"),
            "the confirmation does not say where the map goes: {question}"
        );
    }

    /// ⟨M08 W4-RF1, U6b ruling 1, W4U-07⟩ The doctor's open of a stopped store holds the
    /// instance lock for as long as the store is read, so no runtime starts under the read,
    /// and it writes no file of the store's family. The lock is released with the store.
    #[test]
    fn the_diagnostic_open_holds_the_instance_lock_while_it_reads() {
        let scratch = Scratch::new();
        let paths = scratch.paths();
        stopped_store(&paths, |_| Ok(()));
        let before = scratch.snapshot();
        let ctx = scratch.ctx(false, false);
        let held = crate::doctor_cmd::open_store_holding_instance_lock(&ctx).unwrap();
        let started = heimdall_runtime::InstanceLock::try_acquire(&paths.state_dir);
        assert!(started.is_err(), "a runtime could start under the read");
        drop(started);
        held.transaction(|tx| tx.table_counts()).unwrap();
        drop(held);
        assert!(
            heimdall_runtime::InstanceLock::try_acquire(&paths.state_dir).is_ok(),
            "the lock outlived the read"
        );
        assert!(scratch.snapshot() == before, "the open wrote a file");
    }

    /// One stored operation in `state`, created at `at`.
    fn stored_operation(
        n: u64,
        at: Timestamp,
        state: heimdall_contract::OperationState,
    ) -> (
        heimdall_domain::operation::OperationRecord,
        heimdall_domain::idempotency::IdempotencyRecord,
    ) {
        use heimdall_domain::idempotency::{IdempotencyKey, IdempotencyRecord};
        use heimdall_domain::operation::{
            EffectClass, OperationKind, OperationRecord, RecoveryMetadata,
        };
        use heimdall_domain::principal::{CallerContext, ClientRole, PrincipalRef};
        let mut b = [0u8; 16];
        b[8..].copy_from_slice(&n.to_be_bytes());
        let key = IdempotencyKey {
            caller: CallerContext {
                principal: PrincipalRef::UnixUser { uid: 501 },
                role: ClientRole::Owner,
                remote_client: None,
            },
            kind: OperationKind::Ensure,
            request_id: heimdall_contract::ids::RequestId::parse(&format!("req-{n}")).unwrap(),
        };
        let hash = heimdall_contract::canonical::RequestHash([n as u8; 32]);
        let settled = state != heimdall_contract::OperationState::OutcomeUnknown;
        let op = OperationRecord {
            id: heimdall_contract::ids::OperationId::from_random_bytes(b),
            kind: OperationKind::Ensure,
            environment: heimdall_contract::ids::EnvironmentId::from_random_bytes([7; 16]),
            key: key.clone(),
            request_hash: hash,
            effect_class: EffectClass::Local,
            state,
            code: settled.then_some(ResultCode::UsageError),
            effect_status: if settled {
                EffectStatus::None
            } else {
                EffectStatus::Unknown
            },
            result: None,
            created_at: at,
            updated_at: at,
            cancellation: None,
            recovery: RecoveryMetadata::default(),
        };
        let idem = IdempotencyRecord {
            key,
            request_hash: hash,
            operation_id: op.id.clone(),
            created_at: at,
            expires_at: None,
        };
        (op, idem)
    }

    /// ⟨M08 W4-RF1, W4U-08; ADR-0014 §5.1⟩ The operations section lists the open and
    /// unresolved operations, then the last 20 settled ones, newest first, each mapped as the
    /// rest are: here an old unresolved operation and 25 settled ones a minute apart.
    #[test]
    fn the_last_twenty_settled_operations_are_listed_newest_first() {
        use heimdall_contract::OperationState;
        let scratch = Scratch::new();
        let paths = scratch.paths();
        let at = |n: u64| -> Timestamp { format!("2026-11-27T10:{n:02}:00Z").parse().unwrap() };
        let t0 = at(0);
        stopped_store(&paths, |tx| {
            let (op, idem) = stored_operation(100, t0, OperationState::OutcomeUnknown);
            tx.insert_operation(&op, &idem)?;
            for n in 1..=25 {
                let state = if n % 2 == 0 {
                    OperationState::Succeeded
                } else {
                    OperationState::Failed
                };
                let (op, idem) = stored_operation(n, at(n), state);
                tx.insert_operation(&op, &idem)?;
            }
            Ok(())
        });
        let StoreInput::Readable(contents) = read_store(&paths.state_dir).input else {
            panic!("the store was not read");
        };
        let listed: Vec<Option<Timestamp>> =
            contents.operations.iter().map(|o| o.created).collect();
        let mut wanted = vec![Some(t0)];
        wanted.extend((6..=25).rev().map(|n| Some(at(n))));
        assert_eq!(
            listed, wanted,
            "not the unresolved one, then the last 20 newest first"
        );
    }

    /// The `&str` constant `name` declares in `source` (`const NAME: &str = "value";`), or
    /// the constant it names in `alias` when its value is another constant.
    fn const_value(source: &str, name: &str, alias: &str) -> Option<String> {
        let decl = format!("const {name}: &str = ");
        let at = source.find(&decl)? + decl.len();
        let rhs = source[at..].split(';').next()?.trim();
        match rhs.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
            Some(value) => Some(value.to_owned()),
            None => const_value(alias, rhs.rsplit("::").next()?, alias),
        }
    }

    /// ⟨M08 W4-RF1, W4U-09⟩ Every finding code the doctor reports is a code of the bundle's
    /// enumeration, so a finding keeps its identity in the bundle: every `Finding` the doctor's
    /// own source builds (`code: <constant>.to_owned()` with a severity), its constant
    /// resolved in the doctor, the contract's `finding` module or `output`.
    #[test]
    fn every_doctor_finding_code_is_enumerated() {
        let doctor = include_str!("doctor_cmd.rs");
        let doctor = &doctor[..doctor.find("#[cfg(test)]").unwrap_or(doctor.len())];
        let contract = include_str!("../../contract/src/doctor.rs");
        let contract = &contract[contract.find("pub mod finding").unwrap()..];
        let lifecycle = include_str!("../../contract/src/lifecycle.rs");
        let output = include_str!("output.rs");
        let lines: Vec<&str> = doctor.lines().collect();
        let mut missing = Vec::new();
        let mut seen = 0;
        for (i, line) in lines.iter().enumerate() {
            let Some(path) = line
                .trim()
                .strip_prefix("code: ")
                .and_then(|r| r.strip_suffix(".to_owned(),"))
            else {
                continue;
            };
            if !lines[i + 1..(i + 4).min(lines.len())]
                .iter()
                .any(|l| l.trim().starts_with("severity:"))
            {
                continue;
            }
            seen += 1;
            let name = path.rsplit("::").next().unwrap();
            let value = match path.strip_suffix(name) {
                Some("finding::") => const_value(contract, name, lifecycle),
                Some("output::") => const_value(output, name, lifecycle),
                _ => const_value(doctor, name, lifecycle),
            };
            match value {
                Some(v) if FINDING_CODES.lookup(&v).is_some() => {}
                Some(v) => missing.push(format!("{path} = {v}")),
                None => missing.push(format!("{path}: not resolved")),
            }
        }
        assert!(seen >= 10, "the scan found {seen} findings");
        assert!(
            missing.is_empty(),
            "finding codes missing from the bundle's enumeration: {missing:?}"
        );
    }

    /// ⟨M08 W4-RF1, W4U-10⟩ A setting is exported only as its declared type: a value of
    /// another type under a declared key is withheld as free text.
    #[test]
    fn a_setting_whose_value_is_not_its_declared_type_is_withheld() {
        let mapped = setting(&RETENTION_CONFIG, "operations", Value::Safe(Safe::Count(5)));
        assert!(
            matches!(mapped.value, Value::Text(_)),
            "a count was exported under a duration's declaration: {:?}",
            mapped.value
        );
    }

    thread_local! {
        /// ⟨M08 W4-RF1, W4U-04⟩ This thread's writes cannot confirm owner-only permissions
        /// (as on a volume that keeps none).
        pub(super) static OWNER_ONLY_UNCONFIRMED: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
    }

    /// ⟨M08 W4-RF1, W4U-01⟩ A preview that cannot be shown whole (a write or flush error) is
    /// refused before the owner is asked, and nothing is written.
    #[test]
    fn a_failed_preview_is_refused_before_the_prompt() {
        let scratch = Scratch::new();
        let out = scratch.dir.path().join("bundle.txt");
        let args = Args {
            preview: false,
            out: Some(out.clone()),
            include_identifiers: false,
        };
        let before = scratch.snapshot();
        for json in [false, true] {
            let mut io = FakeIo::new(Some(base_report(serde_json::json!([]))), Answer::Yes);
            io.fail_show = true;
            let outcome = run_bundle(&scratch.ctx(json, true), &args, &mut io);
            assert_eq!(io.asked, 0, "the owner was asked after a failed preview");
            assert_eq!(outcome.exit, ExitCode::InteractionRequired);
            assert_eq!(outcome.env.data["error"]["effect_status"], "none");
            assert!(
                scratch.snapshot() == before,
                "a failed preview wrote something"
            );
        }
    }

    /// ⟨M08 W4-RF1, W4U-04⟩ The inverse map's permissions fail closed: where owner-only cannot
    /// be confirmed on the file just created, the write is refused before the bundle is
    /// written, and nothing is left (no final name, no temporary file); the effect is `none`.
    #[test]
    fn a_map_whose_owner_only_permissions_cannot_be_confirmed_is_never_written() {
        let scratch = Scratch::new();
        let out = scratch.dir.path().join("bundle.txt");
        let args = Args {
            preview: false,
            out: Some(out.clone()),
            include_identifiers: false,
        };
        let before = scratch.snapshot();
        OWNER_ONLY_UNCONFIRMED.with(|c| c.set(true));
        let mut io = FakeIo::new(Some(base_report(serde_json::json!([]))), Answer::Yes);
        let outcome = run_bundle(&scratch.ctx(false, true), &args, &mut io);
        OWNER_ONLY_UNCONFIRMED.with(|c| c.set(false));
        assert_eq!(io.asked, 1);
        assert_ne!(
            outcome.exit,
            ExitCode::Success,
            "written without owner-only"
        );
        assert_eq!(outcome.env.data["error"]["effect_status"], "none");
        let message = outcome.env.data["error"]["message"].as_str().unwrap();
        assert!(message.contains("owner-only"), "{message}");
        assert!(scratch.snapshot() == before, "something was left");
    }

    /// ⟨M08 W4-RF3b, item 9⟩ An `--out` name that is not valid UTF-8 is refused before anything
    /// is read or written, and the refusal names the cause: the rename that puts the files at
    /// their names takes names as text.
    #[test]
    fn an_out_name_that_is_not_utf8_is_refused_with_its_cause() {
        let scratch = Scratch::new();
        #[cfg(unix)]
        let name = {
            use std::os::unix::ffi::OsStrExt as _;
            std::ffi::OsStr::from_bytes(b"bundle-\xff.txt").to_os_string()
        };
        #[cfg(windows)]
        let name = {
            use std::os::windows::ffi::OsStringExt as _;
            // An unpaired surrogate: a name Windows accepts that is not UTF-16 text.
            std::ffi::OsString::from_wide(&[0x62, 0xD800])
        };
        let before = scratch.snapshot();
        let Err(refused) = Target::check(&scratch.dir.path().join(name)) else {
            panic!("an --out name that is not UTF-8 was accepted");
        };
        assert_eq!(refused.exit, ExitCode::Usage);
        let message = refused.env.data["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("valid UTF-8")
                && message.contains("a rename that takes names as text"),
            "the refusal does not name its cause: {message}"
        );
        assert!(scratch.snapshot() == before, "the refusal wrote");
    }

    /// ⟨M08 W4-RF3b, item 8⟩ A filesystem with no rename that never replaces a file: localenv's
    /// no-replace rename returns its "unsupported" error (its debug-only test seam, on this
    /// thread), and the confirmed write is refused with the message that says so, effect
    /// `none`. Nothing is left: neither name exists, and no temporary file stays.
    #[cfg(debug_assertions)]
    #[test]
    fn a_filesystem_without_the_no_replace_rename_is_refused_and_leaves_nothing() {
        let scratch = Scratch::new();
        let out = scratch.dir.path().join("bundle.txt");
        let args = Args {
            preview: false,
            out: Some(out.clone()),
            include_identifiers: false,
        };
        let before = scratch.snapshot();
        let was = heimdall_localenv::sys::fail_rename_noreplace_as_unsupported_for_test(true);
        let mut io = FakeIo::new(Some(base_report(serde_json::json!([]))), Answer::Yes);
        let outcome = run_bundle(&scratch.ctx(false, true), &args, &mut io);
        heimdall_localenv::sys::fail_rename_noreplace_as_unsupported_for_test(was);
        assert_eq!(io.asked, 1, "the owner was not asked");
        assert_ne!(
            outcome.exit,
            ExitCode::Success,
            "written without the rename"
        );
        assert_eq!(outcome.env.data["error"]["effect_status"], "none");
        let message = outcome.env.data["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(
                "this filesystem has no rename that never replaces a file, so nothing was \
                 written; write the bundle to a local disk, then copy it"
            ),
            "{message}"
        );
        assert!(
            !out.exists() && !inverse_map_path(&out).unwrap().exists(),
            "a file is at its name"
        );
        assert!(scratch.snapshot() == before, "something was left");
    }

    /// ⟨M08 W4-RF1, W4U-10⟩ A count is exported only as its declaration types it: a field the
    /// declaration does not name, or names as another type, is withheld (counted in the
    /// manifest), never written.
    #[test]
    fn a_count_without_a_count_declaration_is_withheld() {
        static PARTIAL: ViewDecl = ViewDecl {
            view: "TableCounts",
            schema: SchemaRef::None,
            fields: &[
                f("operations", "operations", Export::Count),
                f("events", "events", Export::Text),
            ],
        };
        let rows = vec![
            count_row(&PARTIAL, "operations", 3),
            count_row(&PARTIAL, "events", 4),
            count_row(&PARTIAL, "grants", 5),
        ];
        assert!(matches!(rows[0].count, Value::Safe(Safe::Count(3))));
        assert!(
            matches!(rows[1].count, Value::Text(_)),
            "a text field's count"
        );
        assert!(
            matches!(rows[2].count, Value::Text(_)),
            "an undeclared count"
        );
        let mut input = collect(&Scratch::new().paths(), None);
        input.store = StoreInput::Readable(StoreContents {
            schema_version: 1,
            integrity: code("ok"),
            rows,
            operations: Vec::new(),
        });
        let doc = files(&built(&input, false));
        let written = doc["store.json"]["rows"].to_string();
        assert!(
            !written.contains(":4") && !written.contains(":5"),
            "{written}"
        );
        assert!(doc["manifest.json"]["withheld"]["store.rows.count"] == 2);
    }
}
