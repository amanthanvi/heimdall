//! M03 wave 2 (U8): managed sections in P, the preference, the `state_dir` refusal and the
//! client-aware `Include` expansion (m03-plan U8 "Tests"; ADR-0008 D10, D8 items 3 and 6;
//! ADR-0007 §4, §12.34 items 3 and 6).
//!
//! Cargo test target `integration_projection_managed`, hosted by `heimdall-localenv`.
//!
//! * The renderer's goldens (`heimdall_sshconf::render`): the D10 item 1 order with each
//!   identity form, the Windows pipe form, the owned-master path, and the M02 bytes of an
//!   existing-access alias.
//! * The preview (`LocalProjection::preview`) with a fake `ManagedPairSource`: a pair whose
//!   preference is `managed_certificate` renders its managed section with the slot paths of
//!   the one path function (`content::managed_slot_paths`, reading R7), shows it in the
//!   diff, needs the owner's decision, and discloses `slot_free`; nothing is written until
//!   the apply.
//! * Ordinary `ssh` through P (Unix): a scratch `-F` user configuration that includes the
//!   product's P (written by the product's own preview and apply), a `LoopbackSshd` that
//!   trusts a disposable CA, and a disposable `ssh-agent` standing in for the environment
//!   endpoint with the slot key and its certificate. The decoy agent at `SSH_AUTH_SOCK`
//!   is never contacted (ADR-0007 §9).
//!
//! Every key, CA and agent is generated per run in scratch and removed with it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use heimdall_app::ports::{ProjectionWriter, StageSink};
use heimdall_contract::doctor::{FindingSeverity, finding};
use heimdall_contract::ids::{AccountName, DestinationId, EnvironmentId, IdentityId};
use heimdall_contract::managed::ExistingConnectionsMode;
use heimdall_contract::provider::{EndpointKind, EndpointRef, IdentitySelection};
use heimdall_contract::setup::{PreviewIntent, ProjectionItem};
use heimdall_domain::operation::LocalReceipt;
use heimdall_domain::projection::{
    FileRole, ItemCommit, ManagedAliasSpec, ProjectionPlan, ProjectionSpec, StepContentView,
};
#[cfg(unix)]
use heimdall_localenv::env::Env;
use heimdall_localenv::env::Platform;
use heimdall_localenv::paths::SshPaths;
use heimdall_localenv::projection::content::{
    SlotPathRefused, checked_mux_path, managed_mux_path, managed_slot_paths, slot_component,
};
use heimdall_localenv::projection::plan::{
    DEADLINE_GRACEFUL_EXCLUSIVE, DEADLINE_GRACEFUL_NOT_EXCLUSIVE, DEADLINE_STRICT_EXCLUSIVE,
    DEADLINE_STRICT_NOT_EXCLUSIVE, deadline_wording, slot_free_command,
};
use heimdall_localenv::projection::{
    HelperRouteSpec, LocalProjection, ManagedPairSource, ManagedSectionSpec, ProjectionConfig,
    PublicKeySource, StateDirMissing,
};
use heimdall_sshconf::render::{
    AliasName, DEFAULT_MANAGED_IDENTITY_FORM, HostName, ManagedAlias, ManagedIdentityForm,
    PathStyle, RenderError, RenderPath, Section, render_managed, render_sections,
};
#[cfg(unix)]
use heimdall_testkit::home::ClientKind;
use heimdall_testkit::home::ScratchHome;

// --- fixtures -------------------------------------------------------------------------------

/// Synthetic public keys by identity (preview only).
#[derive(Default)]
struct KeyBook(
    Mutex<BTreeMap<String, String>>,
    Mutex<BTreeMap<String, Vec<String>>>,
);

impl PublicKeySource for KeyBook {
    fn public_key(&self, identity: &IdentityId) -> Option<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(identity.as_str())
            .cloned()
    }

    fn catalog_host_keys(&self, alias: &ManagedAliasSpec) -> Result<Vec<String>, String> {
        Ok(self
            .1
            .lock()
            .unwrap()
            .get(&alias.alias)
            .cloned()
            .unwrap_or_else(|| vec![PIN_A.into()]))
    }
}

/// The fake preference source: the managed section of each managed alias, and (⟨M06 W5
/// `w5n`⟩) the route helper of each alias whose destination has several routes.
#[derive(Default)]
struct Managed(
    Mutex<BTreeMap<String, ManagedSectionSpec>>,
    Mutex<BTreeMap<String, HelperRouteSpec>>,
);

impl ManagedPairSource for Managed {
    fn managed_section(
        &self,
        alias: &ManagedAliasSpec,
    ) -> Result<Option<ManagedSectionSpec>, String> {
        Ok(self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&alias.alias)
            .cloned())
    }

    fn helper_route(&self, alias: &ManagedAliasSpec) -> Result<Option<HelperRouteSpec>, String> {
        Ok(self
            .1
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&alias.alias)
            .cloned())
    }

    fn routes_need_helper(&self, alias: &ManagedAliasSpec) -> Result<bool, String> {
        Ok(self
            .1
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&alias.alias))
    }
}

/// A synthetic `ssh-ed25519` public key line over 32 random bytes (no private key).
fn synthetic_public_key() -> String {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).unwrap();
    let mut blob = Vec::new();
    blob.extend(11u32.to_be_bytes());
    blob.extend(b"ssh-ed25519");
    blob.extend(32u32.to_be_bytes());
    blob.extend(raw);
    format!("ssh-ed25519 {}", b64(&blob))
}

fn b64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The scratch world of one preview test.
struct Fx {
    home: ScratchHome,
    keys: Arc<KeyBook>,
    managed: Arc<Managed>,
    env: EnvironmentId,
}

impl Fx {
    fn new() -> Fx {
        let home = ScratchHome::new();
        std::fs::create_dir(home.root.join("etc-ssh")).unwrap();
        Fx {
            home,
            keys: Arc::default(),
            managed: Arc::default(),
            env: EnvironmentId::from_random_bytes([5; 16]),
        }
    }

    /// The writer's configuration; `source` adds the managed preference source.
    fn config(&self, source: bool) -> ProjectionConfig {
        let paths = SshPaths::with_test_override(
            self.home.git_home.clone(),
            self.home.root.join("etc-ssh"),
        );
        let mut c = ProjectionConfig::new(paths, Platform::current(), self.home.config_dir.clone())
            .with_state_dir(self.home.state_dir.clone());
        let keys: Arc<dyn PublicKeySource> = self.keys.clone();
        c.keys = Some(keys);
        if source {
            let managed: Arc<dyn ManagedPairSource> = self.managed.clone();
            c.managed = Some(managed);
        }
        c
    }

    fn writer(&self, source: bool) -> LocalProjection {
        LocalProjection::writing(self.config(source)).unwrap()
    }

    /// An alias's spec (`port` 22 renders no `Port`).
    fn alias(
        &self,
        name: &str,
        hostname: &str,
        port: Option<u16>,
        account: &str,
    ) -> ManagedAliasSpec {
        let identity = IdentityId::from_random_bytes([name.len() as u8; 16]);
        self.keys
            .0
            .lock()
            .unwrap()
            .insert(identity.as_str().to_owned(), synthetic_public_key());
        ManagedAliasSpec {
            alias: name.to_owned(),
            destination: DestinationId::parse(&format!("dst-{name}")).unwrap(),
            hostname: hostname.to_owned(),
            port,
            account: AccountName::parse(account).unwrap(),
            identity,
            endpoint: None,
            key_file: self
                .home
                .config_dir
                .join("keys")
                .join(format!("{name}.pub"))
                .to_str()
                .unwrap()
                .to_owned(),

            jump_alias: None,
        }
    }

    /// The environment endpoint of this platform's fixture (a scratch socket path, or a
    /// stable pipe name with the installation token).
    fn environment_endpoint(&self, token: &str) -> EndpointRef {
        if cfg!(windows) {
            EndpointRef {
                kind: EndpointKind::NamedPipe,
                locator: format!(r"\\.\pipe\heimdall-{token}-signing"),
            }
        } else {
            EndpointRef {
                kind: EndpointKind::UnixSocket,
                locator: self
                    .home
                    .root
                    .join("run")
                    .join("signing.sock")
                    .to_str()
                    .unwrap()
                    .to_owned(),
            }
        }
    }

    /// Make `spec`'s pair prefer `managed_certificate`, with its slot under the scratch
    /// state directory (the provisional `data_dir`, U8-Q2).
    fn prefer_managed(&self, spec: &ManagedAliasSpec, endpoint: EndpointRef) -> ManagedSectionSpec {
        let slot = managed_slot_paths(&self.home.state_dir, &spec.destination).unwrap();
        let section = ManagedSectionSpec {
            environment_endpoint: endpoint,
            key_pub: slot.key_pub,
            cert_pub: slot.cert_pub,
            control_path: None,
        };
        self.managed
            .0
            .lock()
            .unwrap()
            .insert(spec.alias.clone(), section.clone());
        section
    }

    fn spec(&self, aliases: Vec<ManagedAliasSpec>) -> ProjectionSpec {
        ProjectionSpec {
            environment: self.env.clone(),
            aliases,
            record: None,
            consent: heimdall_domain::projection::ConsentRecord::default(),
            generation_floor: 0,
            retired_paths: Vec::new(),
        }
    }

    fn p(&self) -> PathBuf {
        self.home.config_dir.join("ssh_config")
    }
}

fn apply_intent() -> PreviewIntent {
    PreviewIntent::Apply {
        include_git: false,
        distribution: None,
        items: Default::default(),
    }
}

/// P's planned bytes in `plan` (its whole-file step).
fn planned_p(plan: &ProjectionPlan) -> String {
    let step = plan
        .files
        .iter()
        .find(|s| s.role == FileRole::ManagedSsh)
        .expect("a P step");
    match step.content.view() {
        StepContentView::Whole { bytes } => String::from_utf8(bytes.to_vec()).unwrap(),
        other => panic!("P is written whole: {other:?}"),
    }
}

/// The section of `alias` in P's text (from `Host <alias>` to the next section).
fn section_of<'a>(p: &'a str, alias: &str) -> &'a str {
    let start = p.find(&format!("\nHost {alias}\n")).expect("the section") + 1;
    let rest = &p[start..];
    let end = rest[1..].find("\nHost ").map_or(rest.len(), |i| i + 2);
    &rest[..end]
}

/// A test sink: receipts and commits in memory.
#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<ItemCommit>>>);

impl StageSink for Sink {
    fn append(&mut self, _receipt: &LocalReceipt) -> Result<(), heimdall_app::ports::SinkError> {
        Ok(())
    }
    fn commit_item(&mut self, commit: ItemCommit) -> Result<(), heimdall_app::ports::SinkError> {
        self.0.lock().unwrap().push(commit);
        Ok(())
    }
}

fn unix(path: &str) -> RenderPath {
    RenderPath::unix(Path::new(path)).unwrap()
}

fn managed_section(alias: &str, control_path: Option<RenderPath>) -> Section {
    Section::ManagedCertificate {
        alias: AliasName::parse(alias).unwrap(),
        hostname: HostName::parse("work.example.invalid").unwrap(),
        port: Some(2222),
        user: "deploy".to_owned(),
        endpoint: unix("/run/user/1000/heimdall/signing.sock"),
        key_pub: unix("~/.local/state/heimdall/managed/dst-work/key.pub"),
        cert: unix("~/.local/state/heimdall/managed/dst-work/cert.pub"),
        control_path,
    }
}

// --- the renderer ---------------------------------------------------------------------------

/// m03-plan U8: P renders a managed alias in D10 item 1's order with the slot paths and
/// `ControlPath none`, with each identity form's lines (reading R4), the default being the
/// INT-Q10 form; through the preview, the paths are the one slot path function's.
#[test]
fn p_renders_managed_alias_with_slot_paths_and_control_none() {
    let route = "Host work\n    HostName work.example.invalid\n    Port 2222\n    User deploy\n    \
                 IdentityAgent \"/run/user/1000/heimdall/signing.sock\"\n    IdentitiesOnly yes\n";
    let key = "    IdentityFile \"~/.local/state/heimdall/managed/dst-work/key.pub\"\n";
    let cert_id = "    IdentityFile \"~/.local/state/heimdall/managed/dst-work/cert.pub\"\n";
    let cert_file = "    CertificateFile \"~/.local/state/heimdall/managed/dst-work/cert.pub\"\n";
    let tail = "    ControlMaster no\n    ControlPath none\n";
    let header = "# heimdall managed ssh configuration (generated; do not edit)\n\n";
    for (form, identity) in [
        (
            ManagedIdentityForm::D10AsWritten,
            format!("{key}{cert_file}"),
        ),
        (
            ManagedIdentityForm::CertificateAsIdentityFile,
            cert_id.to_owned(),
        ),
        (
            ManagedIdentityForm::CertificateAsIdentityFileAndCertificateFile,
            format!("{cert_id}{cert_file}"),
        ),
    ] {
        let bytes =
            render_sections(&[managed_section("work", None)], PathStyle::Unix, form).unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            format!("{header}{route}{identity}{tail}"),
            "{}",
            form.as_str()
        );
    }
    assert_eq!(
        DEFAULT_MANAGED_IDENTITY_FORM,
        ManagedIdentityForm::CertificateAsIdentityFile,
        "INT-Q10's decision"
    );
    assert_eq!(
        ManagedIdentityForm::select(None),
        DEFAULT_MANAGED_IDENTITY_FORM
    );

    // A Windows file: the environment pipe is written `//./pipe/…`, never `\\.\pipe\`.
    let windows = Section::ManagedCertificate {
        alias: AliasName::parse("work").unwrap(),
        hostname: HostName::parse("work.example.invalid").unwrap(),
        port: None,
        user: "deploy".to_owned(),
        endpoint: RenderPath::pipe(r"\\.\pipe\heimdall-0a1b2c3d-signing").unwrap(),
        key_pub: RenderPath::windows(Path::new(
            r"C:\Users\fx\AppData\Local\heimdall\state\managed\dst-work\key.pub",
        ))
        .unwrap(),
        cert: RenderPath::windows(Path::new(
            r"C:\Users\fx\AppData\Local\heimdall\state\managed\dst-work\cert.pub",
        ))
        .unwrap(),
        control_path: None,
    };
    let text = String::from_utf8(
        render_sections(
            &[windows],
            PathStyle::Windows,
            DEFAULT_MANAGED_IDENTITY_FORM,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(
        text.contains("    IdentityAgent \"//./pipe/heimdall-0a1b2c3d-signing\"\n"),
        "{text}"
    );
    assert!(
        text.contains(
            "IdentityFile \"C:/Users/fx/AppData/Local/heimdall/state/managed/dst-work/cert.pub\""
        ),
        "{text}"
    );
    assert!(!text.contains('\\'), "{text}");
    // A pipe is never a key or certificate file; a pipe never goes into a Unix file.
    let mut bad = managed_section("work", None);
    if let Section::ManagedCertificate { cert, .. } = &mut bad {
        *cert = RenderPath::pipe("x").unwrap();
    }
    assert!(render_sections(&[bad], PathStyle::Windows, DEFAULT_MANAGED_IDENTITY_FORM).is_err());

    // Through the preview: the slot paths are `managed_slot_paths`'s, home-relative when
    // under the home (here the state directory is outside it, so absolute).
    let fx = Fx::new();
    let spec = fx.alias("work", "work.example.invalid", Some(2222), "deploy");
    let section = fx.prefer_managed(&spec, fx.environment_endpoint("0a1b2c3d"));
    let plan = fx
        .writer(true)
        .preview(&fx.spec(vec![spec.clone()]), &apply_intent())
        .unwrap();
    let p = planned_p(&plan);
    let text = section_of(&p, "work");
    let slot = managed_slot_paths(&fx.home.state_dir, &spec.destination).unwrap();
    assert_eq!(slot.cert_pub, section.cert_pub);
    let shown = |p: &Path| p.to_str().unwrap().replace('\\', "/");
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let keyword = |l: &str| l.split(' ').next().unwrap().to_owned();
    assert_eq!(
        lines.iter().map(|l| keyword(l)).collect::<Vec<_>>(),
        [
            "Host",
            "HostName",
            "Port",
            "User",
            "IdentityAgent",
            "IdentitiesOnly",
            "IdentityFile",
            "ControlMaster",
            "ControlPath",
            "HostKeyAlias",
            "UserKnownHostsFile",
            "GlobalKnownHostsFile",
            "KnownHostsCommand",
            "StrictHostKeyChecking",
            "VerifyHostKeyDNS",
            "UpdateHostKeys",
            "CheckHostIP",
        ],
        "{text}"
    );
    assert!(
        lines.contains(&format!("IdentityFile \"{}\"", shown(&slot.cert_pub)).as_str()),
        "{text}"
    );
    assert!(lines.contains(&"ControlPath none"), "{text}");
    assert!(
        !text.contains(&shown(Path::new(&spec.key_file))),
        "no existing-access key for a managed alias"
    );
    assert!(
        plan.files.iter().all(|s| s.path != spec.key_file),
        "a managed alias writes no M02 key file"
    );
}

/// ADR-0008 D8 item 3: once owned masters are enabled, P renders the slot's stable mux
/// path (`<runtime_dir>/mux/<destination-id>`); a Windows file refuses it (M-F7), and a
/// path beyond the socket limit is `mux_path_too_long`.
#[test]
fn p_renders_owned_master_control_path_when_enabled() {
    let dest = DestinationId::parse("dst-work").unwrap();
    let mux = managed_mux_path(Path::new("/run/user/1000/heimdall"), &dest).unwrap();
    assert_eq!(mux, Path::new("/run/user/1000/heimdall/mux/dst-work"));
    // ⟨wave-2 Windows native run⟩ The mux path is a Unix runtime path, rendered only into a
    // Unix P: on a Windows host `Path::join` writes `\` into it, which `RenderPath::unix`
    // refuses (owned multiplexing is unavailable on Windows, D8, M-F7; the refusal of a
    // mux path in a Windows file is asserted below on every host).
    if cfg!(unix) {
        let bytes = render_sections(
            &[managed_section(
                "work",
                Some(RenderPath::unix(&mux).unwrap()),
            )],
            PathStyle::Unix,
            DEFAULT_MANAGED_IDENTITY_FORM,
        )
        .unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.ends_with(
                "    ControlMaster no\n    ControlPath \"/run/user/1000/heimdall/mux/dst-work\"\n"
            ),
            "{text}"
        );
        assert!(!text.contains("ControlPath none"));
    } else {
        assert!(
            RenderPath::unix(&mux).is_err(),
            "a Windows-built path is never a Unix render path"
        );
    }
    // `%` in the path is escaped like every rendered path.
    let pct = render_sections(
        &[managed_section("work", Some(unix("/run/h%e/mux/dst-work")))],
        PathStyle::Unix,
        DEFAULT_MANAGED_IDENTITY_FORM,
    )
    .unwrap();
    assert!(
        String::from_utf8(pct)
            .unwrap()
            .contains("ControlPath \"/run/h%%e/mux/dst-work\"")
    );
    // Windows: owned masters are unavailable, so a mux path is never rendered there.
    let windows = Section::ManagedCertificate {
        alias: AliasName::parse("work").unwrap(),
        hostname: HostName::parse("h").unwrap(),
        port: None,
        user: "deploy".to_owned(),
        endpoint: RenderPath::pipe("heimdall-t-signing").unwrap(),
        key_pub: RenderPath::windows(Path::new("C:/s/key.pub")).unwrap(),
        cert: RenderPath::windows(Path::new("C:/s/cert.pub")).unwrap(),
        control_path: Some(RenderPath::windows(Path::new("C:/s/mux")).unwrap()),
    };
    assert_eq!(
        render_sections(
            &[windows],
            PathStyle::Windows,
            DEFAULT_MANAGED_IDENTITY_FORM
        ),
        Err(RenderError::RefusedValue("control_path"))
    );
    // The socket-path limit (the M02 SUN_LEN lesson).
    let long = PathBuf::from(format!("/{}", "r".repeat(120)));
    assert_eq!(
        checked_mux_path(&long, &dest),
        Err(heimdall_contract::envelope::reason::MUX_PATH_TOO_LONG)
    );
    assert!(checked_mux_path(Path::new("/run/h"), &dest).is_ok());
    // Through the preview: the source's control path is rendered.
    let fx = Fx::new();
    let spec = fx.alias("work", "work.example.invalid", None, "deploy");
    let mut section = fx.prefer_managed(&spec, fx.environment_endpoint("t"));
    section.control_path =
        Some(managed_mux_path(&fx.home.root.join("run"), &spec.destination).unwrap());
    fx.managed
        .0
        .lock()
        .unwrap()
        .insert("work".to_owned(), section);
    if cfg!(unix) {
        let plan = fx
            .writer(true)
            .preview(&fx.spec(vec![spec]), &apply_intent())
            .unwrap();
        let p = planned_p(&plan);
        assert!(
            section_of(&p, "work").contains("/run/mux/dst-work\"\n"),
            "{p}"
        );
    }
}

/// The slot path function refuses a destination ID that is not one safe path component
/// (U8-Q3): traversal, an NTFS stream, a trailing dot, a device name, upper case.
#[test]
fn slot_paths_refuse_unsafe_destination_ids() {
    let id = |s: &str| DestinationId::parse(s).unwrap();
    for bad in [
        "..", ".hidden", "a:b", "work.", "NUL", "nul.txt", "Work", "com1",
    ] {
        assert_eq!(slot_component(&id(bad)), Err(SlotPathRefused), "{bad}");
        assert!(
            managed_slot_paths(Path::new("/d"), &id(bad)).is_err(),
            "{bad}"
        );
    }
    let ok = managed_slot_paths(Path::new("/d"), &id("dst-work_1.a")).unwrap();
    assert_eq!(ok.dir, Path::new("/d/managed/dst-work_1.a"));
    assert_eq!(ok.key_pub, Path::new("/d/managed/dst-work_1.a/key.pub"));
    assert_eq!(ok.cert_pub, Path::new("/d/managed/dst-work_1.a/cert.pub"));
}

/// m03-plan U8 (golden regression): an existing-access alias renders exactly the M02
/// bytes, alone or beside a managed section, and a preview whose preference source names
/// no managed pair plans the same P and the same plan digest as M02's writer.
#[test]
fn existing_access_aliases_render_byte_identical_to_m02() {
    let alpha = ManagedAlias {
        alias: AliasName::parse("alpha").unwrap(),
        hostname: HostName::parse("10.0.0.1").unwrap(),
        port: Some(2200),
        user: "deploy".to_owned(),
        identity_agent: Some(unix("/run/agent.sock")),
        identity_files: vec![unix("~/.config/heimdall/keys/k.pub")],
        identities_only: true,
    };
    // M02's bytes, as committed at the M02 exit (ADR-0007 §4).
    let golden = "# heimdall managed ssh configuration (generated; do not edit)\n\nHost alpha\n    \
                  HostName 10.0.0.1\n    Port 2200\n    User deploy\n    IdentityAgent \
                  \"/run/agent.sock\"\n    IdentityFile \"~/.config/heimdall/keys/k.pub\"\n    \
                  IdentitiesOnly yes\n";
    let m02 = render_managed(std::slice::from_ref(&alpha), PathStyle::Unix).unwrap();
    assert_eq!(String::from_utf8(m02.clone()).unwrap(), golden);
    for form in ManagedIdentityForm::ALL {
        let sections = render_sections(
            &[Section::ExistingAccess(alpha.clone())],
            PathStyle::Unix,
            form,
        )
        .unwrap();
        assert_eq!(sections, m02, "{}", form.as_str());
        let mixed = render_sections(
            &[
                managed_section("work", None),
                Section::ExistingAccess(alpha.clone()),
            ],
            PathStyle::Unix,
            form,
        )
        .unwrap();
        let mixed = String::from_utf8(mixed).unwrap();
        assert!(
            mixed.starts_with(golden),
            "the existing section's bytes are M02's: {mixed}"
        );
        assert!(
            !section_of(&mixed, "alpha").contains("Control"),
            "no new directive for it"
        );
    }
    // Through the preview: a source that names no managed pair changes nothing.
    let fx = Fx::new();
    let spec = fx.spec(vec![
        fx.alias("alpha", "alpha.example.invalid", None, "deploy"),
        fx.alias("beta", "beta.example.invalid", Some(2222), "deploy"),
    ]);
    let m02_plan = LocalProjection::new(fx.config(false))
        .preview(&spec, &apply_intent())
        .unwrap();
    let m03_plan = fx.writer(true).preview(&spec, &apply_intent()).unwrap();
    assert_eq!(planned_p(&m02_plan), planned_p(&m03_plan));
    assert_eq!(m02_plan.view.plan_digest, m03_plan.view.plan_digest);
    assert_eq!(m02_plan.view.findings, m03_plan.view.findings);
}

/// ADR-0008 D10 item 2, §17.4 item 12: the `ApplyProjection` preview of a managed alias
/// says that ordinary `ssh <alias>` needs a held slot and names the command that holds
/// one; the diff shows the managed section, and the change needs the owner's decision.
#[test]
fn apply_preview_discloses_slot_free_ordinary_ssh() {
    let fx = Fx::new();
    let work = fx.alias("work", "work.example.invalid", None, "deploy");
    let plain = fx.alias("plain", "plain.example.invalid", None, "deploy");
    fx.prefer_managed(&work, fx.environment_endpoint("t"));
    let plan = fx
        .writer(true)
        .preview(&fx.spec(vec![work.clone(), plain]), &apply_intent())
        .unwrap();
    let slot_free: Vec<_> = plan
        .view
        .findings
        .iter()
        .filter(|f| f.code == finding::SLOT_FREE)
        .collect();
    assert_eq!(
        slot_free.len(),
        1,
        "one disclosure, for the managed alias only"
    );
    let f = slot_free[0];
    assert_eq!(f.severity, FindingSeverity::Info);
    assert_eq!(f.subject.id.as_deref(), Some(work.destination.as_str()));
    assert!(f.message.contains("ordinary `ssh work`"), "{}", f.message);
    assert!(
        f.message.contains(&slot_free_command("work")),
        "{}",
        f.message
    );
    assert_eq!(
        slot_free_command("work"),
        "heimdall run --profile <profile> -- ssh work"
    );
    // The decision shows the managed section in its diff.
    let summary = plan.summary.as_ref().expect("a decision is required");
    assert!(plan.view.consent.decision_required);
    assert!(summary.added_aliases.contains(&"work".to_owned()));
    assert!(
        summary.diff_text.contains("+    ControlPath none"),
        "{}",
        summary.diff_text
    );
    assert!(summary.diff_text.contains("+    IdentitiesOnly yes"));
}

/// The managed section is a pending projection until `setup apply`: the preview plans it
/// and writes nothing; the apply (consented through M02's `ApplyProjection`) renders it
/// into P. (`ensure`'s `projection_pending` refusal meanwhile is U0b row 9's.)
#[test]
fn projection_pending_until_setup_apply() {
    let fx = Fx::new();
    let spec = fx.alias("work", "work.example.invalid", None, "deploy");
    fx.prefer_managed(&spec, fx.environment_endpoint("t"));
    let writer = fx.writer(true);
    let plan = writer
        .preview(&fx.spec(vec![spec]), &apply_intent())
        .unwrap();
    assert!(!fx.p().exists(), "the preview writes nothing");
    assert!(planned_p(&plan).contains("Host work\n"));
    let sink = Sink::default();
    let r = writer.apply(&plan.intent(), &mut sink.clone()).unwrap();
    assert!(
        matches!(
            r.items.as_slice(),
            [heimdall_app::ports::ItemOutcome::Applied {
                item: ProjectionItem::Ssh,
                ..
            }]
        ),
        "{:?}",
        r.items
    );
    let p = std::fs::read_to_string(fx.p()).unwrap();
    assert_eq!(p, planned_p(&plan));
    assert!(section_of(&p, "work").contains("ControlPath none"));
    let user = std::fs::read_to_string(&fx.home.user_config).unwrap();
    assert!(user.contains("Include \""), "B was inserted: {user}");
    assert_eq!(sink.0.lock().unwrap().len(), 1, "one item committed");
}

/// ADR-0008 D10 item 1: the Windows environment pipe name P renders carries the
/// installation token (`//./pipe/heimdall-<token>-signing`), so P names the live pipe
/// exactly while the token is the runtime's. ⟨§17.21 item 8⟩ The token is stable per
/// installation (`Txn::windows_pipe_token`), so a runtime restart changes neither: round
/// 1's `windows_token_change_makes_p_stale_and_ensure_projection_pending` is replaced by
/// the runtime's `windows_pipe_token_stable_across_runtime_restart` (every host) and
/// `windows_native_restart_p_still_names_live_pipe_ensure_not_projection_pending`
/// (Windows-native) in `integration_runtime_m03`. The renderer row runs on every
/// platform.
#[test]
fn windows_environment_pipe_renders_installation_token() {
    let render = |token: &str| {
        let section = Section::ManagedCertificate {
            alias: AliasName::parse("work").unwrap(),
            hostname: HostName::parse("h").unwrap(),
            port: None,
            user: "deploy".to_owned(),
            endpoint: RenderPath::pipe(&format!(r"\\.\pipe\heimdall-{token}-signing")).unwrap(),
            key_pub: RenderPath::windows(Path::new("C:/s/key.pub")).unwrap(),
            cert: RenderPath::windows(Path::new("C:/s/cert.pub")).unwrap(),
            control_path: None,
        };
        String::from_utf8(
            render_sections(
                &[section],
                PathStyle::Windows,
                DEFAULT_MANAGED_IDENTITY_FORM,
            )
            .unwrap(),
        )
        .unwrap()
    };
    let (a, again, b) = (render("tokena"), render("tokena"), render("tokenb"));
    assert_eq!(a, again, "the same token renders the same P");
    assert_ne!(a, b, "another token would be another P");
    assert!(
        a.contains("//./pipe/heimdall-tokena-signing")
            && b.contains("//./pipe/heimdall-tokenb-signing")
    );
}

/// ADR-0008 D8 item 6 (F15): the deadline wording follows the identity selection: only
/// `exclusive` gets the unqualified text; `not_exclusive` and `undetermined` name the
/// identities Heimdall does not control. Both `existing` modes.
#[test]
fn deadline_wording_follows_identity_selection() {
    use ExistingConnectionsMode::{Graceful, Strict};
    use IdentitySelection::{Exclusive, NotExclusive, Undetermined};
    assert_eq!(
        DEADLINE_GRACEFUL_EXCLUSIVE,
        "New connections stop at the deadline; existing sessions may stay connected."
    );
    assert_eq!(
        DEADLINE_GRACEFUL_NOT_EXCLUSIVE,
        "New connections through Heimdall's key stop at the deadline. Your other configured \
         identities for this host are not controlled; existing sessions may stay connected."
    );
    assert_eq!(
        deadline_wording(Exclusive, Graceful),
        DEADLINE_GRACEFUL_EXCLUSIVE
    );
    assert_eq!(
        deadline_wording(NotExclusive, Graceful),
        DEADLINE_GRACEFUL_NOT_EXCLUSIVE
    );
    assert_eq!(
        deadline_wording(Undetermined, Graceful),
        DEADLINE_GRACEFUL_NOT_EXCLUSIVE
    );
    assert_eq!(
        deadline_wording(Exclusive, Strict),
        DEADLINE_STRICT_EXCLUSIVE
    );
    assert_eq!(
        deadline_wording(NotExclusive, Strict),
        DEADLINE_STRICT_NOT_EXCLUSIVE
    );
    assert_eq!(
        deadline_wording(Undetermined, Strict),
        DEADLINE_STRICT_NOT_EXCLUSIVE
    );
    assert_eq!(
        DEADLINE_STRICT_EXCLUSIVE,
        "Connections Heimdall started are closed at the deadline."
    );
    for text in [
        DEADLINE_GRACEFUL_NOT_EXCLUSIVE,
        DEADLINE_STRICT_NOT_EXCLUSIVE,
    ] {
        assert!(text.contains("not controlled"), "{text}");
    }
}

// --- M02 residuals ---------------------------------------------------------------------------

/// ADR-0007 §12.34 item 6 (m02-exit §7): a writer a runtime wires is refused without a
/// state directory, so no edit of the owner's files can run without the original's
/// snapshot; with one, the first edit copies the original.
#[test]
fn writing_projection_config_without_state_dir_refused() {
    let fx = Fx::new();
    let mut without = fx.config(false);
    without.state_dir = None;
    assert_eq!(
        LocalProjection::writing(without).err(),
        Some(StateDirMissing)
    );
    // With a state directory: the writer exists, and its first edit of the user file
    // takes the snapshot first.
    std::fs::write(&fx.home.user_config, "Host other\n    User x\n").unwrap();
    let writer = LocalProjection::writing(fx.config(false)).unwrap();
    let spec = fx.spec(vec![fx.alias(
        "alpha",
        "alpha.example.invalid",
        None,
        "deploy",
    )]);
    let plan = writer.preview(&spec, &apply_intent()).unwrap();
    writer.apply(&plan.intent(), &mut Sink::default()).unwrap();
    let backups: Vec<_> = std::fs::read_dir(fx.home.state_dir.join("backups"))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(backups.len(), 1, "the original was copied before the edit");
    assert_eq!(
        std::fs::read(backups[0].path()).unwrap(),
        b"Host other\n    User x\n"
    );
}

/// ADR-0007 §12.34 item 3 (m02-exit §7): an `Include` the selected client would not
/// expand adds no candidate endpoint. OpenSSH 9.6p1 takes `${VAR}` in `Include`
/// literally, so the expanded file's `IdentityAgent` is not a candidate for it; 10.5p1
/// expands it; a client whose behaviour is not settled (unknown, or 9.5p2's unrecorded
/// fact) gets both readings, so a candidate is never hidden; M02's function is unchanged.
#[cfg(unix)]
#[test]
fn identity_agent_references_follow_client_include_behaviour() {
    use heimdall_localenv::agents::{
        EndpointLocator, identity_agent_references, identity_agent_references_for_client,
    };
    use heimdall_sshconf::eval::OpenSshVersion;
    let fx = Fx::new();
    let dir = fx.home.root.join("inc");
    std::fs::create_dir(&dir).unwrap();
    let expanded_sock = fx.home.root.join("expanded.sock");
    std::fs::write(
        dir.join("agents.conf"),
        format!("Host *\n  IdentityAgent {}\n", expanded_sock.display()),
    )
    .unwrap();
    // The literal reading names `~/.ssh/${HM_U8_INC}/agents.conf`: make it exist too, with
    // its own candidate, so each reading's candidate is distinguishable.
    let literal_dir = fx.home.ssh_dir.join("${HM_U8_INC}");
    std::fs::create_dir(&literal_dir).unwrap();
    let literal_sock = fx.home.root.join("literal.sock");
    std::fs::write(
        literal_dir.join("agents.conf"),
        format!("Host *\n  IdentityAgent {}\n", literal_sock.display()),
    )
    .unwrap();
    std::fs::write(&fx.home.user_config, "Include ${HM_U8_INC}/agents.conf\n").unwrap();
    let paths =
        SshPaths::with_test_override(fx.home.git_home.clone(), fx.home.root.join("etc-ssh"));
    let env = Env::from_vars([("HM_U8_INC", dir.clone().into_os_string())]);
    let candidates = |client: Option<OpenSshVersion>| -> Vec<EndpointLocator> {
        identity_agent_references_for_client(&env, &paths, Platform::current(), client)
            .into_iter()
            .map(|(l, _)| l)
            .collect()
    };
    let v = |major, minor, p| OpenSshVersion {
        major,
        minor,
        portable: Some(p),
    };
    let expanded = EndpointLocator::UnixSocket(expanded_sock);
    let literal = EndpointLocator::UnixSocket(literal_sock);
    assert_eq!(
        candidates(Some(v(9, 6, 1))),
        std::slice::from_ref(&literal),
        "9.6p1: literal"
    );
    assert_eq!(
        candidates(Some(v(10, 5, 1))),
        std::slice::from_ref(&expanded),
        "10.5p1: expanded"
    );
    for unsettled in [None, Some(v(9, 5, 2)), Some(v(9, 9, 1))] {
        let both = candidates(unsettled);
        assert!(
            both.contains(&expanded) && both.contains(&literal),
            "{unsettled:?}: {both:?}"
        );
    }
    let m02: Vec<_> = identity_agent_references(&env, &paths, Platform::current())
        .into_iter()
        .map(|(l, _)| l)
        .collect();
    assert_eq!(m02, [expanded], "M02's reading is unchanged");
}

// --- ordinary ssh through P (Unix fixtures) -------------------------------------------------

/// m03-plan U8, ADR-0007 §9: ordinary `ssh <alias>` through the product's P (applied by the
/// product's own preview and apply into the scratch `-F` user configuration) authenticates
/// with the slot certificate through the environment endpoint P names; the decoy agent at
/// `SSH_AUTH_SOCK` is never contacted. The environment endpoint is a disposable `ssh-agent`
/// holding the slot key and its certificate, standing in for U2's signer.
#[cfg(unix)]
#[test]
fn ordinary_ssh_through_p_uses_environment_endpoint() {
    let fx = Fx::new();
    let world = Ordinary::start(&fx);
    let out = world.client(&fx, ClientKind::Ssh, &["true"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    world.assert_certificate_login(&fx, 1);
}

/// ADR-0008 D10 item 2: while the slot is free its files are absent, and ordinary `ssh
/// <alias>` through P fails closed: P's `IdentityFile` names a missing file under
/// `IdentitiesOnly yes`, so ssh offers nothing from the agent P names (which still holds
/// a certificate here) and the server accepts nothing. The decoy agent is never contacted.
#[cfg(unix)]
#[test]
fn absent_slot_fails_closed() {
    let fx = Fx::new();
    let world = Ordinary::start(&fx);
    let section = fx.managed.0.lock().unwrap().get("work").cloned().unwrap();
    std::fs::remove_file(&section.key_pub).unwrap();
    std::fs::remove_file(&section.cert_pub).unwrap();
    let out = world.client(&fx, ClientKind::Ssh, &["true"]);
    assert!(!out.status.success(), "a free slot must not authenticate");
    assert!(world.sshd.accepted_key_ids().is_empty(), "nothing accepted");
    assert!(
        world.sshd.accepted_log().is_empty(),
        "no key accepted either"
    );
    assert_eq!(
        fx.home.decoy_agent().contact_count(),
        0,
        "SSH_AUTH_SOCK never used"
    );
}

/// m03-plan U8: `git`, `scp` and `sftp` through the managed alias reach the server with
/// the slot certificate through the environment endpoint, never `SSH_AUTH_SOCK`.
#[cfg(unix)]
#[test]
fn git_scp_sftp_through_managed_alias() {
    let fx = Fx::new();
    let world = Ordinary::start(&fx);
    let file = fx.home.root.join("payload.bin");
    std::fs::write(&file, b"hm-u8 payload\n").unwrap();
    let remote = fx.home.root.join("copied.bin");
    let scp = world.client(
        &fx,
        ClientKind::Scp,
        &[
            file.to_str().unwrap(),
            &format!("work:{}", remote.display()),
        ],
    );
    assert!(
        scp.status.success(),
        "{}",
        String::from_utf8_lossy(&scp.stderr)
    );
    assert_eq!(std::fs::read(&remote).unwrap(), b"hm-u8 payload\n");
    let batch = fx.home.root.join("sftp.batch");
    std::fs::write(&batch, format!("ls {}\n", remote.display())).unwrap();
    let sftp = world.client(
        &fx,
        ClientKind::Sftp,
        &["-b", batch.to_str().unwrap(), "work"],
    );
    assert!(
        sftp.status.success(),
        "{}",
        String::from_utf8_lossy(&sftp.stderr)
    );
    let repo = fx.home.root.join("repo.git");
    let git_init = std::process::Command::new(heimdall_testkit::home::find_program("git").unwrap())
        .args(["init", "-q", "--bare"])
        .arg(&repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", fx.home.git_home.join(".gitconfig"))
        .env("HOME", &fx.home.git_home)
        .output()
        .unwrap();
    assert!(git_init.status.success());
    let git = world.client(
        &fx,
        ClientKind::Git,
        &["ls-remote", &format!("work:{}", repo.display())],
    );
    assert!(
        git.status.success(),
        "{}",
        String::from_utf8_lossy(&git.stderr)
    );
    world.assert_certificate_login(&fx, 3);
}

/// The world of the ordinary-client tests: a `LoopbackSshd` trusting a disposable CA, the
/// slot key and its certificate in the slot files, a disposable `ssh-agent` holding them
/// as the environment endpoint, and P applied into the scratch user configuration.
#[cfg(unix)]
struct Ordinary {
    sshd: heimdall_testkit::sshd::LoopbackSshd,
    _agent: heimdall_testkit::agent::DisposableSshAgent,
    key_id: String,
}

#[cfg(unix)]
impl Ordinary {
    fn start(fx: &Fx) -> Ordinary {
        use heimdall_testkit::agent::{AgentOptions, DisposableSshAgent, FixtureKey};
        use heimdall_testkit::sshd::{LoopbackSshd, SshdConfig, current_account};
        use std::process::Command;
        let keygen = heimdall_testkit::home::find_program("ssh-keygen").expect("ssh-keygen");
        let add = heimdall_testkit::home::find_program("ssh-add").expect("ssh-add");
        let dir = fx.home.scratch().subdir("u8ca").unwrap();
        let ca = dir.join("ca");
        let run = |cmd: &mut Command| {
            let out = cmd.output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let tool = |program: &Path| {
            let mut c = Command::new(program);
            c.env_clear().env("PATH", "/usr/bin:/bin");
            c
        };
        run(tool(&keygen)
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f"])
            .arg(&ca));
        let sshd = LoopbackSshd::start(
            fx.home.scratch(),
            SshdConfig {
                trusted_user_ca_keys: Some(ca.with_extension("pub")),
                ..SshdConfig::default()
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let account = sshd
            .login_account()
            .or_else(current_account)
            .expect("account");
        fx.home.trust_host_key(&sshd.host_key_line).unwrap();
        let host_key = sshd.host_key_line.split_once(' ').unwrap().1;
        fx.keys
            .1
            .lock()
            .unwrap()
            .insert("work".into(), vec![host_key.to_owned()]);
        fx.home
            .trust_host_key(&format!("hm-dest-dst-work {host_key}"))
            .unwrap();
        // The slot key and its certificate (principal = the login account).
        let key = FixtureKey::generate();
        let kdir = fx.home.scratch().subdir("u8key").unwrap();
        let private = kdir.join("slot");
        key.write_private(&private).unwrap();
        key.write_public(&kdir.join("slot.pub")).unwrap();
        let key_id = format!("hm-u8-{}", heimdall_testkit::agent::random_hex(8));
        run(tool(&keygen)
            .args(["-q", "-s"])
            .arg(&ca)
            .args(["-I", &key_id, "-n", &account, "-V", "-5m:+10m"])
            .arg(kdir.join("slot.pub")));
        let agent = DisposableSshAgent::start(fx.home.scratch(), AgentOptions::default()).unwrap();
        run(tool(&add)
            .arg(&private)
            .env("SSH_AUTH_SOCK", &agent.socket)
            .env("HOME", agent.home()));
        // The slot files, where the one path function puts them.
        let spec = fx.alias("work", "127.0.0.1", Some(sshd.port), &account);
        let section = fx.prefer_managed(
            &spec,
            EndpointRef {
                kind: EndpointKind::UnixSocket,
                locator: agent.socket.to_str().unwrap().to_owned(),
            },
        );
        std::fs::create_dir_all(section.key_pub.parent().unwrap()).unwrap();
        std::fs::copy(kdir.join("slot.pub"), &section.key_pub).unwrap();
        std::fs::copy(kdir.join("slot-cert.pub"), &section.cert_pub).unwrap();
        std::fs::remove_file(&private).unwrap();
        // P, by the product's own preview and apply, into the scratch user configuration.
        let writer = fx.writer(true);
        let plan = writer
            .preview(&fx.spec(vec![spec]), &apply_intent())
            .unwrap();
        writer.apply(&plan.intent(), &mut Sink::default()).unwrap();
        assert!(
            std::fs::read_to_string(&fx.home.user_config)
                .unwrap()
                .contains("Include \"")
        );
        Ordinary {
            sshd,
            _agent: agent,
            key_id,
        }
    }

    /// Run a client for the alias `work` with only the isolation arguments.
    fn client(&self, fx: &Fx, kind: ClientKind, args: &[&str]) -> std::process::Output {
        let git = matches!(kind, ClientKind::Git);
        let mut cmd = fx.home.client_command(kind, "work").unwrap();
        if git {
            cmd.current_dir(&fx.home.root);
        }
        cmd.args(args).stdin(std::process::Stdio::null());
        let out = cmd.output().unwrap();
        heimdall_testkit::assert_no_canary(&String::from_utf8_lossy(&out.stderr));
        out
    }

    /// The server accepted exactly the slot certificate (by key ID), `logins` times or
    /// more, and the decoy agent was never contacted.
    fn assert_certificate_login(&self, fx: &Fx, logins: usize) {
        let ids = self.sshd.accepted_key_ids();
        assert!(
            ids.len() >= logins && ids.iter().all(|id| *id == self.key_id),
            "accepted: {ids:?}"
        );
        assert_eq!(
            fx.home.decoy_agent().contact_count(),
            0,
            "SSH_AUTH_SOCK never used"
        );
    }
}

// --- ⟨M03⟩ wave 4 (U10-D): the managed alias's identity selection (D10 item 6) ---------

/// ADR-0008 D10 item 6 (§17.19 item 4, last bullets), U0b phase 2: a managed-certificate
/// alias whose only identity entry is P's slot certificate, in the selected form under
/// `IdentitiesOnly yes`, is `exclusive`, so the no-interaction path needs no fallback
/// clearance. An inherited `IdentityFile` from the user's own configuration (`IdentitiesOnly
/// yes` does not remove it) makes it `not_exclusive`, and M02's fallback clearance over
/// that report clears nothing (the inherited key is not a declared catalog identity), so
/// the no-interaction path refuses. An inherited `CertificateFile` does the same.
#[test]
fn inherited_identityfile_makes_selection_not_exclusive_and_noninteractive_refused() {
    use heimdall_contract::provider::{IdentitiesOnly, IdentityEntrySource};
    let fx = Fx::new();
    let spec = fx.alias("work", "work.example.invalid", None, "deploy");
    let endpoint = fx.environment_endpoint("t");
    fx.prefer_managed(&spec, endpoint.clone());
    let writer = fx.writer(true);
    let plan = writer
        .preview(&fx.spec(vec![spec]), &apply_intent())
        .unwrap();
    let sink = Sink::default();
    writer.apply(&plan.intent(), &mut sink.clone()).unwrap();
    let record = sink.0.lock().unwrap().last().unwrap().record.clone();
    let observe = || {
        writer
            .observe(&record, &["work".to_owned()])
            .into_iter()
            .next()
            .expect("an observation")
            .identity_selection
            .expect("the managed alias's selection is classified")
    };
    let clearance = |r: &heimdall_contract::provider::IdentitySelectionReport| {
        let slot = r
            .entries
            .iter()
            .find(|e| e.source == IdentityEntrySource::Managed)
            .and_then(|e| e.fingerprint.clone())
            .unwrap_or_default();
        heimdall_domain::catalog::fallback_clearance(
            r,
            &[],
            &|_| unreachable!("no catalog identity to judge"),
            &endpoint,
            &slot,
        )
    };

    // Only the slot certificate: exclusive.
    let exclusive = observe();
    assert_eq!(
        exclusive.selection,
        IdentitySelection::Exclusive,
        "{exclusive:?}"
    );
    assert_eq!(exclusive.identities_only, IdentitiesOnly::DeterminedYes);
    assert_eq!(exclusive.entries.len(), 1, "{exclusive:?}");
    assert_eq!(exclusive.entries[0].source, IdentityEntrySource::Managed);

    // An inherited IdentityFile in the user's configuration: not exclusive, not cleared.
    let user = std::fs::read_to_string(&fx.home.user_config).unwrap();
    let inherited = fx.home.ssh_dir.join("id_inherited");
    std::fs::write(&inherited, b"not a key; never read\n").unwrap();
    std::fs::write(
        &fx.home.user_config,
        format!(
            "{user}\nHost work\n    IdentityFile \"{}\"\n",
            inherited.display()
        ),
    )
    .unwrap();
    let not_exclusive = observe();
    assert_eq!(
        not_exclusive.selection,
        IdentitySelection::NotExclusive,
        "{not_exclusive:?}"
    );
    assert!(
        not_exclusive
            .entries
            .iter()
            .any(|e| e.source == IdentityEntrySource::User),
        "{not_exclusive:?}"
    );
    let c = clearance(&not_exclusive);
    assert!(!c.cleared, "the inherited file-backed key is never cleared");
    assert!(!c.uncleared.is_empty());

    // An inherited CertificateFile alone does the same.
    std::fs::write(
        &fx.home.user_config,
        format!(
            "{user}\nHost work\n    CertificateFile \"{}\"\n",
            fx.home.ssh_dir.join("other-cert.pub").display()
        ),
    )
    .unwrap();
    let cert = observe();
    assert_eq!(cert.selection, IdentitySelection::NotExclusive, "{cert:?}");
    assert!(!clearance(&cert).cleared);

    // Restored: exclusive again.
    std::fs::write(&fx.home.user_config, &user).unwrap();
    assert_eq!(observe().selection, IdentitySelection::Exclusive);
}

/// ADR-0008 D10 item 6 with each `ManagedIdentityForm` (the test override renders P and
/// classifies with the same form): the slot's own entries of that form, and only those,
/// make the managed alias `exclusive`; a slot `CertificateFile` the form names is the
/// alias's own entry, not an inherited one.
#[test]
fn managed_selection_follows_identity_form() {
    for form in ManagedIdentityForm::ALL {
        let fx = Fx::new();
        let spec = fx.alias("work", "work.example.invalid", None, "deploy");
        fx.prefer_managed(&spec, fx.environment_endpoint("t"));
        let mut config = fx.config(true);
        config.test.managed_identity_form = Some(form);
        let writer = LocalProjection::writing(config).unwrap();
        let plan = writer
            .preview(&fx.spec(vec![spec]), &apply_intent())
            .unwrap();
        let sink = Sink::default();
        writer.apply(&plan.intent(), &mut sink.clone()).unwrap();
        let record = sink.0.lock().unwrap().last().unwrap().record.clone();
        let report = writer
            .observe(&record, &["work".to_owned()])
            .into_iter()
            .next()
            .and_then(|o| o.identity_selection)
            .expect("classified");
        assert_eq!(
            report.selection,
            IdentitySelection::Exclusive,
            "{}: {report:?}",
            form.as_str()
        );
    }
}

// --- ⟨M06 W5 `w5n`⟩ the route helper in the projection (ADR-0012 §5.2, §5.3) ----------------

/// Apply `plan` and return the committed record's spec for the next preview.
fn apply_and_record(
    fx: &Fx,
    plan: &ProjectionPlan,
    aliases: Vec<ManagedAliasSpec>,
) -> ProjectionSpec {
    let sink = Sink::default();
    let r = fx
        .writer(true)
        .apply(&plan.intent(), &mut sink.clone())
        .unwrap();
    assert!(
        matches!(
            r.items.as_slice(),
            [heimdall_app::ports::ItemOutcome::Applied { .. }]
        ),
        "{:?}",
        r.items
    );
    let mut record = sink.0.lock().unwrap()[0].record.clone();
    record.environment = fx.env.clone();
    let mut spec = fx.spec(aliases);
    spec.record = Some(record);
    spec
}

fn helper_spec(fx: &Fx, pins: &[(&str, &str)]) -> HelperRouteSpec {
    HelperRouteSpec {
        program: fx.home.root.join("bin").join("heimdall"),
        pins: pins
            .iter()
            .map(|(d, k)| ((*d).to_owned(), (*k).to_owned()))
            .collect(),
    }
}

const PIN_A: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PIN_B: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// The brief's constraint 1 and the upgrade path: an installation whose P is applied
/// **without** a helper (routes approved, nothing projected yet) gets the helper on its next
/// preview, in the diff and under a decision, never silently; the apply changes exactly the
/// section of the alias whose destination has routes. Every other section of P, and the
/// user's own configuration (its own `Host` blocks included), stay byte-identical. The pin
/// file is written through the same transaction, with the catalog pins only.
#[test]
fn route_helper_changes_only_the_alias_with_routes_and_shows_it_first() {
    let fx = Fx::new();
    let own = "Host mine\n    HostName mine.example.invalid\n    User me\n    \
               StrictHostKeyChecking accept-new\n\nHost *.corp\n    ProxyJump gate\n";
    std::fs::write(&fx.home.user_config, own).unwrap();
    let routed = fx.alias("work", "work.example.invalid", Some(2222), "deploy");
    let other = fx.alias("other", "other.example.invalid", None, "deploy");
    let plain = fx.alias("plain", "plain.example.invalid", None, "deploy");
    fx.prefer_managed(&routed, fx.environment_endpoint("t"));
    fx.prefer_managed(&other, fx.environment_endpoint("t"));
    let aliases = vec![routed.clone(), other, plain];
    // The installation before this unit: applied, no helper.
    let before = fx
        .writer(true)
        .preview(&fx.spec(aliases.clone()), &apply_intent())
        .unwrap();
    let spec = apply_and_record(&fx, &before, aliases.clone());
    let p0 = std::fs::read_to_string(fx.p()).unwrap();
    let user0 = std::fs::read(&fx.home.user_config).unwrap();
    assert!(
        String::from_utf8_lossy(&user0).ends_with(own),
        "the user's blocks follow B"
    );
    assert!(!p0.contains("ProxyCommand"));
    let pins = fx.home.config_dir.join("keys").join("host_pins");
    let pins0 =
        format!("hm-dest-dst-other {PIN_A}\nhm-dest-dst-plain {PIN_A}\nhm-dest-dst-work {PIN_A}\n");
    assert_eq!(std::fs::read_to_string(&pins).unwrap(), pins0);

    // Routes approved since: the next preview shows the helper, and writes nothing.
    fx.managed.1.lock().unwrap().insert(
        "work".into(),
        helper_spec(&fx, &[("dst-work", PIN_A), ("dst-bastion", PIN_B)]),
    );
    let plan = fx.writer(true).preview(&spec, &apply_intent()).unwrap();
    assert_eq!(
        std::fs::read_to_string(fx.p()).unwrap(),
        p0,
        "the preview writes nothing"
    );
    assert_eq!(std::fs::read_to_string(&pins).unwrap(), pins0);
    let summary = plan.summary.as_ref().expect("the change needs a decision");
    assert!(plan.view.consent.decision_required);
    assert_eq!(summary.changed_aliases, ["work"], "{summary:?}");
    assert!(summary.added_aliases.is_empty() && summary.removed_aliases.is_empty());
    assert!(
        summary.diff_text.contains("+    ProxyCommand \"")
            && summary
                .diff_text
                .contains("route connect --destination dst-work --account deploy")
            && planned_p(&plan).contains("    StrictHostKeyChecking yes")
            && planned_p(&plan).contains("    HostKeyAlias hm-dest-dst-work"),
        "{}",
        summary.diff_text
    );
    assert!(
        !plan
            .view
            .findings
            .iter()
            .any(|f| f.code == "host_pin_defeated"),
        "{:?}",
        plan.view.findings
    );
    apply_and_record(&fx, &plan, aliases);
    let p1 = std::fs::read_to_string(fx.p()).unwrap();
    assert_eq!(section_of(&p1, "other"), section_of(&p0, "other"));
    assert_eq!(section_of(&p1, "plain"), section_of(&p0, "plain"));
    assert_ne!(section_of(&p1, "work"), section_of(&p0, "work"));
    let work = section_of(&p1, "work");
    // The helper's `--endpoint` is the alias's own `IdentityAgent`, by its absolute path.
    let agent = work
        .lines()
        .find_map(|l| l.trim().strip_prefix("IdentityAgent "))
        .expect("the alias's IdentityAgent")
        .to_owned();
    assert!(
        work.contains(&format!(
            "route connect --destination dst-work --account deploy --endpoint {agent}\n"
        )),
        "{work}"
    );
    assert!(!agent.starts_with("\"~"), "{agent}");
    for line in [
        "    HostKeyAlias hm-dest-dst-work\n",
        "    GlobalKnownHostsFile none\n",
        "    KnownHostsCommand none\n",
        "    StrictHostKeyChecking yes\n",
        "    VerifyHostKeyDNS no\n",
        "    UpdateHostKeys no\n",
        "    ControlMaster no\n",
        "    ControlPath none\n",
    ] {
        assert!(work.contains(line), "{line:?} in {work}");
    }
    assert!(!work.contains("ProxyJump") && !work.contains("ForwardAgent"));
    assert_eq!(
        std::fs::read(&fx.home.user_config).unwrap(),
        user0,
        "the user's configuration is byte-identical"
    );
    assert_eq!(
        std::fs::read_to_string(&pins).unwrap(),
        format!(
            "hm-dest-dst-bastion {PIN_B}\nhm-dest-dst-other {PIN_A}\nhm-dest-dst-plain {PIN_A}\nhm-dest-dst-work {PIN_A}\n"
        )
    );
}

/// The brief's constraint 2 (ADR-0012 §5.2), at projection time: a user configuration that
/// decides a pin setting above Heimdall's block defeats the pin (the block is then no longer
/// first, M02's `include_conditional` conflict). The preview reports `host_pin_defeated`
/// naming the alias and the setting, and plans nothing: the alias is not rendered with the
/// helper under trust the catalog does not control, and no pin is written for it. With the
/// line gone, the helper is rendered.
#[test]
fn a_user_setting_that_defeats_the_pin_is_reported_and_the_helper_is_not_rendered() {
    let fx = Fx::new();
    let routed = fx.alias("work", "work.example.invalid", None, "deploy");
    fx.prefer_managed(&routed, fx.environment_endpoint("t"));
    let aliases = vec![routed];
    let first = fx
        .writer(true)
        .preview(&fx.spec(aliases.clone()), &apply_intent())
        .unwrap();
    let spec = apply_and_record(&fx, &first, aliases.clone());
    let p0 = std::fs::read_to_string(fx.p()).unwrap();
    let block = std::fs::read_to_string(&fx.home.user_config).unwrap();
    fx.managed
        .1
        .lock()
        .unwrap()
        .insert("work".into(), helper_spec(&fx, &[("dst-work", PIN_A)]));
    for (line, setting) in [
        ("StrictHostKeyChecking accept-new", "stricthostkeychecking"),
        (
            "UserKnownHostsFile ~/.ssh/known_hosts",
            "userknownhostsfile",
        ),
        ("ControlMaster auto", "controlmaster"),
    ] {
        std::fs::write(&fx.home.user_config, format!("{line}\n{block}")).unwrap();
        let plan = fx.writer(true).preview(&spec, &apply_intent()).unwrap();
        let found: Vec<_> = plan
            .view
            .findings
            .iter()
            .filter(|f| f.code == "host_pin_defeated")
            .collect();
        assert_eq!(found.len(), 1, "{line}: {:?}", plan.view.findings);
        assert_eq!(found[0].severity, FindingSeverity::Problem);
        assert_eq!(found[0].subject.id.as_deref(), Some("dst-work"));
        assert!(
            found[0].message.contains(setting) && found[0].message.contains("`work`"),
            "{}",
            found[0].message
        );
        assert!(
            plan.files
                .iter()
                .all(|s| s.role != FileRole::ManagedSsh && s.role != FileRole::Key),
            "{line}: the existing block placement conflict holds all writes"
        );
        assert_eq!(std::fs::read_to_string(fx.p()).unwrap(), p0);
    }
    std::fs::write(&fx.home.user_config, &block).unwrap();
    let plan = fx.writer(true).preview(&spec, &apply_intent()).unwrap();
    assert!(planned_p(&plan).contains("    ProxyCommand \""));
    assert!(
        !plan
            .view
            .findings
            .iter()
            .any(|f| f.code == "host_pin_defeated")
    );
}

#[test]
fn a_defeated_native_pin_is_reported_and_its_alias_is_omitted() {
    use heimdall_contract::setup::{ConflictKind, RepairResolution};

    let fx = Fx::new();
    let alias = fx.alias("work", "work.example.invalid", None, "deploy");
    fx.prefer_managed(&alias, fx.environment_endpoint("t"));
    let aliases = vec![alias];
    let first = fx
        .writer(true)
        .preview(&fx.spec(aliases.clone()), &apply_intent())
        .unwrap();
    let spec = apply_and_record(&fx, &first, aliases);
    let writer = fx.writer(true);
    let record = spec.record.as_ref().unwrap();
    let observations = writer.observe(record, &["work".to_owned()]);
    assert!(observations[0].identity_selection.is_some());
    let block = std::fs::read_to_string(&fx.home.user_config).unwrap();
    std::fs::write(
        &fx.home.user_config,
        format!("StrictHostKeyChecking no\n{block}"),
    )
    .unwrap();
    let observations = writer.observe(record, &["work".to_owned()]);
    assert!(
        observations[0].identity_selection.is_none(),
        "a defeated pin left the alias ready"
    );
    let config = fx.config(true);
    let mut ctx = heimdall_localenv::doctor::LocalContext::new(
        config.paths,
        config.env,
        config.platform,
        Default::default(),
        Default::default(),
    );
    ctx.managed_file = Some(fx.p());
    let mut request = heimdall_localenv::doctor::DoctorRequest::passive();
    request.aliases = Some(vec!["work".to_owned()]);
    request.local_queries = heimdall_localenv::local_query::LocalQueries::Disabled;
    let report = heimdall_localenv::doctor::run(&ctx, &request);
    assert!(
        report.findings.iter().any(|f| {
            f.code == "host_pin_defeated" && f.message.contains("stricthostkeychecking")
        }),
        "doctor did not name the defeating directive"
    );
    let manual = PreviewIntent::Repair {
        conflict: ConflictKind::IncludeConditional,
        resolution: RepairResolution::ManualMode,
        operation: None,
    };
    let plan = fx.writer(true).preview(&spec, &manual).unwrap();
    assert!(
        plan.view.findings.iter().any(|f| {
            f.code == "host_pin_defeated"
                && f.severity == FindingSeverity::Problem
                && f.message.contains("stricthostkeychecking")
        }),
        "native pin defeat is missing from the readiness findings"
    );
    assert!(
        !planned_p(&plan).contains("\nHost work\n"),
        "the alias must not be rendered"
    );
}

#[test]
fn a_native_route_without_an_approved_jump_key_is_not_ready() {
    let fx = Fx::new();
    let mut work = fx.alias("work", "work.example.invalid", None, "deploy");
    let jump = fx.alias("jump", "jump.example.invalid", None, "deploy");
    work.jump_alias = Some("jump".into());
    fx.prefer_managed(&work, fx.environment_endpoint("t"));
    fx.keys.1.lock().unwrap().insert("jump".into(), Vec::new());
    let plan = fx
        .writer(true)
        .preview(&fx.spec(vec![work, jump]), &apply_intent())
        .unwrap();
    assert!(
        plan.view
            .findings
            .iter()
            .any(|f| { f.code == "route_dependency_out_of_scope" && f.message.contains("`jump`") })
    );
    let projection = planned_p(&plan);
    assert!(!projection.contains("\nHost work\n"));
    assert!(projection.contains("\nHost jump\n"));
}

#[test]
fn a_pin_defeat_in_the_forward_only_jump_is_reported() {
    use heimdall_contract::setup::{ConflictKind, RepairResolution};
    use heimdall_localenv::clients::{ClientCandidate, ClientKind, ClientSource};
    use heimdall_sshconf::eval::OpenSshVersion;

    let fx = Fx::new();
    let mut work = fx.alias("work", "work.example.invalid", None, "deploy");
    let jump = fx.alias("jump", "jump.example.invalid", None, "deploy");
    work.jump_alias = Some("jump".into());
    fx.prefer_managed(&work, fx.environment_endpoint("t"));
    let aliases = vec![work, jump];
    let mut config = fx.config(true);
    config.clients.candidates.push(ClientCandidate {
        kind: ClientKind::Ssh,
        path: fx.home.root.join("ssh"),
        source: ClientSource::Configured,
        version: Some(OpenSshVersion {
            major: 10,
            minor: 5,
            portable: Some(1),
        }),
        sha256: None,
        identity: None,
        selected: true,
    });
    let writer = LocalProjection::writing(config).unwrap();
    let first = writer
        .preview(&fx.spec(aliases.clone()), &apply_intent())
        .unwrap();
    let spec = apply_and_record(&fx, &first, aliases);
    let block = std::fs::read_to_string(&fx.home.user_config).unwrap();
    std::fs::write(&fx.home.user_config, format!(
        "Match sessiontype none originalhost jump\n    StrictHostKeyChecking no\nHost *\n{block}"
    )).unwrap();
    let manual = PreviewIntent::Repair {
        conflict: ConflictKind::IncludeConditional,
        resolution: RepairResolution::ManualMode,
        operation: None,
    };
    let plan = writer.preview(&spec, &manual).unwrap();
    assert!(
        plan.view.findings.iter().any(|f| {
            f.code == "host_pin_defeated" && f.message.contains("stricthostkeychecking")
        }),
        "the forwarding-only jump pin defeat was missed"
    );
    assert!(!planned_p(&plan).contains("\nHost work\n"));
}

#[test]
fn an_unapproved_key_blocks_managed_credentials_but_leaves_fixed_identity_ready() {
    use heimdall_contract::doctor::AliasDefinition;
    use heimdall_contract::envelope::reason::HOST_TRUST_UNDETERMINED;

    let fx = Fx::new();
    let managed = fx.alias("managed", "managed.example.invalid", None, "deploy");
    let fixed = fx.alias("fixed", "fixed.example.invalid", None, "deploy");
    fx.prefer_managed(&managed, fx.environment_endpoint("t"));
    for alias in [&managed, &fixed] {
        fx.keys
            .1
            .lock()
            .unwrap()
            .insert(alias.alias.clone(), Vec::new());
    }
    let writer = fx.writer(true);
    let aliases = vec![managed, fixed];
    let plan = writer
        .preview(&fx.spec(aliases.clone()), &apply_intent())
        .unwrap();
    let finding = |findings: &[heimdall_contract::doctor::Finding], alias: &str, severity| {
        assert!(
            findings.iter().any(|finding| {
                finding.code == HOST_TRUST_UNDETERMINED
                    && finding.severity == severity
                    && finding.message.contains(&format!("`{alias}`"))
                    && finding.next.action == "review_host_trust"
            }),
            "missing catalog trust finding for {alias}"
        );
    };
    finding(&plan.view.findings, "managed", FindingSeverity::Problem);
    finding(&plan.view.findings, "fixed", FindingSeverity::Info);
    assert_eq!(
        plan.managed_pairs.len(),
        1,
        "the closed section is still recorded as written"
    );
    let projected = planned_p(&plan);
    assert!(section_of(&projected, "managed").contains("StrictHostKeyChecking yes"));
    assert!(!section_of(&projected, "fixed").contains("HostKeyAlias"));
    let spec = apply_and_record(&fx, &plan, aliases);
    let names = ["managed".to_owned(), "fixed".to_owned()];
    let observations = writer.observe(spec.record.as_ref().unwrap(), &names);
    assert!(observations[0].identity_selection.is_none());
    assert!(observations[1].identity_selection.is_some());

    let config = fx.config(true);
    let mut ctx = heimdall_localenv::doctor::LocalContext::new(
        config.paths,
        config.env,
        config.platform,
        Default::default(),
        Default::default(),
    );
    ctx.managed_file = Some(fx.p());
    ctx.catalog = names
        .iter()
        .map(|alias| heimdall_localenv::doctor::CatalogAlias {
            alias: alias.clone(),
            definition: AliasDefinition::Managed,
            identity: None,
        })
        .collect();
    let mut request = heimdall_localenv::doctor::DoctorRequest::passive();
    request.aliases = Some(names.to_vec());
    request.local_queries = heimdall_localenv::local_query::LocalQueries::Disabled;
    let report = heimdall_localenv::doctor::run(&ctx, &request);
    finding(&report.findings, "managed", FindingSeverity::Problem);
    finding(&report.findings, "fixed", FindingSeverity::Info);
}

#[cfg(unix)]
#[test]
fn native_managed_host_pin_refuses_substitution_at_each_hop() {
    use heimdall_testkit::agent::FixtureKey;
    use heimdall_testkit::home::{find_program, ssh_config_quote};
    use heimdall_testkit::sshd::{LoopbackSshd, SshdConfig, current_account};
    use std::process::{Command, Stdio};

    let fx = Fx::new();
    let identity = FixtureKey::generate();
    let key = fx.home.root.join("fixture-identity");
    identity.write_private(&key).unwrap();
    let server = LoopbackSshd::start(
        fx.home.scratch(),
        SshdConfig {
            authorized: vec![identity.public().clone()],
            agent_forwarding: false,
            ..SshdConfig::default()
        },
    )
    .unwrap();
    let jump = LoopbackSshd::start(
        fx.home.scratch(),
        SshdConfig {
            authorized: vec![identity.public().clone()],
            tcp_forwarding_permit_open: Some(vec![format!("127.0.0.1:{}", server.port)]),
            agent_forwarding: false,
            ..SshdConfig::default()
        },
    )
    .unwrap();
    let account = current_account().unwrap();
    fx.home.trust_host_key(&server.host_key_line).unwrap();
    fx.home.trust_host_key(&jump.host_key_line).unwrap();
    let quote = |p: &Path| ssh_config_quote(p.to_str().unwrap());
    // Trust files are isolated in the scratch config after P. Command-line
    // known-hosts flags would take precedence over the pin under test.
    let user_bytes = format!(
        "Host observed\n    HostName 127.0.0.1\n    Port {}\n\nHost *\n    UserKnownHostsFile {}\n    GlobalKnownHostsFile {}\n    StrictHostKeyChecking yes\n    BatchMode yes\n    ForwardAgent no\n    IdentityFile {}\n",
        server.port,
        quote(&fx.home.known_hosts),
        quote(&fx.home.global_known_hosts),
        quote(&key)
    );
    std::fs::write(&fx.home.user_config, &user_bytes).unwrap();
    let direct = fx.alias("direct", "127.0.0.1", Some(server.port), &account);
    let mut routed = fx.alias("routed", "127.0.0.1", Some(server.port), &account);
    routed.jump_alias = Some("jump".into());
    let bastion = fx.alias("jump", "127.0.0.1", Some(jump.port), &account);
    let fixed_direct = fx.alias("fixed-direct", "127.0.0.1", Some(server.port), &account);
    let fixed_bastion = fx.alias("fixed-jump", "127.0.0.1", Some(jump.port), &account);
    let mut fixed_route = fx.alias("fixed-route", "127.0.0.1", Some(server.port), &account);
    fixed_route.jump_alias = Some("fixed-jump".into());
    let aliases = vec![
        direct,
        routed,
        bastion,
        fixed_direct,
        fixed_bastion,
        fixed_route,
    ];
    let key_line = |line: &str| {
        line.split_whitespace()
            .skip(1)
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut keys = BTreeMap::from([
        ("direct".into(), vec![key_line(&server.host_key_line)]),
        ("routed".into(), vec![key_line(&server.host_key_line)]),
        ("jump".into(), vec![key_line(&jump.host_key_line)]),
        ("fixed-direct".into(), vec![key_line(&server.host_key_line)]),
        ("fixed-jump".into(), vec![key_line(&jump.host_key_line)]),
        ("fixed-route".into(), vec![key_line(&server.host_key_line)]),
    ]);
    let mut initially_approved = keys.clone();
    initially_approved.insert("direct".into(), Vec::new());
    initially_approved.insert("fixed-direct".into(), Vec::new());
    *fx.keys.1.lock().unwrap() = initially_approved;
    for alias in &aliases {
        if !matches!(alias.alias.as_str(), "fixed-jump" | "fixed-direct") {
            fx.prefer_managed(alias, fx.environment_endpoint("t"));
        }
    }
    let writer = fx.writer(true);
    let plan = writer
        .preview(&fx.spec(aliases.clone()), &apply_intent())
        .unwrap();
    let mut spec = apply_and_record(&fx, &plan, aliases.clone());
    assert!(
        std::fs::read(&fx.home.user_config)
            .unwrap()
            .ends_with(user_bytes.as_bytes())
    );
    let projection = std::fs::read_to_string(fx.p()).unwrap();
    assert!(!projection.contains("\nHost observed\n"));
    let ssh = find_program("ssh").unwrap();
    let run = |alias: &str| {
        Command::new(&ssh)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &fx.home.git_home)
            .arg("-F")
            .arg(&fx.home.user_config)
            .args([
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                alias,
                "true",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let refused = run("direct");
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("Host key verification failed"));
    assert!(
        run("fixed-direct").status.success(),
        "an owner's fixed identity keeps working"
    );
    let fixed = section_of(&projection, "fixed-direct");
    assert!(!fixed.contains("HostKeyAlias") && !fixed.contains("UserKnownHostsFile"));
    *fx.keys.1.lock().unwrap() = keys.clone();
    let plan = writer.preview(&spec, &apply_intent()).unwrap();
    spec = apply_and_record(&fx, &plan, aliases.clone());
    for alias in ["direct", "fixed-direct", "routed", "fixed-route"] {
        let out = run(alias);
        assert!(
            out.status.success(),
            "fixture control login failed for {alias}"
        );
    }
    let mut accepted = Vec::new();
    for (changed, alias) in [
        ("direct", "direct"),
        ("fixed-direct", "fixed-direct"),
        ("routed", "routed"),
        ("jump", "routed"),
        ("fixed-route", "fixed-route"),
        ("fixed-jump", "fixed-route"),
    ] {
        let original = keys
            .insert(changed.into(), vec![synthetic_public_key()])
            .unwrap();
        *fx.keys.1.lock().unwrap() = keys.clone();
        let plan = writer.preview(&spec, &apply_intent()).unwrap();
        if !plan.files.is_empty() {
            spec = apply_and_record(&fx, &plan, aliases.clone());
        }
        let out = run(alias);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.success() || !stderr.contains("Host key verification failed") {
            accepted.push(changed);
        }
        keys.insert(changed.into(), original);
    }
    assert!(
        accepted.is_empty(),
        "substitution was not refused by the catalog pin at {accepted:?}"
    );
}

/// ⟨M06 W5 `w5o` item 11; ADR-0012 §5 ⟨2026-11-22⟩ "the pin check"⟩ What the static check
/// cannot decide is shown as `undetermined`, and the helper stays rendered (its own `ssh -G`
/// check is the backstop): a pin setting behind a `Match exec` above the owner's include, in
/// manual mode. Nothing of the configuration is run by the preview. A setting that is
/// **determined** to come from outside P is a defeat, and the alias is omitted.
#[test]
fn an_undetermined_pin_setting_keeps_the_helper_and_the_plan_says_undetermined() {
    use heimdall_contract::setup::{ConflictKind, RepairResolution};
    let fx = Fx::new();
    let routed = fx.alias("work", "work.example.invalid", None, "deploy");
    fx.prefer_managed(&routed, fx.environment_endpoint("t"));
    let aliases = vec![routed];
    let first = fx
        .writer(true)
        .preview(&fx.spec(aliases.clone()), &apply_intent())
        .unwrap();
    let spec = apply_and_record(&fx, &first, aliases.clone());
    let block = std::fs::read_to_string(&fx.home.user_config).unwrap();
    fx.managed
        .1
        .lock()
        .unwrap()
        .insert("work".into(), helper_spec(&fx, &[("dst-work", PIN_A)]));
    let manual = PreviewIntent::Repair {
        conflict: ConflictKind::IncludeConditional,
        resolution: RepairResolution::ManualMode,
        operation: None,
    };
    // A marker the command would create if the preview ran it.
    let marker = fx.home.root.join("match-exec-ran");
    let exec = format!("Match exec \"touch {}\"", marker.display());

    // Undetermined: the setting sits behind the unevaluated condition; the include itself
    // is outside it.
    std::fs::write(
        &fx.home.user_config,
        format!("{exec}\n    StrictHostKeyChecking no\nHost *\n{block}"),
    )
    .unwrap();
    let plan = fx.writer(true).preview(&spec, &manual).unwrap();
    assert!(
        !marker.exists(),
        "the preview ran the configuration's command"
    );
    let undetermined: Vec<_> = plan
        .view
        .findings
        .iter()
        .filter(|f| f.message.contains("host-key pin status: undetermined"))
        .collect();
    assert_eq!(undetermined.len(), 1, "{:?}", plan.view.findings);
    assert_eq!(undetermined[0].code, finding::DYNAMIC_MATCH_UNRESOLVED);
    assert_eq!(undetermined[0].severity, FindingSeverity::Warning);
    assert_eq!(undetermined[0].subject.id.as_deref(), Some("dst-work"));
    assert!(
        undetermined[0].message.contains("`work`")
            && undetermined[0].message.contains("stricthostkeychecking")
            && undetermined[0].message.contains("--allow-config-commands"),
        "{}",
        undetermined[0].message
    );
    assert!(
        !plan
            .view
            .findings
            .iter()
            .any(|f| f.code == "host_pin_defeated"),
        "undetermined is not reported as a defeat: {:?}",
        plan.view.findings
    );
    assert!(
        planned_p(&plan).contains("    ProxyCommand \""),
        "the helper stays rendered: it is the backstop"
    );

    // Determined from outside P (no condition): a defeat, and the alias is omitted.
    std::fs::write(
        &fx.home.user_config,
        format!("StrictHostKeyChecking no\n{block}"),
    )
    .unwrap();
    let plan = fx.writer(true).preview(&spec, &manual).unwrap();
    assert!(
        plan.view
            .findings
            .iter()
            .any(|f| f.code == "host_pin_defeated"),
        "{:?}",
        plan.view.findings
    );
    assert!(
        !plan
            .view
            .findings
            .iter()
            .any(|f| f.message.contains("pin status: undetermined"))
    );
    assert!(!marker.exists());
}

/// ⟨M06 W5 `w5o` item 12; ADR-0012 §5 ⟨2026-11-22⟩⟩ An existing-access alias whose
/// destination has several approved routes keeps its native rendering, byte for byte, and
/// the preview says that those routes are not used by ordinary `ssh`. A managed-certificate
/// alias with routes gets the helper and no such finding; an existing-access alias without
/// such routes gets neither.
#[test]
fn an_existing_access_alias_with_routes_stays_native_and_the_preview_says_so() {
    use heimdall_localenv::projection::plan::ROUTES_NOT_USED_BY_ORDINARY_SSH;
    let fx = Fx::new();
    let existing = fx.alias("legacy", "legacy.example.invalid", None, "deploy");
    let plain = fx.alias("plain", "plain.example.invalid", None, "deploy");
    let routed = fx.alias("work", "work.example.invalid", None, "deploy");
    fx.prefer_managed(&routed, fx.environment_endpoint("t"));
    let aliases = vec![existing, plain, routed];
    let spec = fx.spec(aliases);
    let before = fx.writer(true).preview(&spec, &apply_intent()).unwrap();
    assert!(
        !before
            .view
            .findings
            .iter()
            .any(|f| f.code == ROUTES_NOT_USED_BY_ORDINARY_SSH)
    );
    {
        let mut routes = fx.managed.1.lock().unwrap();
        routes.insert("legacy".into(), helper_spec(&fx, &[("dst-legacy", PIN_A)]));
        routes.insert("work".into(), helper_spec(&fx, &[("dst-work", PIN_B)]));
    }
    let after = fx.writer(true).preview(&spec, &apply_intent()).unwrap();
    let found: Vec<_> = after
        .view
        .findings
        .iter()
        .filter(|f| f.code == ROUTES_NOT_USED_BY_ORDINARY_SSH)
        .collect();
    assert_eq!(found.len(), 1, "{:?}", after.view.findings);
    assert_eq!(found[0].subject.id.as_deref(), Some("dst-legacy"));
    assert_eq!(found[0].severity, FindingSeverity::Warning);
    assert!(
        found[0].message.contains("`legacy`")
            && found[0]
                .message
                .contains("are not used by ordinary `ssh legacy`"),
        "{}",
        found[0].message
    );
    // The existing-access aliases' sections are byte-identical; only `work` changed.
    let section = |p: &str, alias: &str| -> String {
        let mut out = String::new();
        let mut inside = false;
        for line in p.lines() {
            if let Some(name) = line.strip_prefix("Host ") {
                inside = name.trim() == alias;
            }
            if inside {
                out.push_str(line);
                out.push('\n');
            }
        }
        assert!(!out.is_empty(), "{alias} is not in P");
        out
    };
    let (p_before, p_after) = (planned_p(&before), planned_p(&after));
    for alias in ["legacy", "plain"] {
        assert_eq!(
            section(&p_before, alias),
            section(&p_after, alias),
            "{alias}"
        );
        assert!(
            !section(&p_after, alias).contains("ProxyCommand"),
            "{alias}"
        );
    }
    assert!(section(&p_after, "work").contains("    ProxyCommand \""));
}
