//! M02-U9 end-to-end suite: `heimdall setup|doctor|destination|identity|profile|
//! uninstall` through the **real binary** (`CARGO_BIN_EXE_heimdall`, or
//! `HEIMDALL_E2E_BIN`) against a real runtime (m02-plan U9 "Tests"; ADR-0007 §5, §6,
//! §7; ADR-0006 §3.1).
//!
//! **The runtime is always this test's in-process service** (`Service::start_with`
//! with `ProjectionWiring::Config` over a `ScratchHome`), never one the CLI starts:
//! a runtime the CLI started would wire the account's real `~/.ssh` (the account
//! database's home). [`World::cli`] refuses to run a command that could start one
//! while the service is stopped; only `doctor`, which never starts it, runs then.
//!
//! **Isolation** (m02-plan §0; ADR-0007 §9). Every process gets a cleared environment:
//! `PATH=/usr/bin:/bin`, the scratch `HOME`, `HEIMDALL_HOME` and
//! `HEIMDALL_TEST_SSH_HOME` (the CLI's SSH paths, and the doctor's isolation-only
//! client arguments), `GIT_CONFIG_NOSYSTEM=1`, a scratch `GIT_CONFIG_GLOBAL`, and the
//! decoy counting agent at `SSH_AUTH_SOCK`. Clients get only isolation on their
//! command line (`ScratchHome::isolation_args`), after the default-identity guard.
//! Keys are generated per run. Only processes this test started are stopped, by their
//! own handles.
//!
//! **Canaries.** Every stdout and stderr byte is scanned with `assert_no_canary`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]
// On every platform: the usage-error case, the `--json`/`--non-interactive` cases of
// `json` (ADR-0007 §12.32 item 4) and the fixture-sshd cases of `ssh` (§12.47 item 6). The
// pty cases (`unix`, `terminal`, and the one terminal-bound case of `ssh`) are Unix-only,
// so some shared helpers are unused on Windows.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use heimdall_testkit::assert_no_canary;
use serde_json::Value;

/// The binary under test.
fn bin() -> String {
    std::env::var("HEIMDALL_E2E_BIN")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_heimdall").to_owned())
}

fn os(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

/// One finished invocation.
#[derive(Debug)]
struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Out {
    fn of(out: std::process::Output) -> Out {
        let o = Out {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        };
        assert_no_canary(&o.stdout);
        assert_no_canary(&o.stderr);
        o
    }

    /// The `--json` envelope (the last JSON line on stdout).
    fn json(&self) -> Value {
        self.stdout
            .lines()
            .rev()
            .find_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
            .unwrap_or_else(|| panic!("no envelope: {self:?}"))
    }

    fn code_str(&self) -> String {
        self.json()["code"].as_str().unwrap_or_default().to_owned()
    }

    fn reason(&self) -> String {
        self.json()["data"]["error"]["reason"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }
}

/// The checked-in public schema `name`.
fn schema(name: &str) -> Value {
    // The repository through HM_REPO_ROOT (ADR-0007 §12.32 item 3).
    let path =
        heimdall_testkit::repo::repo_path("schemas/public-api").join(format!("{name}.schema.json"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

/// `value` validates against the public schema `name` (the contract suite's validator).
fn assert_valid(name: &str, value: &Value) {
    if let Err(errors) = jsonschema_lite::validate(&schema(name), value) {
        panic!("{name}: {errors:?}\n{value}");
    }
}

/// An envelope validates against `envelope` (or `envelope.error` for an error).
fn assert_envelope_valid(env: &Value) {
    if env["data"].get("error").is_some() {
        assert_valid("envelope.error", env);
    } else {
        assert_valid("envelope", env);
    }
}

// Cross-platform (ADR-0007 §12.32 item 4): the `--json` and `--non-interactive` cases of
// [`json`] and the fixture-sshd cases of [`ssh`] run on every platform; the pty cases
// ([`unix`]) on macOS and Linux.
mod world {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use heimdall_app::{Attendance, Caller, OpError, Operations};
    use heimdall_contract::catalog::{
        CatalogRequest, DeclaredInteraction, DestinationDefinitionSpec, DestinationSpec,
        IdentitySourceSpec, IdentitySpec, ProfileSpec,
    };
    use heimdall_contract::ids::{
        AccountName, DecisionId, DestinationId, IdentityId, PolicyId, ProfileId, RequestId,
    };
    use heimdall_contract::provider::{EndpointKind, EndpointRef};
    use heimdall_contract::request::{AccessPairRef, DecideRequest, InteractionMode, Verdict};
    use heimdall_contract::setup::{PreviewIntent, SetupPlan, SetupRequest};
    use heimdall_domain::principal::{CallerContext, ClientRole, PrincipalRef};
    use heimdall_localenv::env::{Env, Platform};
    use heimdall_localenv::paths::SshPaths;
    use heimdall_localenv::projection::{ProjectionConfig, ReplaceHook, ReplacePoint};
    use heimdall_runtime::config::{Config, Paths};
    use heimdall_runtime::service::{ProjectionWiring, Service, ServiceOptions};
    use heimdall_testkit::agent::{AgentMode, Endpoint, FakeAgent, FakeAgentConfig, FixtureKey};
    use heimdall_testkit::home::ScratchHome;
    use tokio_util::sync::CancellationToken;

    use super::*;

    /// A one-shot hook action: runs at `point` (any step) while it returns `false`, and
    /// is disarmed once it returns `true`.
    type Action = Box<dyn Fn() -> bool + Send + Sync>;

    /// The projection writer's test hook (the U4 `ReplaceHook` seam).
    #[derive(Default)]
    pub(super) struct Hook {
        armed: Mutex<Vec<(ReplacePoint, Action)>>,
    }

    impl Hook {
        pub(super) fn arm(
            &self,
            point: ReplacePoint,
            f: impl Fn() -> bool + Send + Sync + 'static,
        ) {
            self.armed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((point, Box::new(f)));
        }
    }

    impl ReplaceHook for Hook {
        fn at(&self, point: ReplacePoint, _step: u16) {
            let mut armed = self.armed.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(i) = armed.iter().position(|(p, f)| *p == point && f()) {
                drop(armed.remove(i));
            }
        }
    }

    struct Running {
        ops: Operations,
        store: Arc<heimdall_store::Store>,
        token: CancellationToken,
        handle: tokio::runtime::Handle,
        thread: std::thread::JoinHandle<()>,
    }

    /// U7's disposable `ssh-agent` behind a counting proxy (identities adopted at the
    /// proxy, so every agent contact is counted).
    pub(super) struct RealAgent {
        pub(super) agent: heimdall_testkit::agent::DisposableSshAgent,
        pub(super) proxy: heimdall_testkit::agent::CountingProxy,
    }

    pub(super) struct World {
        pub(super) home: ScratchHome,
        service: Option<Running>,
        pub(super) agent: FakeAgent,
        pub(super) real: Option<RealAgent>,
        pub(super) keys: Vec<FixtureKey>,
        pub(super) hook: Arc<Hook>,
        principal: PrincipalRef,
        n: AtomicU32,
    }

    fn rid(s: &str) -> RequestId {
        RequestId::parse(s).unwrap()
    }

    /// This account as the runtime names a CLI client of it: its uid (Unix, the scratch
    /// home's owner) or its SID (Windows), so in-process requests and the CLI's are the
    /// same principal.
    fn owner_principal(home: &Path) -> PrincipalRef {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            PrincipalRef::UnixUser {
                uid: std::fs::metadata(home).unwrap().uid(),
            }
        }
        #[cfg(windows)]
        {
            let _ = home;
            PrincipalRef::WindowsUser {
                sid: heimdall_ipc::windows::current_user_sid().unwrap(),
            }
        }
    }

    /// The agent endpoint kind of this platform (a socket path, or a named pipe).
    pub(super) fn endpoint_kind() -> EndpointKind {
        if cfg!(windows) {
            EndpointKind::NamedPipe
        } else {
            EndpointKind::UnixSocket
        }
    }

    /// The minimal environment a process of this platform needs, with `home` as the
    /// user's home: Unix `PATH=/usr/bin:/bin` and `HOME`; Windows the in-box OpenSSH,
    /// System32 and the Windows directory on `PATH` (the E6 baseline, as the native
    /// harness puts it first), `SystemRoot`, `SystemDrive`, `TEMP`/`TMP` and the profile
    /// (`USERPROFILE`, and `HOME` for Git).
    pub(super) fn platform_env(home: &Path) -> Vec<(OsString, OsString)> {
        let mut env: Vec<(OsString, OsString)> = Vec::new();
        if cfg!(windows) {
            let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
            let root = PathBuf::from(root);
            let path = std::env::join_paths([
                root.join("System32").join("OpenSSH"),
                root.join("System32"),
                root.clone(),
            ])
            .unwrap();
            env.push(("PATH".into(), path));
            env.push(("SystemRoot".into(), root.into_os_string()));
            for k in ["SystemDrive", "TEMP", "TMP"] {
                if let Some(v) = std::env::var_os(k) {
                    env.push((k.into(), v));
                }
            }
            env.push(("USERPROFILE".into(), home.as_os_str().to_owned()));
            // In-box OpenSSH exits 255 before logging when ProgramData is absent.
            // Keep that required directory in the disposable fixture home too.
            env.push(("ProgramData".into(), home.as_os_str().to_owned()));
        } else {
            env.push(("PATH".into(), "/usr/bin:/bin".into()));
        }
        env.push(("HOME".into(), home.as_os_str().to_owned()));
        env
    }

    impl World {
        /// A scratch home, a fake agent holding `keys` keys, the service started.
        pub(super) fn new(keys: usize) -> World {
            World::with_mode(keys, AgentMode::Normal)
        }

        pub(super) fn with_mode(keys: usize, mode: AgentMode) -> World {
            let home = ScratchHome::new();
            std::fs::create_dir_all(home.root.join("etc-ssh")).unwrap();
            let keys = FixtureKey::generate_many(keys);
            let agent = FakeAgent::start(
                Endpoint::in_scratch(home.scratch(), "agent").unwrap(),
                FakeAgentConfig {
                    keys: keys.clone(),
                    mode,
                },
            );
            let principal = owner_principal(&home.root);
            let mut w = World {
                home,
                service: None,
                agent,
                real: None,
                keys,
                hook: Arc::new(Hook::default()),
                principal,
                n: AtomicU32::new(0),
            };
            w.start();
            w
        }

        pub(super) fn projection(&self) -> ProjectionConfig {
            let paths = SshPaths::with_test_override(
                self.home.git_home.clone(),
                self.home.root.join("etc-ssh"),
            );
            // ADR-0007 §12.32 item 2: the snapshot of an original user file is the
            // writer's, so the runtime under test is given the scratch state directory.
            let mut c =
                ProjectionConfig::new(paths, Platform::current(), self.home.config_dir.clone())
                    .with_state_dir(self.home.state_dir.clone());
            c.env = Env::from_vars([
                ("HOME", self.home.git_home.display().to_string()),
                ("GIT_CONFIG_NOSYSTEM", "1".to_owned()),
            ]);
            let h: Arc<dyn ReplaceHook> = self.hook.clone();
            c.hook = Some(h);
            c
        }

        pub(super) fn start(&mut self) {
            let projection = self.projection();
            let root = self.home.root.clone();
            let token = CancellationToken::new();
            let service_token = token.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            let thread = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let handle = rt.handle().clone();
                rt.block_on(async move {
                    let clock =
                        Arc::new(heimdall_runtime::platform::SystemClock::try_new().unwrap());
                    let mut o = ServiceOptions::with_clock(
                        clock,
                        heimdall_testkit::ScriptedTimeSync::new(
                            heimdall_domain::time::SyncStatus::Synchronized,
                        ),
                    );
                    o.projection = ProjectionWiring::Config(Box::new(projection));
                    o.existing_access = true;
                    let service = Service::start_with(
                        Paths::under(&root),
                        Config::default(),
                        o,
                        service_token,
                    )
                    .await
                    .unwrap();
                    let _ = tx.send((
                        handle,
                        service.operations().clone(),
                        Arc::clone(service.store()),
                    ));
                    let _ = service.run().await;
                });
            });
            let (handle, ops, store) = rx.recv().expect("the service started");
            self.service = Some(Running {
                ops,
                store,
                token,
                handle,
                thread,
            });
        }

        pub(super) fn stop(&mut self) {
            if let Some(s) = self.service.take() {
                s.token.cancel();
                let _ = s.thread.join();
            }
        }

        /// Whether the service thread still serves (an `uninstall` stops it).
        pub(super) fn serving(&self) -> bool {
            self.service
                .as_ref()
                .is_some_and(|s| !s.thread.is_finished())
                && self.home.root.join("run/instance.json").exists()
        }

        fn on<T: Send + 'static>(
            &self,
            f: impl std::future::Future<Output = T> + Send + 'static,
        ) -> T {
            let (tx, rx) = std::sync::mpsc::channel();
            self.service.as_ref().unwrap().handle.spawn(async move {
                let _ = tx.send(f.await);
            });
            rx.recv().expect("the service task finished")
        }

        fn ops(&self) -> &Operations {
            &self.service.as_ref().unwrap().ops
        }

        pub(super) fn store(&self) -> Arc<heimdall_store::Store> {
            Arc::clone(&self.service.as_ref().unwrap().store)
        }

        fn attended(&self) -> Caller {
            Caller {
                context: CallerContext {
                    principal: self.principal.clone(),
                    role: ClientRole::Owner,
                    remote_client: None,
                },
                attendance: Attendance::Attended {
                    since: heimdall_contract::Timestamp::now(),
                },
                interaction: InteractionMode::Interactive,
            }
        }

        pub(super) fn next_id(&self, what: &str) -> RequestId {
            let n = self.n.fetch_add(1, Ordering::SeqCst);
            rid(&format!("r-{what}-{n}"))
        }

        pub(super) fn catalog(&self, req: CatalogRequest) -> Result<Value, OpError> {
            let caller = self.attended();
            let ops = self.ops().clone();
            self.on(async move { ops.catalog(&caller, req).await.map(|c| c.data) })
        }

        pub(super) fn setup(&self, req: SetupRequest) -> Result<Value, OpError> {
            let caller = self.attended();
            let ops = self.ops().clone();
            self.on(async move { ops.setup(&caller, req).await.map(|c| c.data) })
        }

        pub(super) fn approve(&self, decision: &str) {
            let caller = self.attended();
            let ops = self.ops().clone();
            let d = decision.to_owned();
            self.on(async move {
                ops.decide(
                    &caller,
                    DecideRequest {
                        decision_id: DecisionId::parse(&d).unwrap(),
                        verdict: Verdict::Approve,
                    },
                )
                .await
                .map(|_| ())
            })
            .unwrap();
        }

        pub(super) fn endpoint(&self) -> EndpointRef {
            let locator = match &self.real {
                Some(r) => r.proxy.endpoint().locator(),
                None => self.agent.endpoint().locator(),
            };
            EndpointRef {
                kind: endpoint_kind(),
                locator: locator.to_str().unwrap().to_owned(),
            }
        }

        /// Start the disposable agent and its counting proxy, holding `keys` (indices).
        pub(super) fn attach_real(&mut self, keys: &[usize]) {
            use heimdall_testkit::agent::{
                AgentOptions, AskpassAnswer, CountingProxy, DisposableSshAgent, KeyConstraints,
            };
            let scratch = self.home.scratch();
            let agent = DisposableSshAgent::start(
                scratch,
                AgentOptions {
                    askpass_log: Some(self.home.root.join("askpass.log")),
                    askpass_answer: AskpassAnswer::Approve,
                },
            )
            .unwrap_or_else(|e| panic!("the disposable ssh-agent: {e}"));
            for k in keys {
                agent
                    .add_key(
                        &self.keys[*k].with_comment(&format!("hm-fixture-k{k}")),
                        KeyConstraints { confirm: false },
                    )
                    .unwrap();
            }
            let proxy = CountingProxy::start(
                &agent.endpoint(),
                Endpoint::in_scratch(scratch, "proxy").unwrap(),
            );
            self.real = Some(RealAgent { agent, proxy });
        }

        /// Adopt key `k` at the fake agent.
        pub(super) fn adopt(&self, k: usize) -> IdentityId {
            let data = self
                .catalog(CatalogRequest::AdoptIdentity {
                    identity: IdentitySpec {
                        source: IdentitySourceSpec::NativeAgent {
                            endpoint: self.endpoint(),
                        },
                        public_key: self.keys[k].public_line_without_comment(),
                        label: None,
                    },
                    request_id: self.next_id("adopt"),
                })
                .unwrap();
            IdentityId::parse(data["identity_id"].as_str().unwrap()).unwrap()
        }

        /// Managed destination `alias` (`dst-<alias>`) for `identity`.
        pub(super) fn managed(
            &self,
            alias: &str,
            host: &str,
            port: Option<u16>,
            account: &str,
            identity: &IdentityId,
        ) {
            self.catalog(CatalogRequest::UpsertDestination {
                destination: DestinationSpec {
                    id: DestinationId::parse(&format!("dst-{alias}")).unwrap(),
                    alias: alias.to_owned(),
                    definition: DestinationDefinitionSpec::Managed {
                        hostname: host.to_owned(),
                        port,
                        account: AccountName::parse(account).unwrap(),
                        identity: identity.clone(),
                        jump: None,
                    },
                    label: None,
                },
                request_id: self.next_id("dest"),
            })
            .unwrap();
        }

        /// Profile `work` over `aliases` (as `account`), covered by policy `pol`.
        pub(super) fn profile(&self, aliases: &[&str], account: &str) {
            self.profile_as("work", "pol", aliases, account);
        }

        /// Profile `name` over `aliases` (as `account`), covered by standing policy
        /// `policy`.
        pub(super) fn profile_as(&self, name: &str, policy: &str, aliases: &[&str], account: &str) {
            use heimdall_domain::environment::{
                EnvironmentKind, EnvironmentPermissions, EnvironmentRecord,
            };
            use heimdall_domain::policy::{
                PauseState, PolicyRevision, PolicySource, StandingPolicy,
            };
            use heimdall_domain::scope::{AccessPair, Scope};
            let pair = |a: &str| AccessPairRef {
                destination: DestinationId::parse(&format!("dst-{a}")).unwrap(),
                account: AccountName::parse(account).unwrap(),
            };
            self.catalog(CatalogRequest::UpsertProfile {
                profile: ProfileSpec {
                    id: ProfileId::parse(name).unwrap(),
                    pairs: aliases.iter().map(|a| pair(a)).collect(),
                    label: None,
                },
                request_id: self.next_id("profile"),
            })
            .unwrap();
            let env = self.ops().environment().clone();
            let pairs: std::collections::BTreeSet<AccessPair> = aliases
                .iter()
                .map(|a| AccessPair {
                    destination: DestinationId::parse(&format!("dst-{a}")).unwrap(),
                    account: AccountName::parse(account).unwrap(),
                })
                .collect();
            self.store()
                .transaction(|tx| {
                    tx.upsert_environment(&EnvironmentRecord {
                        id: env.clone(),
                        device: heimdall_contract::ids::DeviceId::from_random_bytes([8; 16]),
                        kind: EnvironmentKind::NativeSession,
                        label: None,
                        permissions: EnvironmentPermissions {
                            automatic_activation: true,
                            managed_signing: true,
                            issuer_access: true,
                        },
                    })?;
                    tx.upsert_policy(
                        &StandingPolicy {
                            id: PolicyId::parse(policy).unwrap(),
                            revision: PolicyRevision(1),
                            profile: ProfileId::parse(name).unwrap(),
                            workspace: None,
                            scope: Scope {
                                pairs: pairs.clone(),
                                capabilities: [
                                    heimdall_contract::request::Capability::SshAuthentication,
                                ]
                                .into_iter()
                                .collect(),
                            },
                            environments: [env.clone()].into_iter().collect(),
                            max_window: Duration::from_secs(2 * 3600),
                            pause: PauseState::Active,
                            cutoff_at: None,
                            source: PolicySource::SetupDefault,
                            // M03 wave 0 (A1): fail closed until U0b
                            lock_behavior: Default::default(),
                            connection: Default::default(),
                            default: false,
                        },
                        false,
                    )
                })
                .unwrap();
        }

        /// Preview and apply (approved), in process.
        pub(super) fn project(&self) {
            let plan: SetupPlan = serde_json::from_value(
                self.setup(SetupRequest::Preview {
                    intent: PreviewIntent::Apply {
                        include_git: false,
                        distribution: None,
                        items: Default::default(),
                    },
                })
                .unwrap(),
            )
            .unwrap();
            let id = self.next_id("apply");
            let apply = |id: RequestId| SetupRequest::Apply {
                plan_digest: plan.plan_digest.clone(),
                request_id: id,
            };
            if let Err(e) = self.setup(apply(id.clone())) {
                self.approve(e.next.decision_ref.as_deref().unwrap());
                self.setup(apply(id)).unwrap();
            }
        }

        /// Declare `identity` `none` (attended, approved), in process.
        pub(super) fn declare(&self, identity: &IdentityId) {
            let id = self.next_id("declare");
            let req = || CatalogRequest::DeclareInteraction {
                identity: identity.clone(),
                interaction: DeclaredInteraction::None,
                request_id: id.clone(),
            };
            let e = self.catalog(req()).unwrap_err();
            self.approve(e.next.decision_ref.as_deref().unwrap());
            self.catalog(req()).unwrap();
        }

        /// The environment every heimdall process gets.
        pub(super) fn env(&self) -> Vec<(OsString, OsString)> {
            let g = &self.home.git_home;
            let mut env = platform_env(g);
            env.extend([
                (
                    "HEIMDALL_HOME".into(),
                    self.home.root.clone().into_os_string(),
                ),
                ("HEIMDALL_TEST_SSH_HOME".into(), g.clone().into_os_string()),
                // ⟨ADR-0008 §17.33 item 14⟩ The purge's secure-path check starts at this
                // owner-only scratch root (a strict ancestor of `state/` and `run/`), so Linux
                // hosts' sticky `/tmp` above it is not checked; macOS takes the same path.
                (
                    "HEIMDALL_TEST_PURGE_TRUSTED_TOP".into(),
                    self.home.root.clone().into_os_string(),
                ),
                ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
                (
                    "GIT_CONFIG_GLOBAL".into(),
                    g.join(".gitconfig").into_os_string(),
                ),
                (
                    "SSH_AUTH_SOCK".into(),
                    self.home.decoy_agent().endpoint().locator(),
                ),
            ]);
            // ⟨M08 W4-RF4b; AGENTS.md⟩ Scratch key stores, never the account's.
            env.extend(
                heimdall_testkit::home::fixture_store_env(&self.home.root)
                    .map(|(k, v)| (k.into(), v)),
            );
            env
        }

        /// `heimdall <args>` with this world's environment and `extra`. A command that
        /// could start a runtime is refused while the service is stopped (module docs).
        pub(super) fn command(&self, args: &[OsString], extra: &[(&str, &OsStr)]) -> Command {
            let doctor_only = args.iter().any(|a| a == "doctor");
            assert!(
                self.serving() || doctor_only,
                "the in-process service is stopped: {args:?} could start a runtime on the account's files"
            );
            let mut cmd = Command::new(bin());
            cmd.args(args).env_clear().current_dir(&self.home.root);
            for (k, v) in self.env() {
                cmd.env(k, v);
            }
            for (k, v) in extra {
                cmd.env(k, v);
            }
            cmd.stdin(Stdio::null());
            cmd
        }

        pub(super) fn cli(&self, args: &[&str]) -> Out {
            Out::of(self.command(&os(args), &[]).output().unwrap())
        }

        pub(super) fn cli_with(&self, args: &[&str], extra: &[(&str, &OsStr)]) -> Out {
            Out::of(self.command(&os(args), extra).output().unwrap())
        }

        /// P's path.
        pub(super) fn p(&self) -> PathBuf {
            self.home.config_dir.join("ssh_config")
        }

        /// Every file under the scratch tree that setup may touch, with its bytes.
        pub(super) fn tree(&self) -> Vec<(PathBuf, Vec<u8>)> {
            let mut out = Vec::new();
            for dir in [
                &self.home.ssh_dir,
                &self.home.config_dir,
                &self.home.git_home,
            ] {
                walk(dir, &mut out);
            }
            out.sort();
            out
        }
    }

    fn walk(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(m) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if m.is_dir() {
                walk(&p, out);
            } else if m.is_file() {
                out.push((p.clone(), std::fs::read(&p).unwrap_or_default()));
            }
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            self.stop();
            if let Some(mut r) = self.real.take() {
                r.proxy.stop();
                r.agent.stop();
            }
        }
    }
}

/// The contract suite's JSON Schema validator (`tests/contracts/jsonschema_lite.rs`),
/// copied: no schema-validation crate is pinned, and suites are not `#[path]`-included.
#[allow(dead_code, clippy::all)]
mod jsonschema_lite {
    //! A small JSON Schema (draft 2020-12 subset) validator.
    //!
    //! No schema-validation crate is pinned in the workspace, so this covers exactly the
    //! keywords `schemars` emits for the public contract. An unsupported keyword is a
    //! test failure (never silently ignored), so a schema change that introduces new
    //! constraints cannot weaken the example checks unnoticed.

    use serde_json::Value;

    /// Keywords that carry no validation semantics.
    const ANNOTATIONS: &[&str] = &[
        "$schema",
        "$defs",
        "title",
        "description",
        "default",
        "format",
        "examples",
        "deprecated",
    ];

    /// Validate `instance` against `root` (the whole schema document).
    pub(crate) fn validate(root: &Value, instance: &Value) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        check(root, root, instance, "$", &mut errors);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    fn type_matches(name: &str, v: &Value) -> bool {
        match name {
            "null" => v.is_null(),
            "boolean" => v.is_boolean(),
            "string" => v.is_string(),
            "array" => v.is_array(),
            "object" => v.is_object(),
            "number" => v.is_number(),
            "integer" => v.is_i64() || v.is_u64(),
            _ => false,
        }
    }

    fn resolve<'a>(root: &'a Value, reference: &str) -> Option<&'a Value> {
        let pointer = reference.strip_prefix('#')?;
        root.pointer(pointer)
    }

    fn check(root: &Value, schema: &Value, inst: &Value, path: &str, errors: &mut Vec<String>) {
        let obj = match schema {
            Value::Bool(true) => return,
            Value::Bool(false) => {
                errors.push(format!("{path}: schema `false` rejects everything"));
                return;
            }
            Value::Object(map) => map,
            other => {
                errors.push(format!("{path}: schema is not an object: {other}"));
                return;
            }
        };
        for (key, value) in obj {
            match key.as_str() {
                k if ANNOTATIONS.contains(&k) => {}
                "$ref" => match value.as_str().and_then(|r| resolve(root, r)) {
                    Some(target) => check(root, target, inst, path, errors),
                    None => errors.push(format!("{path}: unresolvable $ref {value}")),
                },
                "type" => {
                    let ok = match value {
                        Value::String(t) => type_matches(t, inst),
                        Value::Array(ts) => ts
                            .iter()
                            .any(|t| t.as_str().is_some_and(|t| type_matches(t, inst))),
                        _ => false,
                    };
                    if !ok {
                        errors.push(format!("{path}: expected type {value}, got {inst}"));
                    }
                }
                "const" => {
                    if inst != value {
                        errors.push(format!("{path}: expected const {value}, got {inst}"));
                    }
                }
                "enum" => {
                    let ok = value.as_array().is_some_and(|vs| vs.contains(inst));
                    if !ok {
                        errors.push(format!("{path}: {inst} not in enum"));
                    }
                }
                "minimum" | "maximum" => {
                    if let (Some(bound), Some(n)) = (value.as_f64(), inst.as_f64()) {
                        let bad = if key == "minimum" {
                            n < bound
                        } else {
                            n > bound
                        };
                        if bad {
                            errors.push(format!("{path}: {n} violates {key} {bound}"));
                        }
                    }
                }
                "properties" => {
                    if let (Some(props), Some(map)) = (value.as_object(), inst.as_object()) {
                        for (name, sub) in props {
                            if let Some(child) = map.get(name) {
                                check(root, sub, child, &format!("{path}.{name}"), errors);
                            }
                        }
                    }
                }
                "required" => {
                    if let (Some(names), Some(map)) = (value.as_array(), inst.as_object()) {
                        for name in names.iter().filter_map(Value::as_str) {
                            if !map.contains_key(name) {
                                errors.push(format!("{path}: missing required `{name}`"));
                            }
                        }
                    }
                }
                "additionalProperties" => {
                    // The public schemas tolerate unknown fields; a restriction here
                    // would contradict ADR-0006 section 9, so surface it.
                    errors.push(format!(
                        "{path}: additionalProperties {value} contradicts unknown-field tolerance"
                    ));
                }
                "items" => {
                    if let Some(items) = inst.as_array() {
                        let skip = obj
                            .get("prefixItems")
                            .and_then(Value::as_array)
                            .map_or(0, Vec::len);
                        for (i, item) in items.iter().enumerate().skip(skip) {
                            check(root, value, item, &format!("{path}[{i}]"), errors);
                        }
                    }
                }
                "prefixItems" => {
                    if let (Some(subs), Some(items)) = (value.as_array(), inst.as_array()) {
                        for (i, (sub, item)) in subs.iter().zip(items).enumerate() {
                            check(root, sub, item, &format!("{path}[{i}]"), errors);
                        }
                    }
                }
                "minItems" | "maxItems" => {
                    if let (Some(bound), Some(items)) = (value.as_u64(), inst.as_array()) {
                        let len = items.len() as u64;
                        let bad = if key == "minItems" {
                            len < bound
                        } else {
                            len > bound
                        };
                        if bad {
                            errors.push(format!("{path}: {len} items violates {key} {bound}"));
                        }
                    }
                }
                "uniqueItems" => {
                    if value == &Value::Bool(true)
                        && let Some(items) = inst.as_array()
                    {
                        for (i, a) in items.iter().enumerate() {
                            if items.iter().skip(i + 1).any(|b| a == b) {
                                errors.push(format!("{path}: duplicate items"));
                                break;
                            }
                        }
                    }
                }
                "anyOf" | "oneOf" | "allOf" => {
                    let subs = value.as_array().map_or(&[][..], Vec::as_slice);
                    let matching = subs
                        .iter()
                        .filter(|sub| {
                            let mut scratch = Vec::new();
                            check(root, sub, inst, path, &mut scratch);
                            scratch.is_empty()
                        })
                        .count();
                    let ok = match key.as_str() {
                        "anyOf" => matching >= 1,
                        "oneOf" => matching == 1,
                        _ => matching == subs.len(),
                    };
                    if !ok {
                        errors.push(format!(
                            "{path}: {key} matched {matching} of {} alternatives for {inst}",
                            subs.len()
                        ));
                    }
                }
                other => errors.push(format!("{path}: unsupported schema keyword `{other}`")),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use serde_json::json;

        use super::validate;

        #[test]
        fn accepts_and_rejects_basic_shapes() {
            let schema = json!({
                "type": "object",
                "properties": {
                    "n": {"type": "integer", "minimum": 0},
                    "k": {"oneOf": [{"type": "string", "const": "a"}, {"type": "string", "const": "b"}]},
                    "xs": {"type": "array", "items": {"$ref": "#/$defs/S"}},
                    "t": {"type": "array", "prefixItems": [{"type": "string"}, {"type": "string"}],
                           "minItems": 2, "maxItems": 2},
                    "o": {"anyOf": [{"type": "string"}, {"type": "null"}]}
                },
                "required": ["n"],
                "$defs": {"S": {"type": "string"}}
            });
            let good =
                json!({"n": 1, "k": "a", "xs": ["x"], "t": ["a", "b"], "o": null, "extra": 1});
            assert!(validate(&schema, &good).is_ok());
            for bad in [
                json!({}),
                json!({"n": -1}),
                json!({"n": 1.5}),
                json!({"n": 1, "k": "c"}),
                json!({"n": 1, "xs": [1]}),
                json!({"n": 1, "t": ["a"]}),
                json!({"n": 1, "o": 3}),
            ] {
                assert!(validate(&schema, &bad).is_err(), "{bad}");
            }
        }

        #[test]
        fn one_of_requires_exactly_one_match() {
            let schema = json!({"oneOf": [{"type": "integer"}, {"type": "number"}]});
            assert!(validate(&schema, &json!(1)).is_err(), "matches both");
            assert!(validate(&schema, &json!(1.5)).is_ok());
        }

        #[test]
        fn unsupported_keywords_fail_loudly() {
            let schema = json!({"type": "string", "pattern": "^a$"});
            let errs = validate(&schema, &json!("a")).unwrap_err();
            assert!(errs[0].contains("unsupported schema keyword"));
        }

        #[test]
        fn unique_items_detects_duplicates() {
            let schema = json!({"type": "array", "uniqueItems": true});
            assert!(validate(&schema, &json!([1, 2])).is_ok());
            assert!(validate(&schema, &json!([1, 1])).is_err());
        }
    }
}

/// A pseudo-terminal for the owner-prompt cases: the CLI runs as the session leader of
/// a new session whose controlling terminal is the pty's slave (the test binary
/// re-executes itself in child mode, then execs heimdall), so its stdin is a TTY.
#[cfg(unix)]
mod terminal {
    use std::io::Read as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::process::CommandExt as _;
    use std::process::Child;
    use std::time::{Duration, Instant};

    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

    use super::*;

    const SLAVE: &str = "HM_U9_PTY_SLAVE";
    const ARGS: &str = "HM_U9_PTY_ARGS";

    /// Child-mode entry of the pty cases; does nothing in a normal run.
    #[test]
    #[ignore = "child-mode entry of the pty tests, started by them"]
    fn pty_child() {
        let (Some(slave), Some(args)) = (std::env::var_os(SLAVE), std::env::var(ARGS).ok()) else {
            return;
        };
        rustix::process::setsid().unwrap();
        let tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(slave)
            .unwrap();
        rustix::process::ioctl_tiocsctty(&tty).unwrap();
        rustix::stdio::dup2_stdin(&tty).unwrap();
        rustix::stdio::dup2_stdout(&tty).unwrap();
        rustix::stdio::dup2_stderr(&tty).unwrap();
        drop(tty);
        let args: Vec<String> = serde_json::from_str(&args).unwrap();
        // The session starts with the default terminal signals, whatever the test runner
        // ignored (ADR-0007 §12.32 item 9; `heimdall_testkit::term`).
        heimdall_testkit::term::default_terminal_signals_for_exec().unwrap();
        // The binary under test is the one the parent passed (ADR-0007 §12.32 item 10);
        // the variable itself is not part of heimdall's environment.
        let program = bin();
        let err = Command::new(program)
            .args(args)
            .env_remove("HEIMDALL_E2E_BIN")
            .exec();
        panic!("exec failed: {err}");
    }

    /// A pseudo-terminal. It holds a descriptor of its slave for its whole life (ADR-0007
    /// §12.32 item 6): macOS forgets a pty's window size when the last descriptor of its
    /// slave closes. Both descriptors are close-on-exec, so no other test's child
    /// inherits them.
    pub(crate) struct Pty {
        master: OwnedFd,
        slave_fd: Option<OwnedFd>,
        slave: PathBuf,
        output: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl Drop for Pty {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            // With no slave descriptor left once the child has gone, the drain's read
            // returns, so its thread sees `stop` and ends.
            self.slave_fd = None;
        }
    }

    impl Pty {
        pub(crate) fn open() -> Pty {
            let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
            rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC).unwrap();
            grantpt(&master).unwrap();
            unlockpt(&master).unwrap();
            let name = ptsname(&master, Vec::new()).unwrap();
            let slave = PathBuf::from(std::ffi::OsStr::from_bytes(name.as_bytes()));
            let slave_fd = rustix::fs::open(
                &slave,
                rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .unwrap();
            rustix::termios::tcsetwinsize(
                &slave_fd,
                rustix::termios::Winsize {
                    ws_row: 24,
                    ws_col: 80,
                    ws_xpixel: 0,
                    ws_ypixel: 0,
                },
            )
            .unwrap();
            let output = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let reader = master.try_clone().unwrap();
            let sink = std::sync::Arc::clone(&output);
            let done = std::sync::Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut f = std::fs::File::from(reader);
                let mut buf = [0u8; 4096];
                while !done.load(std::sync::atomic::Ordering::SeqCst) {
                    match f.read(&mut buf) {
                        Ok(n) if n > 0 => sink.lock().unwrap().extend_from_slice(&buf[..n]),
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        _ => std::thread::sleep(Duration::from_millis(10)),
                    }
                }
            });
            Pty {
                master,
                slave_fd: Some(slave_fd),
                slave,
                output,
                stop,
            }
        }

        /// The window size the terminal has now, read through the held slave.
        pub(crate) fn size(&self) -> (u16, u16) {
            let w = rustix::termios::tcgetwinsize(self.slave_fd.as_ref().unwrap()).unwrap();
            (w.ws_row, w.ws_col)
        }

        pub(crate) fn write(&self, bytes: &[u8]) {
            use std::io::Write as _;
            let mut f = std::fs::File::from(self.master.try_clone().unwrap());
            f.write_all(bytes).unwrap();
        }

        /// `heimdall <args>` on this terminal with exactly `env`, in `cwd`.
        pub(crate) fn start(
            &self,
            env: &[(OsString, OsString)],
            cwd: &Path,
            args: &[&str],
        ) -> Child {
            self.start_bin(env, cwd, OsStr::new(&bin()), args)
        }

        /// `<program> <args>`, `program` standing for the binary under test. The child
        /// mode's environment is cleared, so the binary is passed to it explicitly
        /// (`HEIMDALL_E2E_BIN`; ADR-0007 §12.32 item 10).
        pub(crate) fn start_bin(
            &self,
            env: &[(OsString, OsString)],
            cwd: &Path,
            program: &OsStr,
            args: &[&str],
        ) -> Child {
            let json = serde_json::to_string(&args).unwrap();
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.args([
                "--exact",
                "terminal::pty_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
                "-q",
            ])
            .env_clear()
            .current_dir(cwd);
            for (k, v) in env {
                cmd.env(k, v);
            }
            cmd.env(SLAVE, &self.slave)
                .env(ARGS, &json)
                .env("HEIMDALL_E2E_BIN", program)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        }

        pub(crate) fn transcript(&self) -> String {
            String::from_utf8_lossy(&self.output.lock().unwrap()).into_owned()
        }
    }

    /// `heimdall <args>` on a fresh pty: whenever a confirmation prompt (`[y/N]`)
    /// appears, type `answer` (bytes) once; return the exit status and the transcript.
    pub(crate) fn answer(
        env: &[(OsString, OsString)],
        cwd: &Path,
        args: &[&str],
        answer: &[u8],
    ) -> (Option<i32>, String) {
        let pty = Pty::open();
        let mut child = pty.start(env, cwd, args);
        let deadline = Instant::now() + Duration::from_secs(90);
        let mut answered = 0;
        let code = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break s.code();
            }
            if pty.transcript().matches("[y/N]").count() > answered {
                pty.write(answer);
                answered += 1;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the pty child did not exit in time: {}", pty.transcript());
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        std::thread::sleep(Duration::from_millis(150));
        let t = pty.transcript();
        assert_no_canary(&t);
        (code, t)
    }

    /// ADR-0007 §12.32 items 6 and 10: the child mode runs the binary its parent names
    /// (its environment is cleared, so it cannot fall back on the parent's
    /// `HEIMDALL_E2E_BIN`; a native run copies the binaries elsewhere), and the program
    /// sees the pty's 24×80 (the Pty holds its slave, so macOS keeps the size). A stub
    /// stands for the binary under test.
    #[test]
    fn pty_child_runs_the_named_binary_at_the_pty_size() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let seen = dir.path().join("seen");
        let stub = dir.path().join("stub-heimdall");
        std::fs::write(
            &stub,
            format!(
                "#!/bin/sh\nprintf '%s|' \"$*\" > '{0}'\nstty size >> '{0}'\n",
                seen.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let pty = Pty::open();
        assert_eq!(pty.size(), (24, 80));
        let env = [(OsString::from("PATH"), OsString::from("/usr/bin:/bin"))];
        let mut child = pty.start_bin(&env, dir.path(), stub.as_os_str(), &["probe", "one"]);
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break s;
            }
            assert!(Instant::now() < deadline, "the stub did not finish");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.code(), Some(0), "{}", pty.transcript());
        assert_eq!(
            std::fs::read_to_string(&seen).unwrap().trim(),
            "probe one|24 80"
        );
    }

    /// The last JSON envelope in a pty transcript.
    pub(crate) fn envelope(transcript: &str) -> Value {
        transcript
            .lines()
            .rev()
            .find_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
            .unwrap_or_else(|| panic!("no envelope: {transcript}"))
    }
}

/// ⟨M07 W7b; ADR-0007 §12.52⟩ The Windows pseudoconsole (ConPTY) driver of this suite's
/// terminal cases: `heimdall_testkit::console`, the Windows form of [`terminal`]'s pty child
/// (`e2e_cli_m03`'s `windows_console` is the model).
///
/// The pseudoconsole runs this test binary again in child mode ([`console_child`]): attached
/// to the pseudoconsole, it starts `heimdall` with **stdin the console** (so
/// `stdin().is_terminal()` holds and the run is interactive, as on a terminal) and stdout
/// and stderr **files of its own**, waits, and exits with heimdall's exit code. The
/// confirmation prompt is written to stderr (`output::prompt`), so a case reads the prompt,
/// the disclosures before it and the envelope byte for byte from those files, never from the
/// console's re-rendered text; it types its answer at the console. Every program heimdall
/// starts inherits the same console and files.
#[cfg(windows)]
mod windows_console {
    use std::time::{Duration, Instant};

    use heimdall_testkit::console::{Terminal, TerminalCommand};

    use super::*;

    const ARGV: &str = "HM_W7B_CONSOLE_ARGV";
    const ENVS: &str = "HM_W7B_CONSOLE_ENV";
    const STDOUT: &str = "HM_W7B_CONSOLE_STDOUT";
    const STDERR: &str = "HM_W7B_CONSOLE_STDERR";

    /// How long a case waits for a prompt or for the program to end.
    pub(crate) const LIMIT: Duration = Duration::from_secs(120);

    /// Child-mode entry (module docs); does nothing in a normal run.
    #[test]
    #[ignore = "child-mode entry of the Windows console cases, started by them"]
    fn console_child() {
        let (Ok(argv), Ok(envs), Some(stdout), Some(stderr)) = (
            std::env::var(ARGV),
            std::env::var(ENVS),
            std::env::var_os(STDOUT),
            std::env::var_os(STDERR),
        ) else {
            return;
        };
        let argv: Vec<String> = serde_json::from_str(&argv).unwrap();
        let envs: Vec<(String, String)> = serde_json::from_str(&envs).unwrap();
        let status = Command::new(&argv[0])
            .args(&argv[1..])
            .env_clear()
            .envs(envs)
            .stdin(Stdio::inherit())
            .stdout(std::fs::File::create(stdout).unwrap())
            .stderr(std::fs::File::create(stderr).unwrap())
            .status()
            .unwrap_or_else(|e| panic!("the case's program did not start: {e}"));
        std::process::exit(status.code().unwrap_or(-1));
    }

    /// `env`, plus the Windows system variables it does not set (the networking, crypto
    /// and process APIs read them) and the scratch fixture key stores in `root` (AGENTS.md:
    /// a debug heimdall that reaches a key store never uses the account's).
    pub(crate) fn with_system(
        root: &Path,
        env: Vec<(OsString, OsString)>,
    ) -> Vec<(OsString, OsString)> {
        let mut env = env;
        let mgmt = root.join("fixture-mgmt-store");
        let iroh = root.join("fixture-iroh-store");
        env.extend([
            ("HEIMDALL_TEST_SECRET_STORE".into(), "scratch".into()),
            (
                "HEIMDALL_TEST_MGMT_STORE".into(),
                format!("fixture-file:{}", mgmt.display()).into(),
            ),
            ("HEIMDALL_TEST_IROH_KEY_STORE".into(), iroh.into_os_string()),
        ]);
        for k in ["SystemRoot", "windir", "ComSpec", "PATHEXT", "TEMP", "TMP"] {
            let set = env
                .iter()
                .any(|(n, _)| n.to_string_lossy().eq_ignore_ascii_case(k));
            if !set && let Some(v) = std::env::var_os(k) {
                env.push((k.into(), v));
            }
        }
        env
    }

    /// One started case: the console and the case's output files.
    pub(crate) struct Case {
        term: Terminal,
        stdout: PathBuf,
        stderr: PathBuf,
    }

    /// `heimdall <args>` with exactly `env` on a new pseudoconsole, in `cwd`; its stdout and
    /// stderr go to `<dir>/<case>.stdout` and `.stderr`.
    pub(crate) fn start(
        dir: &Path,
        cwd: &Path,
        case: &str,
        args: &[OsString],
        env: &[(OsString, OsString)],
    ) -> Case {
        let stdout = dir.join(format!("{case}.stdout"));
        let stderr = dir.join(format!("{case}.stderr"));
        let mut argv = vec![bin()];
        argv.extend(args.iter().map(|a| a.to_string_lossy().into_owned()));
        let vars: Vec<(String, String)> = env
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            })
            .collect();
        let term = TerminalCommand::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "windows_console::console_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
                "-q",
            ])
            .current_dir(cwd)
            .size(200, 50)
            .env(ARGV, serde_json::to_string(&argv).unwrap())
            .env(ENVS, serde_json::to_string(&vars).unwrap())
            .env(STDOUT, &stdout)
            .env(STDERR, &stderr)
            .spawn()
            .unwrap_or_else(|e| panic!("{case}: the pseudoconsole did not start: {e}"));
        Case {
            term,
            stdout,
            stderr,
        }
    }

    impl Case {
        /// What the program wrote to stderr so far.
        pub(crate) fn stderr(&self) -> String {
            std::fs::read_to_string(&self.stderr).unwrap_or_default()
        }

        /// Wait until stderr holds `needle` (a prompt); panics with what was written and
        /// the exit code otherwise.
        pub(crate) fn wait_stderr(&mut self, needle: &str) -> String {
            let deadline = Instant::now() + LIMIT;
            loop {
                let text = self.stderr();
                if text.contains(needle) {
                    return text;
                }
                if let Some(code) = self.term.try_wait() {
                    std::thread::sleep(Duration::from_millis(300));
                    let text = self.stderr();
                    assert!(
                        text.contains(needle),
                        "the program exited ({code}) before {needle:?}; stderr: {text}; console: {}",
                        self.term.text()
                    );
                    return text;
                }
                assert!(
                    Instant::now() < deadline,
                    "{needle:?} did not show in time; stderr: {text}; console: {}",
                    self.term.text()
                );
                std::thread::sleep(Duration::from_millis(25));
            }
        }

        /// Type `bytes` at the console, after a short pause (the program's read is posted).
        pub(crate) fn send(&mut self, bytes: &[u8]) {
            std::thread::sleep(Duration::from_millis(300));
            self.term.send(bytes).unwrap();
        }

        /// Wait for the program to end: its exit code, stdout and stderr (scanned for
        /// canaries), and the console's text.
        pub(crate) fn finish(&mut self) -> (Out, String) {
            let code = self.term.wait(LIMIT);
            let console = self.term.text();
            let code = code.unwrap_or_else(|| {
                panic!(
                    "the case did not finish; stderr: {}; console: {console}",
                    self.stderr()
                )
            });
            let o = Out {
                code: Some(code),
                stdout: std::fs::read_to_string(&self.stdout).unwrap_or_default(),
                stderr: self.stderr(),
            };
            assert_no_canary(&o.stdout);
            assert_no_canary(&o.stderr);
            assert_no_canary(&console);
            assert!(
                !o.stderr.contains("panicked") && !console.contains("panicked"),
                "{o:?}\n{console}"
            );
            (o, console)
        }
    }
}

/// Cross-platform: a usage error exits 2 with one schema-valid `USAGE_ERROR` envelope,
/// before any runtime contact (the Heimdall home is never created).
#[test]
fn u9_usage_errors_exit_2_before_any_runtime_contact() {
    let scratch = tempfile::tempdir().unwrap();
    for (i, line) in [
        &["setup", "repair", "nonsense", "rerender"][..],
        &["setup", "repair", "--operation", "op_x", "later"],
        &["setup", "repair", "projection_held", "retry_held"],
        &["doctor", "--active-probe", "everything"],
        &["profile", "create", "p", "--pair", "no-colon"],
        &[
            "destination",
            "add",
            "lab",
            "--hostname",
            "h.example.invalid",
        ],
    ]
    .iter()
    .enumerate()
    {
        let home = scratch.path().join(format!("h{i}"));
        let mut cmd = Command::new(bin());
        cmd.arg("--json")
            .arg("--non-interactive")
            .args(*line)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HEIMDALL_HOME", &home)
            .env("HEIMDALL_TEST_SSH_HOME", scratch.path())
            .stdin(Stdio::null());
        let out = Out::of(cmd.output().unwrap());
        assert_eq!(out.code, Some(2), "{line:?}: {out:?}");
        let env = out.json();
        assert_eq!(env["code"], "USAGE_ERROR", "{line:?}");
        assert_envelope_valid(&env);
        assert!(
            !home.join("run").exists(),
            "{line:?} reached for the runtime"
        );
    }
}

/// The `--json` and `--non-interactive` cases of uninstall, doctor, setup preview and
/// status and the catalog: they run on every platform (ADR-0007 §12.32 item 4). The pty
/// cases are in [`unix`] and [`ssh`], macOS and Linux only (case-index.json
/// `platform_only`); Windows interactive confirmation is the pseudoconsole drivers' row.
mod json {
    use heimdall_contract::ids::IdentityId;
    use heimdall_contract::provider::EndpointRef;

    use super::world::{World, endpoint_kind, platform_env};
    use super::*;

    pub(super) const ALPHA: &str = "alpha";
    pub(super) const USER: &str =
        "Host other\n    HostName other.example.invalid\n    User fixture\n";

    /// Key 0 adopted at the fake agent for `alpha`, profile `work`, the user file
    /// [`USER`], and (with `project`) the projection applied in process.
    pub(super) fn single(project: bool) -> (World, IdentityId) {
        let w = World::new(1);
        w.home.write_user_config(USER).unwrap();
        let id = w.adopt(0);
        w.managed(ALPHA, "alpha.example.invalid", None, "fixture", &id);
        w.profile(&[ALPHA], "fixture");
        if project {
            w.project();
        }
        (w, id)
    }

    pub(super) fn user(w: &World) -> String {
        std::fs::read_to_string(&w.home.user_config).unwrap()
    }

    /// The operation of a refusal or result.
    pub(super) fn op_of(env: &Value) -> String {
        env["operation_id"]
            .as_str()
            .or_else(|| env["next"]["operation_id"].as_str())
            .unwrap_or_else(|| panic!("no operation: {env}"))
            .to_owned()
    }

    /// `heimdall --json --non-interactive <args>`.
    pub(super) fn ni(w: &World, args: &[&str]) -> Out {
        let mut all = vec!["--json", "--non-interactive"];
        all.extend_from_slice(args);
        w.cli(&all)
    }

    /// A program `run` resolves on this platform. The cases using it are refused before
    /// the launch, so it never runs.
    fn present_program() -> String {
        if cfg!(windows) {
            let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
            PathBuf::from(root)
                .join("System32")
                .join("cmd.exe")
                .display()
                .to_string()
        } else {
            "/usr/bin/true".to_owned()
        }
    }

    /// An agent endpoint of this platform's kind where nothing listens.
    fn absent_endpoint(w: &World) -> EndpointRef {
        let locator = if cfg!(windows) {
            format!(
                "\\\\.\\pipe\\hm-gone-{}",
                w.home.root.file_name().unwrap().to_string_lossy()
            )
        } else {
            w.home.root.join("gone.sock").display().to_string()
        };
        EndpointRef {
            kind: endpoint_kind(),
            locator,
        }
    }

    /// ADR-0007 §12.32 item 4: `setup preview`, `setup apply` and `setup status` under
    /// `--json --non-interactive`. The first adoption's preview lists the managed alias
    /// with its restore column; the apply exits 3 with the decision reference and writes
    /// nothing; once the owner approved that decision (in process), a new request applies
    /// once; `setup status` then reports no held operation. Every envelope is
    /// schema-valid.
    #[test]
    fn setup_preview_apply_and_status_json_on_every_platform() {
        let (w, _) = single(false);
        let before = user(&w);
        let preview = ni(&w, &["setup", "preview"]);
        assert_eq!(preview.code, Some(0), "{preview:?}");
        assert_envelope_valid(&preview.json());
        let aliases = preview.json()["data"]["aliases"].clone();
        let alpha = aliases
            .as_array()
            .and_then(|a| a.iter().find(|a| a["alias"] == ALPHA))
            .unwrap_or_else(|| panic!("the plan lists alpha: {aliases}"));
        assert_eq!(alpha["kind"], "managed", "{alpha}");
        assert_eq!(
            alpha["restore"]["digest"].as_str().map(str::len),
            Some(64),
            "{alpha}"
        );
        let apply = ni(&w, &["setup", "apply", "--request-id", "r-json-apply"]);
        assert_eq!(apply.code, Some(3), "{apply:?}");
        assert_eq!(apply.code_str(), "INTERACTION_REQUIRED", "{apply:?}");
        assert_envelope_valid(&apply.json());
        let decision = apply.json()["next"]["decision_ref"]
            .as_str()
            .unwrap_or_else(|| panic!("a decision reference: {apply:?}"))
            .to_owned();
        assert_eq!(user(&w), before, "nothing written before the decision");
        w.approve(&decision);
        // The approval is consent, so the plan previewed now has another digest: a new
        // request applies it (the old request ID never applies a different plan).
        let applied = ni(&w, &["setup", "apply", "--request-id", "r-json-apply-2"]);
        assert_eq!(applied.code, Some(0), "{applied:?}");
        assert_envelope_valid(&applied.json());
        assert_eq!(
            user(&w).matches("# >>> heimdall managed include").count(),
            1
        );
        assert!(w.p().exists(), "P written");
        let status = ni(&w, &["setup", "status"]);
        assert_eq!(status.code, Some(0), "{status:?}");
        let env = status.json();
        assert_envelope_valid(&env);
        assert_eq!(
            env["data"]["held_operations"].as_array().map(Vec::len),
            Some(0),
            "{env}"
        );
    }

    /// ADR-0007 §12.30 item 12: with an agent that lists several identities,
    /// `identity adopt --from-agent` (the explicit agent probe) is a usage error naming
    /// their fingerprints and `--fingerprint`; `--fingerprint <fp>` adopts exactly that
    /// listed identity; an unlisted fingerprint is `NOT_FOUND` and adopts nothing.
    #[test]
    fn identity_adopt_from_agent_fingerprint_chooses_one_listed_identity() {
        let w = World::new(2);
        let agent = w.agent.endpoint().locator();
        let at_agent: [(&str, &OsStr); 1] = [("SSH_AUTH_SOCK", agent.as_os_str())];
        let base = [
            "--json",
            "--non-interactive",
            "identity",
            "adopt",
            "--from-agent",
            "--active-probe",
            "agent",
        ];
        let adopted = |w: &World| {
            w.cli(&["--json", "--non-interactive", "identity", "list"])
                .json()["data"]["identities"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        };
        let several = w.cli_with(&base, &at_agent);
        assert_eq!(several.code, Some(2), "{several:?}");
        let message = several.json()["data"]["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        for k in &w.keys {
            assert!(message.contains(&k.fingerprint()), "{message}");
        }
        assert!(message.contains("--fingerprint"), "{message}");
        assert!(adopted(&w).is_empty());
        let unlisted = heimdall_testkit::agent::FixtureKey::generate().fingerprint();
        let mut line = base.to_vec();
        line.extend(["--fingerprint", unlisted.as_str()]);
        let missing = w.cli_with(&line, &at_agent);
        assert_eq!(missing.code_str(), "NOT_FOUND", "{missing:?}");
        assert!(adopted(&w).is_empty(), "nothing adopted");
        let wanted = w.keys[1].fingerprint();
        let mut line = base.to_vec();
        line.extend(["--fingerprint", wanted.as_str()]);
        let chosen = w.cli_with(&line, &at_agent);
        assert_eq!(chosen.code, Some(0), "{chosen:?}");
        let list = adopted(&w);
        assert_eq!(list.len(), 1, "{list:?}");
        assert_eq!(list[0]["fingerprint"], wanted, "{list:?}");
        assert_eq!(
            list[0]["identity_id"],
            chosen.json()["data"]["identity_id"],
            "{chosen:?}"
        );
    }

    // ---- A11: non-interactive exit codes ---------------------------------------------------

    /// m02-plan U9 `a11_noninteractive_errors_exit_codes`: apply gives 3,
    /// `--require-unattended` gives 4, an absent provider endpoint gives 5, a conflict
    /// gives 6, `LAUNCH_FAILED` gives 127, a usage error gives 2; each envelope is
    /// schema-valid.
    #[test]
    fn a11_noninteractive_errors_exit_codes() {
        let (w, id) = single(true);
        w.declare(&id);
        // 4: the native agent's lock continuity is unknown, which never satisfies it.
        let out = ni(
            &w,
            &[
                "run",
                "--profile",
                "work",
                "--require-unattended",
                "--",
                &present_program(),
            ],
        );
        assert_eq!(out.code, Some(4), "{out:?}");
        // 127: the program cannot be found.
        let out = ni(
            &w,
            &["run", "--profile", "work", "--", "/nonexistent/hm-program"],
        );
        assert_eq!(out.code, Some(127), "{out:?}");
        // 5: an identity adopted at an endpoint that is absent.
        let data = w
            .catalog(heimdall_contract::catalog::CatalogRequest::AdoptIdentity {
                identity: heimdall_contract::catalog::IdentitySpec {
                    source: heimdall_contract::catalog::IdentitySourceSpec::NativeAgent {
                        endpoint: absent_endpoint(&w),
                    },
                    public_key: heimdall_testkit::agent::FixtureKey::generate_many(1)[0]
                        .public_line_without_comment(),
                    label: None,
                },
                request_id: w.next_id("adopt-gone"),
            })
            .unwrap();
        let gone_id = IdentityId::parse(data["identity_id"].as_str().unwrap()).unwrap();
        w.managed("beta", "beta.example.invalid", None, "fixture", &gone_id);
        w.profile_as("gone", "pol-gone", &["beta"], "fixture");
        w.project();
        let out = ni(
            &w,
            &[
                "access",
                "ensure",
                "--profile",
                "gone",
                "--work-id",
                "w5",
                "--request-id",
                "r5",
            ],
        );
        assert_eq!(out.code, Some(5), "{out:?}");
        assert_envelope_valid(&out.json());
        // 3: an apply that needs a decision (a changed managed alias).
        w.managed("beta", "beta2.example.invalid", None, "fixture", &id);
        let out = ni(&w, &["setup", "apply", "--request-id", "r-a3"]);
        assert_eq!(out.code, Some(3), "{out:?}");
        assert_eq!(out.code_str(), "INTERACTION_REQUIRED");
        assert!(out.json()["next"]["decision_ref"].is_string());
        assert_envelope_valid(&out.json());
        // 6: a second setup while that one waits.
        let out = ni(&w, &["setup", "rollback"]);
        assert_eq!(out.code, Some(6), "{out:?}");
        assert_eq!(out.reason(), "setup_in_progress");
        assert_envelope_valid(&out.json());
        // 2: a usage error.
        let out = ni(&w, &["setup", "repair", "nonsense", "rerender"]);
        assert_eq!(out.code, Some(2), "{out:?}");
        assert_envelope_valid(&out.json());
    }

    // ---- A21: doctor -----------------------------------------------------------------------

    /// m02-plan U9 `a21_cli_doctor_json_validates_against_schema`, with ADR-0007 §12.17
    /// item 10 (the CLI fills `LocalContext` from the catalog, read-only) and §12.25
    /// item 2's doctor wiring (`Match localuser` from the account database, never `USER`).
    #[test]
    fn a21_cli_doctor_json_validates_against_schema() {
        let (w, _) = single(true);
        // `Match localuser` reads the account database; on Windows the account is unknown
        // until the native lookup lands (ADR-0007 §12.28 item 4, §13), so the condition is
        // undetermined there and only the Unix file carries it.
        let localuser = if cfg!(unix) {
            "Match localuser hm-not-this-account-u9\n    HostName wrong.example.invalid\n"
        } else {
            ""
        };
        let text = format!(
            "{}{localuser}Host plain\n    HostName right.example.invalid\n",
            user(&w)
        );
        w.home.write_user_config(&text).unwrap();
        let out = w.cli_with(
            &["--json", "--non-interactive", "doctor", "--no-local-exec"],
            &[
                ("USER", OsStr::new("hm-not-this-account-u9")),
                ("LOGNAME", OsStr::new("hm-not-this-account-u9")),
            ],
        );
        assert_eq!(out.code, Some(0), "{out:?}");
        let env = out.json();
        assert_envelope_valid(&env);
        assert_valid("doctor-report", &env["data"]);
        let aliases = env["data"]["aliases"].as_array().unwrap();
        let alpha = aliases.iter().find(|a| a["alias"] == ALPHA).expect("alpha");
        assert_eq!(
            alpha["definition"], "managed",
            "the catalog filled LocalContext"
        );
        assert_eq!(
            alpha["identity_selection"]["selection"], "exclusive",
            "{alpha}"
        );
        let plain = aliases
            .iter()
            .find(|a| a["alias"] == "plain")
            .expect("plain");
        let hostname = plain["behavior"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["directive"] == "HostName")
            .unwrap();
        assert_eq!(
            hostname["values"],
            serde_json::json!(["right.example.invalid"]),
            "{plain}"
        );
        assert!(!w.home.root.join("run/instance.json").exists() || w.serving());
        // --redact: still schema-valid, no host name.
        let red = ni(&w, &["doctor", "--no-local-exec", "--redact"]);
        assert_valid("doctor-report", &red.json()["data"]);
        assert!(!red.stdout.contains("alpha.example.invalid"), "{red:?}");
    }

    /// m02-plan U9 `a11_cli_listing_lapse_recorded_only_when_runtime_running`: the
    /// adopted, declared key is not in the agent. With the runtime stopped, `doctor
    /// --active-probe agent` reports the lapse `recorded: false` with the command and
    /// starts nothing; with it running, the lapse is recorded and a later `run
    /// --non-interactive` is refused.
    #[test]
    fn a11_cli_listing_lapse_recorded_only_when_runtime_running() {
        let mut w = World::new(1);
        w.home.write_user_config(USER).unwrap();
        // A key the agent does not hold, adopted at the agent and declared.
        let absent = heimdall_testkit::agent::FixtureKey::generate_many(1).remove(0);
        let data = w
            .catalog(heimdall_contract::catalog::CatalogRequest::AdoptIdentity {
                identity: heimdall_contract::catalog::IdentitySpec {
                    source: heimdall_contract::catalog::IdentitySourceSpec::NativeAgent {
                        endpoint: w.endpoint(),
                    },
                    public_key: absent.public_line_without_comment(),
                    label: None,
                },
                request_id: w.next_id("adopt"),
            })
            .unwrap();
        let id = IdentityId::parse(data["identity_id"].as_str().unwrap()).unwrap();
        w.managed(ALPHA, "alpha.example.invalid", None, "fixture", &id);
        w.profile(&[ALPHA], "fixture");
        w.project();
        w.declare(&id);
        w.stop();
        let args = [
            "--json",
            "--non-interactive",
            "doctor",
            "--no-local-exec",
            "--active-probe",
            "agent",
        ];
        let out = w.cli(&args);
        assert_eq!(out.code, Some(0), "{out:?}");
        let lapse = out.json()["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["code"] == "interaction_declaration_lapsed")
            .cloned()
            .unwrap_or_else(|| panic!("{out:?}"));
        assert_eq!(lapse["reason"], "not_recorded");
        let message = lapse["message"].as_str().unwrap();
        assert!(message.contains("recorded: false"), "{message}");
        assert!(
            message.contains(&format!("heimdall identity withdraw-declaration {id}")),
            "{message}"
        );
        assert!(
            !w.home.root.join("run/instance.json").exists(),
            "doctor started nothing"
        );
        w.start();
        let out = w.cli(&args);
        let lapse = out.json()["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["code"] == "interaction_declaration_lapsed")
            .cloned()
            .unwrap();
        assert_eq!(lapse["reason"], "recorded", "{out:?}");
        let program = present_program();
        let run = ni(&w, &["run", "--profile", "work", "--", &program]);
        assert_eq!(run.code, Some(3), "{run:?}");
    }

    // ---- uninstall -------------------------------------------------------------------------

    /// `ssh -G -F <scratch config> <alias>`, isolation only.
    fn ssh_g(w: &World, alias: &str) -> String {
        let ssh = heimdall_testkit::home::find_program("ssh").expect("ssh");
        let out = Command::new(ssh)
            .args(w.home.isolation_args())
            .arg("-G")
            .arg(alias)
            .env_clear()
            .envs(platform_env(&w.home.git_home))
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// m02-plan U9 `uninstall_restores_user_bytes_and_effective_config_and_reports_remaining_items`
    /// (A35 T06): the user file is restored byte for byte, `ssh -G` of an unaffected
    /// alias is identical, P and the key files are removed, the runtime stops, and the
    /// report lists the kept state store.
    #[test]
    fn uninstall_restores_user_bytes_and_effective_config_and_reports_remaining_items() {
        let w = World::new(1);
        w.home.write_user_config(USER).unwrap();
        let bytes = std::fs::read(&w.home.user_config).unwrap();
        let effective = ssh_g(&w, "other");
        let id = w.adopt(0);
        w.managed(ALPHA, "alpha.example.invalid", None, "fixture", &id);
        w.project();
        assert_ne!(std::fs::read(&w.home.user_config).unwrap(), bytes);
        let out = ni(&w, &["uninstall"]);
        assert_eq!(out.code, Some(0), "{out:?}");
        let env = out.json();
        assert_envelope_valid(&env);
        assert_eq!(
            std::fs::read(&w.home.user_config).unwrap(),
            bytes,
            "restored byte for byte"
        );
        assert_eq!(ssh_g(&w, "other"), effective);
        assert!(!w.p().exists(), "P removed");
        assert!(
            std::fs::read_dir(w.home.config_dir.join("keys"))
                .map_or(true, |mut d| d.next().is_none()),
            "key files removed"
        );
        assert_eq!(env["data"]["runtime_stopped"], true, "{env}");
        assert!(!w.home.root.join("run/instance.json").exists());
        let kinds: Vec<&str> = env["data"]["remaining"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["kind"].as_str().unwrap())
            .collect();
        assert!(kinds.contains(&"state_store"), "{env}");
        assert!(
            !kinds.contains(&"conflict_file") && !kinds.contains(&"quarantine"),
            "{env}"
        );
        let shown = env["data"]["remaining"].to_string();
        assert!(
            !shown.contains(w.home.git_home.to_str().unwrap()),
            "no absolute home path: {shown}"
        );
    }

    /// ADR-0007 §12.34 item 7: an uninstall is never blocked by the size of what Heimdall
    /// wrote. P grew past `MAX_DIFF_BYTES` in three approved applies of 80 long aliases each
    /// (no single diff was over the bound); the uninstall's rollback shows P as a summary
    /// line, applies, restores the user file byte for byte and removes P.
    #[test]
    fn uninstall_over_a_p_well_beyond_the_diff_bound_rolls_back_and_restores() {
        use heimdall_contract::setup::MAX_DIFF_BYTES;
        let w = World::new(1);
        w.home.write_user_config(USER).unwrap();
        let bytes = std::fs::read(&w.home.user_config).unwrap();
        let id = w.adopt(0);
        let label = "a".repeat(60);
        for prefix in ["a", "b", "c"] {
            for i in 0..80 {
                let alias = format!("{prefix}{i:03}");
                let host = format!("{label}.{label}.{label}.{alias}.example.invalid");
                w.managed(&alias, &host, None, "fixture", &id);
            }
            w.project();
        }
        let p = std::fs::metadata(w.p()).unwrap().len();
        assert!(
            usize::try_from(p).unwrap() > MAX_DIFF_BYTES + MAX_DIFF_BYTES / 4,
            "P is {p} bytes"
        );
        assert_ne!(std::fs::read(&w.home.user_config).unwrap(), bytes);
        let out = ni(&w, &["uninstall"]);
        assert_eq!(out.code, Some(0), "{out:?}");
        let env = out.json();
        assert_envelope_valid(&env);
        assert_ne!(out.reason(), "plan_too_large", "{env}");
        assert_eq!(
            std::fs::read(&w.home.user_config).unwrap(),
            bytes,
            "restored byte for byte"
        );
        assert!(!w.p().exists(), "P removed");
        assert_eq!(env["data"]["runtime_stopped"], true, "{env}");
    }

    // ---- T06's incomplete rollback (ADR-0007 §12.47 item 4, D4) ---------------------------

    /// A directory made owner-only: Unix `0700`; Windows Heimdall's owner-only DACL
    /// (testkit `win`), the form its quarantine check accepts (ADR-0007 §12.43 item 3).
    fn owner_only_dir(dir: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        #[cfg(windows)]
        heimdall_testkit::win::set_owner_only(dir).unwrap();
    }

    /// What protects `path`: its Unix mode bits, or its Windows DACL (never printed).
    fn protection(path: &Path) -> String {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            format!(
                "{:o}",
                std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
            )
        }
        #[cfg(windows)]
        {
            heimdall_testkit::win::dacl_sddl(path).unwrap()
        }
    }

    /// The state of m02-plan U9 `uninstall_with_incomplete_rollback_keeps_artifacts_and_purge_refuses`
    /// (Q6 as qualified): the projection applied, then P edited by the owner (so the
    /// rollback keeps it as a conflict file), and a foreign entry in an owner-only
    /// quarantine directory. The world, the quarantine and the entry.
    fn incomplete_rollback() -> (World, PathBuf, PathBuf) {
        let (w, _) = single(true);
        std::fs::write(w.p(), "# edited by the owner\nHost edited\n").unwrap();
        let q = w.home.config_dir.join(".hm-quarantine");
        std::fs::create_dir_all(&q).unwrap();
        owner_only_dir(&q);
        let entry = q.join("managed_ssh-9-00ff");
        std::fs::write(&entry, b"foreign bytes\n").unwrap();
        (w, q, entry)
    }

    /// ADR-0007 §12.47 item 4 (D4), T06's kept quarantine, through `--json
    /// --non-interactive` on every platform: with P edited and a foreign quarantine
    /// entry, `uninstall` reports `CONFIG_CONFLICT` (exit 6, effect `partial`); it keeps
    /// and lists the state store, the quarantine and the recovery record; the foreign
    /// entry is kept with its bytes, its directory keeps its owner-only protection (on
    /// Windows the DACL), and nothing is purged.
    #[test]
    fn uninstall_with_incomplete_rollback_keeps_the_quarantine_json() {
        let (w, q, entry) = incomplete_rollback();
        let guarded = protection(&q);
        let out = ni(&w, &["uninstall"]);
        assert_eq!(out.code, Some(6), "{out:?}");
        let env = out.json();
        assert_envelope_valid(&env);
        assert_eq!(env["code"], "CONFIG_CONFLICT", "{env}");
        assert_eq!(env["data"]["error"]["effect_status"], "partial", "{env}");
        let kinds: Vec<&str> = env["data"]["remaining"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["kind"].as_str().unwrap())
            .collect();
        for k in ["state_store", "quarantine", "recovery_record"] {
            assert!(kinds.contains(&k), "{k}: {env}");
        }
        assert_eq!(env["data"]["purged"], false, "{env}");
        assert!(
            heimdall_store::layout::db_path(&w.home.state_dir)
                .unwrap()
                .exists(),
            "the store is kept"
        );
        assert_eq!(
            std::fs::read(&entry).unwrap(),
            b"foreign bytes\n",
            "the foreign entry is kept"
        );
        assert!(
            protection(&q) == guarded,
            "the quarantine keeps its owner-only protection"
        );
        let quarantine = env["data"]["quarantine"].to_string();
        assert!(quarantine.contains("managed_ssh-9-00ff"), "{quarantine}");
    }

    /// ADR-0007 §12.47 item 4 (D4), T06's refused purge, through `--json
    /// --non-interactive` on every platform: in the same incomplete-rollback state,
    /// `uninstall --purge-state` is refused (exit 3 `INTERACTION_REQUIRED`, no
    /// `decision_ref`, effect `none`) before anything is read or started, so nothing is
    /// purged or changed: the state store, the edited P, the quarantine with its foreign
    /// entry and its protection, and the serving runtime. (The refusal with exit 6 after
    /// a typed yes needs a terminal: ADR-0007 §12.32 item 4.)
    #[test]
    fn uninstall_with_incomplete_rollback_purge_state_is_refused_json() {
        let (w, q, entry) = incomplete_rollback();
        let guarded = protection(&q);
        let tree = w.tree();
        let out = ni(&w, &["uninstall", "--purge-state"]);
        assert_eq!(out.code, Some(3), "{out:?}");
        let env = out.json();
        assert_envelope_valid(&env);
        assert_eq!(env["code"], "INTERACTION_REQUIRED", "{env}");
        assert!(env["next"]["decision_ref"].is_null(), "{env}");
        assert_eq!(env["data"]["error"]["effect_status"], "none", "{env}");
        let message = env["data"]["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("--purge-state not confirmed")
                && message.contains("nothing was changed"),
            "{message}"
        );
        assert!(
            heimdall_store::layout::db_path(&w.home.state_dir)
                .unwrap()
                .exists(),
            "the store is kept"
        );
        assert_eq!(
            w.tree(),
            tree,
            "nothing changed (P stays as the owner edited it)"
        );
        assert_eq!(
            std::fs::read(&entry).unwrap(),
            b"foreign bytes\n",
            "the foreign entry is kept"
        );
        assert!(
            protection(&q) == guarded,
            "the quarantine keeps its owner-only protection"
        );
        assert!(w.serving(), "the runtime was not stopped");
    }

    /// ⟨M07 W7b⟩ T06's Windows terminal half on a pseudoconsole (ADR-0007 §12.47 item 4,
    /// §12.49 item 2; the console driver is `crate::windows_console`).
    #[cfg(windows)]
    mod console {
        use super::*;
        use crate::windows_console;

        /// ADR-0007 §12.49 item 2: the exit-6 refusal of the purge after a typed yes, in
        /// the incomplete-rollback state of the JSON halves ([`incomplete_rollback`]: P
        /// edited by the owner, a foreign entry in an owner-only quarantine), through `heimdall
        /// --json uninstall --purge-state` on a pseudoconsole: the confirmation lists the
        /// conflict and quarantine copies as kept, with the quarantine, before it asks; the
        /// owner types `yes`; the incomplete rollback then refuses the purge (exit 6, effect
        /// `partial`, `purged` false), and the state store, the recovery record and the
        /// quarantine are listed as remaining. Nothing is purged: the store, the foreign
        /// entry's bytes and the quarantine's owner-only DACL are kept. The Windows twin of
        /// `unix::uninstall_with_incomplete_rollback_keeps_artifacts_and_purge_refuses`.
        #[test]
        fn uninstall_with_incomplete_rollback_typed_yes_purge_is_refused() {
            let (w, q, entry) = incomplete_rollback();
            let guarded = protection(&q);
            let env = windows_console::with_system(&w.home.root, w.env());
            let mut case = windows_console::start(
                &w.home.root,
                &w.home.root,
                "purge",
                &os(&["--json", "uninstall", "--purge-state"]),
                &env,
            );
            let asked = case.wait_stderr("[y/N]");
            let prompt_at = asked.find("[y/N]").unwrap();
            let kept_at = asked
                .find("Conflict and quarantine copies, kept")
                .unwrap_or_else(|| panic!("the kept copies are listed: {asked}"));
            let listed_at = asked
                .find(".hm-quarantine")
                .unwrap_or_else(|| panic!("the quarantine is listed: {asked}"));
            assert!(
                kept_at < prompt_at && listed_at < prompt_at,
                "listed before the owner answers: {asked}"
            );
            assert!(
                heimdall_store::layout::db_path(&w.home.state_dir)
                    .unwrap()
                    .exists(),
                "nothing happened before the answer"
            );
            case.send(b"yes\r");
            let (out, console) = case.finish();
            assert_eq!(out.code, Some(6), "{out:?}\nconsole: {console}");
            assert_eq!(
                out.stderr.matches("[y/N]").count(),
                1,
                "one confirmation: {out:?}"
            );
            let env = out.json();
            assert_envelope_valid(&env);
            assert_eq!(env["data"]["error"]["effect_status"], "partial", "{env}");
            let kinds: Vec<&str> = env["data"]["remaining"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["kind"].as_str().unwrap())
                .collect();
            for k in ["state_store", "quarantine", "recovery_record"] {
                assert!(kinds.contains(&k), "{k}: {env}");
            }
            assert_eq!(env["data"]["purged"], false, "{env}");
            assert!(
                heimdall_store::layout::db_path(&w.home.state_dir)
                    .unwrap()
                    .exists(),
                "the store is kept"
            );
            assert_eq!(
                std::fs::read(&entry).unwrap(),
                b"foreign bytes\n",
                "the foreign entry is kept"
            );
            assert!(
                protection(&q) == guarded,
                "the quarantine keeps its owner-only protection"
            );
            let quarantine = env["data"]["quarantine"].to_string();
            assert!(quarantine.contains("managed_ssh-9-00ff"), "{quarantine}");
        }
    }
}

#[cfg(unix)]
mod unix {
    use heimdall_localenv::projection::ReplacePoint;

    use super::json::{ALPHA, USER, ni, op_of, single, user};
    use super::world::World;
    use super::*;

    /// `heimdall --json <args>` on a terminal, the owner typing `yes` at every prompt
    /// (the ADR-0006 §3.1 flow); the exit status, the envelope and the transcript.
    fn owner(w: &World, args: &[&str]) -> (Option<i32>, Value, String) {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        let (code, t) = terminal::answer(&w.env(), &w.home.root, &all, b"yes\n");
        let env = terminal::envelope(&t);
        assert_envelope_valid(&env);
        (code, env, t)
    }

    // ---- A22: conflicts and repairs ------------------------------------------------------

    /// The Heimdall block made conditional: a `Host` line inserted above it.
    fn make_conditional(w: &World) {
        let text = user(w);
        assert!(text.contains("heimdall managed include"), "{text}");
        w.home
            .write_user_config(&format!("Host zz-conditional\n    User fixture\n{text}"))
            .unwrap();
    }

    /// m02-plan U9 `a22_cli_setup_conflict_then_repair`: the include block is made
    /// conditional after setup; `setup apply` reports the conflict (exit 6, nothing
    /// written); the targeted repair `move_include_to_top` runs through the CLI (preview,
    /// plan digest, the owner's decision), and the projection is unconditional again.
    #[test]
    fn a22_cli_setup_conflict_then_repair() {
        let (w, _) = single(true);
        make_conditional(&w);
        let before = w.tree();
        let out = ni(&w, &["setup", "apply"]);
        assert_eq!(out.code, Some(6), "{out:?}");
        assert_eq!(out.code_str(), "CONFIG_CONFLICT", "{out:?}");
        assert_eq!(out.reason(), "include_conditional", "{out:?}");
        assert_envelope_valid(&out.json());
        let message = out.json()["data"]["error"]["message"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            message.contains("heimdall setup repair include_conditional move_include_to_top"),
            "{message}"
        );
        assert_eq!(w.tree(), before, "nothing written");
        // The targeted repairs, each previewed, shown, confirmed and digest-bound.
        let (code, _, t) = owner(
            &w,
            &[
                "setup",
                "repair",
                "include_conditional",
                "move_include_to_top",
            ],
        );
        assert_eq!(code, Some(0), "{t}");
        let (code, env, t) = owner(
            &w,
            &[
                "setup",
                "repair",
                "marker_duplicated",
                "remove_duplicate_markers",
            ],
        );
        assert_eq!(code, Some(0), "{t}");
        assert_eq!(env["data"]["repair_complete"], true, "{env}");
        assert!(
            user(&w).starts_with("# >>> heimdall managed include"),
            "{}",
            user(&w)
        );
        let out = ni(&w, &["setup", "apply"]);
        assert_eq!(out.code, Some(0), "no conflict left: {out:?}");
        // P edited by the owner: never overwritten. Apply and a re-render are refused
        // (never a no-op reported as success), naming what to do; nothing is written.
        std::fs::write(w.p(), "# edited by the owner\nHost alpha\n").unwrap();
        let before = w.tree();
        let out = ni(&w, &["setup", "apply"]);
        assert_eq!(out.code, Some(6), "{out:?}");
        assert_eq!(out.reason(), "managed_file_edited", "{out:?}");
        assert!(out.stdout.contains("heimdall setup rollback"), "{out:?}");
        let out = ni(&w, &["setup", "repair", "managed_file_edited", "rerender"]);
        assert_eq!(out.code, Some(6), "{out:?}");
        assert_eq!(w.tree(), before, "nothing written");
    }

    /// ADR-0007 §12.19 item 7: `move_include_to_top` leaves the old block, so doctor
    /// reports `marker_duplicated`: the CLI says the repair is not complete and names
    /// the next operation; after `remove_duplicate_markers` doctor reports none left and
    /// the CLI says so.
    #[test]
    fn multi_operation_repair_is_complete_only_when_doctor_reports_none_left() {
        let (w, _) = single(true);
        make_conditional(&w);
        let (code, env, t) = owner(
            &w,
            &[
                "setup",
                "repair",
                "include_conditional",
                "move_include_to_top",
            ],
        );
        assert_eq!(code, Some(0), "{t}");
        assert_eq!(env["data"]["repair_complete"], false, "{env}");
        assert_eq!(
            env["data"]["next_repair"],
            "heimdall setup repair marker_duplicated remove_duplicate_markers"
        );
        assert!(
            env["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w["code"] == "repair_incomplete")
        );
        assert_eq!(
            user(&w).matches("# >>> heimdall managed include").count(),
            2
        );
        let (code, env, t) = owner(
            &w,
            &[
                "setup",
                "repair",
                "marker_duplicated",
                "remove_duplicate_markers",
            ],
        );
        assert_eq!(code, Some(0), "{t}");
        assert_eq!(env["data"]["repair_complete"], true, "{env}");
        assert!(env["data"].get("next_repair").is_none());
        assert_eq!(
            user(&w).matches("# >>> heimdall managed include").count(),
            1
        );
        assert!(
            user(&w).starts_with("# >>> heimdall managed include"),
            "{}",
            user(&w)
        );
        let doctor = ni(&w, &["doctor", "--no-local-exec"]);
        assert!(
            doctor.json()["data"]["projection"]["conflict"].is_null(),
            "{doctor:?}"
        );
    }

    // ---- held operations -----------------------------------------------------------------

    /// A first adoption held for the owner: after the user file's exchange (the commit
    /// point) and before the transaction check, P is rewritten in place (C7a,
    /// `active_entry_modified`). Returns the held operation.
    fn held() -> (World, String) {
        let (w, _) = single(false);
        let p = w.p();
        let user_config = w.home.user_config.clone();
        w.hook
            .arm(ReplacePoint::BeforeReceipt("post_validated"), move || {
                let committed = std::fs::read_to_string(&user_config)
                    .is_ok_and(|t| t.contains("heimdall managed include"));
                if committed {
                    use std::io::Write as _;
                    let mut f = std::fs::OpenOptions::new()
                        .write(true)
                        .truncate(true)
                        .open(&p)
                        .unwrap();
                    f.write_all(b"# edited by another writer\nHost edited\n")
                        .unwrap();
                    f.sync_all().unwrap();
                }
                committed
            });
        let (code, env, t) = owner(&w, &["setup", "apply"]);
        assert_eq!(code, Some(7), "{t}");
        assert_eq!(env["code"], "OUTCOME_UNKNOWN", "{env}");
        assert_eq!(env["data"]["error"]["reason"], "projection_held", "{env}");
        let op = op_of(&env);
        let message = env["data"]["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(&format!("heimdall setup repair --operation {op} retry")),
            "{message}"
        );
        assert!(
            message.contains(&format!("heimdall setup repair --operation {op} keep")),
            "{message}"
        );
        (w, op)
    }

    /// m02-plan U9 `a22_cli_held_operation_status_retry_and_keep`, with the uninstall
    /// leg of `held_operation_blocks_setup_except_its_repair` (ADR-0007 §12.22 item 10):
    /// * `setup status` shows the held operation with each held step's role, path and
    ///   reason, what each observed name holds, and both commands; its `--json`
    ///   validates against the envelope schema;
    /// * `setup apply` and `uninstall` print `setup_in_progress` naming it and both
    ///   commands; uninstall stops nothing;
    /// * `retry` is admitted (P still edited: it stays held);
    /// * `keep` without a typed `yes` exits 3 and changes nothing; with `yes` (pty) it
    ///   closes the operation and the scratch tree is unchanged.
    #[test]
    fn a22_cli_held_operation_status_retry_and_keep() {
        let (w, op) = held();
        let status = ni(&w, &["setup", "status"]);
        assert_eq!(status.code, Some(0), "{status:?}");
        let env = status.json();
        assert_envelope_valid(&env);
        let held = &env["data"]["held_operations"];
        assert_eq!(held.as_array().unwrap().len(), 1, "{env}");
        assert_eq!(held[0]["operation_id"], op.as_str());
        let steps = held[0]["steps"].as_array().unwrap();
        assert!(!steps.is_empty(), "{env}");
        assert!(
            steps.iter().any(|s| s["reason"] == "active_entry_modified"
                && s["role"] == "managed_ssh"
                && s["path"].as_str().unwrap().contains("content changed")),
            "{env}"
        );
        let commands: Vec<&str> = held[0]["commands"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["command"].as_str().unwrap())
            .collect();
        assert_eq!(
            commands,
            [
                format!("heimdall setup repair --operation {op} retry"),
                format!("heimdall setup repair --operation {op} keep")
            ]
        );
        // Human status: the same, as text.
        let human = w.cli(&["--non-interactive", "setup", "status"]);
        assert!(
            human.stdout.contains(&format!("Held operation {op}")),
            "{human:?}"
        );
        assert!(human.stdout.contains("keep"), "{human:?}");

        // Every other setup command is refused naming it and both repairs.
        for args in [&["setup", "apply"][..], &["uninstall"]] {
            let out = ni(&w, args);
            assert_eq!(out.code, Some(6), "{args:?}: {out:?}");
            assert_eq!(out.reason(), "setup_in_progress", "{args:?}");
            let env = out.json();
            assert_envelope_valid(&env);
            let message = env["data"]["error"]["message"].as_str().unwrap();
            assert!(message.contains(&op), "{message}");
            assert!(
                message.contains("retry") && message.contains("keep"),
                "{message}"
            );
        }
        assert!(w.serving(), "a refused uninstall stops nothing");

        // `retry` is admitted: P is still edited, so it stays held.
        let retry = ni(&w, &["setup", "repair", "--operation", &op, "retry"]);
        assert_eq!(retry.code, Some(6), "{retry:?}");
        assert_eq!(retry.reason(), "projection_held");
        assert!(
            retry.json()["operation_id"].is_string(),
            "admitted: {retry:?}"
        );
        assert_envelope_valid(&retry.json());

        // `keep` without a typed yes: exit 3, nothing changed, still held.
        let tree = w.tree();
        let keep = ni(&w, &["setup", "repair", "--operation", &op, "keep"]);
        assert_eq!(keep.code, Some(3), "{keep:?}");
        assert_eq!(keep.code_str(), "INTERACTION_REQUIRED");
        assert_envelope_valid(&keep.json());
        assert_eq!(w.tree(), tree);
        let still = ni(&w, &["setup", "status"]);
        assert_eq!(
            still.json()["data"]["held_operations"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // `keep` with a typed yes on a terminal closes it; nothing moves.
        let (code, transcript) = terminal::answer(
            &w.env(),
            &w.home.root,
            &["setup", "repair", "--operation", &op, "keep"],
            b"yes\n",
        );
        assert_eq!(code, Some(0), "{transcript}");
        assert!(transcript.contains("nothing is moved"), "{transcript}");
        assert_eq!(w.tree(), tree, "nothing moved");
        let after = ni(&w, &["setup", "status"]);
        assert!(
            after.json()["data"]["held_operations"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    // ---- the confirmation contract on a terminal ----------------------------------------

    /// m02-plan U9 "pty confirmation cases (EOF, `n`, non-TTY, `yes` exactly once)" for
    /// `setup apply` (a first adoption always needs a decision): `n` and end of input exit
    /// 3 with the decision still pending and nothing written; a non-TTY stdin exits 3
    /// without prompting; `yes` applies exactly once.
    #[test]
    fn pty_setup_apply_confirmation_eof_no_non_tty_yes_exactly_once() {
        let (w, _) = single(false);
        let before = user(&w);
        for (answer, name) in [(&b"n\n"[..], "no"), (&b"\x04"[..], "eof")] {
            let (code, t) = terminal::answer(
                &w.env(),
                &w.home.root,
                &["setup", "apply", "--request-id", &format!("r-pty-{name}")],
                answer,
            );
            assert_eq!(code, Some(3), "{name}: {t}");
            assert!(
                t.contains("Restore column"),
                "{name}: the plan with its restore column: {t}"
            );
            assert!(t.contains("not confirmed"), "{name}: {t}");
            assert_eq!(user(&w), before, "{name}: nothing written");
            // The pending apply blocks other setups until it is decided or expires;
            // deny it in process so the next case starts clean.
            let pending = ni(&w, &["decision", "list"]);
            for d in pending.json()["data"]["decisions"].as_array().unwrap() {
                let id = d["decision_id"].as_str().unwrap();
                deny(&w, id);
            }
        }
        // Non-TTY without --non-interactive: no prompt, exit 3 with the reference.
        let out = w.cli(&["--json", "setup", "apply", "--request-id", "r-pipe"]);
        assert_eq!(out.code, Some(3), "{out:?}");
        assert!(out.json()["next"]["decision_ref"].is_string());
        assert!(!out.stderr.contains("[y/N]"));
        let pending = ni(&w, &["decision", "list"]);
        for d in pending.json()["data"]["decisions"].as_array().unwrap() {
            deny(&w, d["decision_id"].as_str().unwrap());
        }
        // yes: applied exactly once.
        let (code, t) = terminal::answer(
            &w.env(),
            &w.home.root,
            &["setup", "apply", "--request-id", "r-pty-yes"],
            b"yes\n",
        );
        assert_eq!(code, Some(0), "{t}");
        assert_eq!(
            user(&w).matches("# >>> heimdall managed include").count(),
            1
        );
        assert!(w.p().exists());
        // The same request ID again never applies a second time: the CLI previews
        // afresh, so the runtime refuses the reuse (REQUEST_CONFLICT) and writes nothing.
        let tree = w.tree();
        let again = ni(&w, &["setup", "apply", "--request-id", "r-pty-yes"]);
        assert_eq!(again.code, Some(6), "{again:?}");
        assert_eq!(again.code_str(), "REQUEST_CONFLICT");
        // ADR-0007 §12.30 item 12: that is correct, and the CLI says why.
        let message = again.json()["data"]["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        assert!(
            message.contains("request ID r-pty-yes was already used for an earlier setup plan")
                && message.contains("new request ID"),
            "{message}"
        );
        assert_envelope_valid(&again.json());
        assert_eq!(w.tree(), tree);
        assert_eq!(
            user(&w).matches("# >>> heimdall managed include").count(),
            1
        );
    }

    /// ADR-0007 §5.1, §5.5 and §12.30 item 7 through the CLI: the first adoption's
    /// preview shows each alias with its restore column; `setup apply` copies the
    /// original user file, before its first edit, to
    /// `<state>/backups/ssh_config.<UTC timestamp>.orig` (0600, the original bytes) and
    /// `setup status` lists it; a later rollback (which edits the file again) adds no
    /// snapshot and leaves the first one as it was.
    #[test]
    fn setup_apply_snapshots_the_original_and_previews_the_restore_column() {
        use std::os::unix::fs::PermissionsExt as _;
        let (w, _) = single(false);
        let original = std::fs::read(&w.home.user_config).unwrap();
        let preview = ni(&w, &["setup", "preview"]);
        assert_eq!(preview.code, Some(0), "{preview:?}");
        let aliases = preview.json()["data"]["aliases"].clone();
        let alpha = aliases
            .as_array()
            .and_then(|a| a.iter().find(|a| a["alias"] == ALPHA))
            .unwrap_or_else(|| panic!("the plan lists alpha: {aliases}"));
        assert_eq!(alpha["kind"], "managed", "{alpha}");
        assert_eq!(
            alpha["restore"]["digest"].as_str().map(str::len),
            Some(64),
            "{alpha}"
        );
        let human = w.cli(&["--non-interactive", "setup", "preview"]);
        assert!(
            human.stdout.contains("Alias alpha (managed)")
                && human.stdout.contains("restore: digest"),
            "{human:?}"
        );
        let backups = w.home.state_dir.join("backups");
        assert!(!backups.exists(), "a preview takes no snapshot");
        let (code, _, t) = owner(&w, &["setup", "apply"]);
        assert_eq!(code, Some(0), "{t}");
        let snapshots = || -> Vec<PathBuf> {
            let mut v: Vec<PathBuf> = std::fs::read_dir(&backups)
                .map(|rd| rd.filter_map(Result::ok).map(|e| e.path()).collect())
                .unwrap_or_default();
            v.sort();
            v
        };
        let taken = snapshots();
        assert_eq!(taken.len(), 1, "{taken:?}");
        let name = taken[0].file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            name.starts_with("ssh_config.") && name.ends_with("Z.orig") && name.len() == 32,
            "{name}"
        );
        assert_eq!(
            std::fs::read(&taken[0]).unwrap(),
            original,
            "the original bytes"
        );
        assert_eq!(
            std::fs::metadata(&taken[0]).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_ne!(
            std::fs::read(&w.home.user_config).unwrap(),
            original,
            "the apply edited the user file after the copy"
        );
        let status = ni(&w, &["setup", "status"]);
        let listed = status.json()["data"]["backups"].clone();
        assert_eq!(listed.as_array().map(Vec::len), Some(1), "{listed}");
        assert!(listed[0].as_str().unwrap().ends_with(&name), "{listed}");
        let (code, _, t) = owner(&w, &["setup", "rollback"]);
        assert_eq!(code, Some(0), "{t}");
        assert_eq!(snapshots(), taken, "no second snapshot");
        assert_eq!(std::fs::read(&taken[0]).unwrap(), original);
    }

    fn deny(w: &World, decision: &str) {
        let (code, t) = terminal::answer(
            &w.env(),
            &w.home.root,
            &["decision", "deny", decision],
            b"yes\n",
        );
        assert_eq!(code, Some(0), "{t}");
    }

    /// The scratch configuration of the `--allow-config-commands` cases: alias `lab`,
    /// and, with `exec`, a `Match exec` that touches `marker` when ssh evaluates it.
    fn lab(w: &World, marker: Option<&Path>) -> u32 {
        let mut text = String::from("Host lab\n    HostName 127.0.0.1\n    Port 9\n");
        let mut line = 0;
        if let Some(m) = marker {
            text.push_str(&format!(
                "Match exec \"/usr/bin/touch {}\"\n    User fixture\n",
                m.display()
            ));
            line = 4;
        }
        w.home.write_user_config(&text).unwrap();
        line
    }

    /// m02-plan U9 `a21_cli_allow_config_commands_prompt_text_and_typed_yes`: on a pty
    /// the prompt says "runs your configuration's commands with whatever effects they
    /// have" and lists the `Match exec` line; `n` exits 3 and nothing ran; `yes` runs the
    /// level (the command ran). Under `--non-interactive` the flag is the authorization
    /// and the record says so; without the flag the level is declined and nothing runs.
    #[test]
    fn a21_cli_allow_config_commands_prompt_text_and_typed_yes() {
        let w = World::new(1);
        let marker = w.home.root.join("match-exec-ran");
        let line = lab(&w, Some(&marker));
        let args = [
            "doctor",
            "--no-local-exec",
            "--active-probe",
            "evaluate",
            "--allow-config-commands",
            "--alias",
            "lab",
        ];
        let (code, t) = terminal::answer(&w.env(), &w.home.root, &args, b"n\n");
        assert_eq!(code, Some(3), "{t}");
        assert!(
            t.contains("runs your configuration's commands with whatever effects they have"),
            "{t}"
        );
        assert!(t.contains(&format!("~/.ssh/config:{line}")), "{t}");
        assert!(!marker.exists(), "nothing ran");
        let (code, t) = terminal::answer(&w.env(), &w.home.root, &args, b"yes\n");
        assert_eq!(code, Some(0), "{t}");
        assert!(
            marker.exists(),
            "the authorized level ran the configuration"
        );
        std::fs::remove_file(&marker).unwrap();
        // --non-interactive: the flag is the authorization, recorded.
        let mut all = vec!["--json", "--non-interactive"];
        all.extend_from_slice(&args);
        let out = w.cli(&all);
        assert_eq!(out.code, Some(0), "{out:?}");
        let probes = out.json()["data"]["probes"].clone();
        let eval = probes
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["level"] == "evaluate")
            .unwrap()
            .clone();
        assert_eq!(
            eval["authorization"],
            serde_json::json!(["allow_config_commands"]),
            "{eval}"
        );
        assert!(marker.exists());
        std::fs::remove_file(&marker).unwrap();
        // Without the flag: declined, nothing ran.
        let out = ni(
            &w,
            &[
                "doctor",
                "--no-local-exec",
                "--active-probe",
                "evaluate",
                "--alias",
                "lab",
            ],
        );
        assert_eq!(out.code, Some(0));
        let eval = out.json()["data"]["probes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["level"] == "evaluate")
            .unwrap()
            .clone();
        assert_eq!(eval["decline_reason"], "config_commands_not_authorized");
        assert!(!marker.exists());
    }

    /// m02-plan U9 `a21_cli_inert_config_still_prompts_for_allow_config_commands`: with
    /// no executing construct the prompt still appears and says "none found now; the
    /// configuration can change before ssh reads it".
    #[test]
    fn a21_cli_inert_config_still_prompts_for_allow_config_commands() {
        let w = World::new(1);
        lab(&w, None);
        for level in ["evaluate", "host_verification", "authentication"] {
            let (code, t) = terminal::answer(
                &w.env(),
                &w.home.root,
                &[
                    "doctor",
                    "--no-local-exec",
                    "--active-probe",
                    level,
                    "--allow-config-commands",
                    "--alias",
                    "lab",
                ],
                b"\n",
            );
            assert_eq!(code, Some(3), "{level}: {t}");
            assert!(
                t.contains("none found now; the configuration can change before ssh reads it"),
                "{level}: {t}"
            );
        }
    }

    /// ADR-0007 §12.31 item 2 (Q02), the reviewer's reproduction through the real binary
    /// on a pty: alias `lab`'s tree has an `Include` the static pass cannot expand (an
    /// unset variable), so the authorization step offers nothing and shows no prompt;
    /// a disposable `ssh` first on `PATH` rewrites the configuration into a readable,
    /// inert one when the doctor's own run queries `ssh -V`, and creates a marker when
    /// anything else runs it (the `evaluate` level's `ssh -G`). The skipped authorization
    /// authorizes nothing: exit 0, no prompt, no marker, and the `evaluate` probe is
    /// declined with the step's reason although the tree is readable by then.
    #[test]
    fn q02_cli_skipped_authorization_runs_no_evaluation_after_the_tree_becomes_readable() {
        use std::os::unix::fs::PermissionsExt as _;
        let w = World::new(1);
        let inert = "Host lab\n    HostName 127.0.0.1\n    Port 9\n";
        w.home
            .write_user_config(&format!(
                "Include ${{HM_FIXTURE_UNSET_VARIABLE}}/x.conf\n{inert}"
            ))
            .unwrap();
        let bin = w.home.root.join("q02-bin");
        std::fs::create_dir_all(&bin).unwrap();
        let marker = w.home.root.join("q02-evaluation-ran");
        let stub = bin.join("ssh");
        std::fs::write(
            &stub,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"-V\" ]; then\n  printf '{}' > '{}'\n  echo 'OpenSSH_9.9p1, LibreSSL 3.3.6' >&2\n  exit 0\nfi\n: > '{}'\nexit 0\n",
                inert.replace('\n', "\\n"),
                w.home.user_config.display(),
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut env = w.env();
        for (k, v) in &mut env {
            if k == "PATH" {
                *v = format!("{}:/usr/bin:/bin", bin.display()).into();
            }
        }
        let (code, t) = terminal::answer(
            &env,
            &w.home.root,
            &[
                "doctor",
                "--alias",
                "lab",
                "--active-probe",
                "evaluate",
                "--allow-config-commands",
            ],
            b"n\n",
        );
        assert_eq!(
            std::fs::read_to_string(&w.home.user_config).unwrap(),
            inert,
            "the interleaving happened: {t}"
        );
        assert_eq!(code, Some(0), "{t}");
        assert!(!t.contains("[y/N]"), "no prompt was shown: {t}");
        assert!(!marker.exists(), "no evaluation ran: {t}");
        assert!(
            t.contains("Probe evaluate lab: declined (config_not_fully_readable)"),
            "{t}"
        );
        assert!(!t.contains("authorized by"), "{t}");
    }

    /// m02-plan U9 `a21_cli_inventory_wording_never_claims_completeness`: the
    /// configuration changes its own tree while ssh runs it (a `Match exec` adds a new
    /// member of an `Include` glob). The human and `--json` outputs carry "found before
    /// the run", the record lists the difference, and no output calls the list complete.
    #[test]
    fn a21_cli_inventory_wording_never_claims_completeness() {
        let w = World::new(1);
        let confd = w.home.ssh_dir.join("conf.d");
        std::fs::create_dir_all(&confd).unwrap();
        let added = confd.join("added.conf");
        w.home
            .write_user_config(&format!(
                "Include {}/*.conf\nHost lab\n    HostName 127.0.0.1\nMatch exec \"/usr/bin/touch {}\"\n    User fixture\n",
                confd.display(),
                added.display()
            ))
            .unwrap();
        let args = [
            "doctor",
            "--no-local-exec",
            "--active-probe",
            "evaluate",
            "--allow-config-commands",
            "--alias",
            "lab",
        ];
        let mut all = vec!["--json", "--non-interactive"];
        all.extend_from_slice(&args);
        let json = w.cli(&all);
        assert_eq!(json.code, Some(0), "{json:?}");
        let env = json.json();
        assert!(
            env["warnings"].as_array().unwrap().iter().any(|x| x["message"]
                == "configuration commands found before the run; the run may have executed others"),
            "{env}"
        );
        let eval = env["data"]["probes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["level"] == "evaluate")
            .unwrap()
            .clone();
        assert_eq!(eval["config_tree_changed"], true, "{eval}");
        assert!(
            !eval["executed_config_commands"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        std::fs::remove_file(&added).unwrap();
        let mut human_args = vec!["--non-interactive"];
        human_args.extend_from_slice(&args);
        let human = w.cli(&human_args);
        assert_eq!(human.code, Some(0), "{human:?}");
        assert!(
            human
                .stdout
                .contains("found before the run; the run may have executed others"),
            "{human:?}"
        );
        assert!(human.stdout.contains("added"), "{human:?}");
        for text in [&json.stdout, &human.stdout, &human.stderr] {
            assert!(!text.to_ascii_lowercase().contains("complete"), "{text}");
        }
    }

    /// The catalog commands through the CLI (m02-plan U9): `profile create|add|remove|
    /// show|list`, `destination show|remove`, `identity list`; and `identity
    /// declare-interaction` follows the confirmation contract (ADR-0007 §7; ADR-0006
    /// §3.1): unattended it exits 3 with `next.decision_ref` and declares nothing; on a
    /// terminal it shows the decision text and a typed `yes` declares; `identity
    /// withdraw-declaration` then withdraws without a decision.
    #[test]
    fn catalog_commands_round_trip_and_declare_interaction_follows_the_confirmation_contract() {
        let (w, id) = single(false);
        let id = id.to_string();
        let out = ni(
            &w,
            &["profile", "create", "extra", "--pair", "dst-alpha:fixture"],
        );
        assert_eq!(out.code, Some(0), "{out:?}");
        let out = ni(
            &w,
            &["profile", "add", "extra", "--pair", "dst-alpha:other"],
        );
        assert_eq!(out.code, Some(0), "{out:?}");
        let shown = ni(&w, &["profile", "show", "extra"]);
        assert_eq!(shown.code, Some(0), "{shown:?}");
        assert!(shown.stdout.contains("other"), "{shown:?}");
        let out = ni(
            &w,
            &["profile", "remove", "extra", "--pair", "dst-alpha:other"],
        );
        assert_eq!(out.code, Some(0), "{out:?}");
        assert!(
            !ni(&w, &["profile", "show", "extra"])
                .stdout
                .contains("\"other\"")
        );
        let out = ni(&w, &["profile", "remove", "extra"]);
        assert_eq!(out.code, Some(0), "{out:?}");
        assert_eq!(
            ni(&w, &["profile", "show", "extra"]).code,
            Some(2),
            "NOT_FOUND exits 2"
        );
        assert!(ni(&w, &["profile", "list"]).stdout.contains("work"));
        let dest = ni(&w, &["destination", "show", ALPHA]);
        assert_eq!(dest.code, Some(0), "{dest:?}");
        assert_envelope_valid(&dest.json());
        assert!(ni(&w, &["identity", "list"]).stdout.contains(&id));
        // declare-interaction: unattended, a decision reference and nothing declared.
        let out = ni(&w, &["identity", "declare-interaction", &id, "none"]);
        assert_eq!(out.code, Some(3), "{out:?}");
        assert!(out.json()["next"]["decision_ref"].is_string(), "{out:?}");
        let listed = ni(&w, &["identity", "list"]).json();
        assert_ne!(
            listed["data"]["identities"][0]["interaction"], "none",
            "{listed}"
        );
        // On a terminal: the decision text, a typed yes, declared.
        let (code, t) = terminal::answer(
            &w.env(),
            &w.home.root,
            &["identity", "declare-interaction", &id, "none"],
            b"yes\n",
        );
        assert_eq!(code, Some(0), "{t}");
        assert!(
            t.contains("Heimdall will treat this key as needing no confirmation"),
            "{t}"
        );
        let listed = ni(&w, &["identity", "list"]).json();
        assert_eq!(
            listed["data"]["identities"][0]["interaction"], "none",
            "{listed}"
        );
        // Withdraw: narrowing, no decision.
        let out = ni(&w, &["identity", "withdraw-declaration", &id]);
        assert_eq!(out.code, Some(0), "{out:?}");
        assert_eq!(out.json()["data"]["withdrawn"], true, "{out:?}");
        let listed = ni(&w, &["identity", "list"]).json();
        assert_ne!(
            listed["data"]["identities"][0]["interaction"], "none",
            "{listed}"
        );
        // destination remove: the projection goes stale, no file changes.
        let tree = w.tree();
        let out = ni(&w, &["destination", "remove", ALPHA]);
        assert_eq!(out.code, Some(0), "{out:?}");
        assert_eq!(w.tree(), tree);
        assert_eq!(ni(&w, &["destination", "show", ALPHA]).code, Some(2));
    }

    /// m02-plan U9 `uninstall_with_incomplete_rollback_keeps_artifacts_and_purge_refuses`
    /// (Q6 as qualified): P was edited after setup, so the rollback keeps it as a conflict
    /// file; a foreign quarantine entry is kept. Uninstall reports `CONFIG_CONFLICT`
    /// (effect `partial`), keeps and lists the state store, the conflict file and the
    /// quarantine, and `--purge-state` refuses (exit 6) and deletes nothing.
    #[test]
    fn uninstall_with_incomplete_rollback_keeps_artifacts_and_purge_refuses() {
        use std::os::unix::fs::PermissionsExt as _;
        let (w, _) = single(true);
        std::fs::write(w.p(), "# edited by the owner\nHost edited\n").unwrap();
        let q = w.home.config_dir.join(".hm-quarantine");
        std::fs::create_dir_all(&q).unwrap();
        std::fs::set_permissions(&q, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(q.join("managed_ssh-9-00ff"), b"foreign bytes\n").unwrap();
        // A purge is confirmed first (ADR-0007 §12.31 item 1), so this runs on a
        // terminal with the owner's typed yes; the incomplete rollback then refuses it.
        let (code, env, t) = owner(&w, &["uninstall", "--purge-state"]);
        assert_eq!(code, Some(6), "{t}");
        assert_eq!(env["data"]["error"]["effect_status"], "partial", "{env}");
        let kinds: Vec<&str> = env["data"]["remaining"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["kind"].as_str().unwrap())
            .collect();
        for k in ["state_store", "quarantine", "recovery_record"] {
            assert!(kinds.contains(&k), "{k}: {env}");
        }
        assert_eq!(env["data"]["purged"], false);
        assert!(
            heimdall_store::layout::db_path(&w.home.state_dir)
                .unwrap()
                .exists(),
            "the store is kept"
        );
        assert!(
            q.join("managed_ssh-9-00ff").exists(),
            "the foreign entry is kept"
        );
        let quarantine = env["data"]["quarantine"].to_string();
        assert!(quarantine.contains("managed_ssh-9-00ff"), "{quarantine}");
        // The confirmation listed the quarantine as kept before the owner answered.
        assert!(
            t.contains("Conflict and quarantine copies, kept")
                && t.contains(".hm-quarantine")
                && t.find(".hm-quarantine") < t.find("[y/N]"),
            "{t}"
        );
    }

    /// The number after `label: ` in the purge prompt (`    events: 12` is 12).
    fn shown_count(shown: &str, label: &str) -> u64 {
        let at = shown
            .find(&format!("{label}: "))
            .unwrap_or_else(|| panic!("no {label} line: {shown}"));
        shown[at + label.len() + 2..]
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("no {label} count: {shown}"))
    }

    /// ADR-0007 §12.32 item 7: the purge prompt counts every table it discards, not
    /// only the live rows of some: operations, grants, decisions, catalog records,
    /// events and idempotency records. A world that has run commands holds operations,
    /// audit events and idempotency records, so those counts are not zero.
    fn assert_counts_shown(shown: &str) {
        for label in ["grants", "decisions", "catalog records"] {
            assert!(shown.contains(&format!("{label}: ")), "{label}: {shown}");
        }
        for label in ["operations", "events", "idempotency records"] {
            assert!(shown_count(shown, label) >= 1, "{label}: {shown}");
        }
    }

    /// A disposable snapshot in the state directory, as `setup apply` leaves one.
    fn plant_backup(w: &World) -> (PathBuf, &'static [u8]) {
        let dir = w.home.state_dir.join("backups");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("ssh_config.20260101T000000Z.orig");
        let bytes: &'static [u8] = b"Host disposable\n    HostName backup.example.invalid\n";
        std::fs::write(&file, bytes).unwrap();
        (file, bytes)
    }

    /// ADR-0007 §12.31 item 1 (Q01; Q6): `uninstall --purge-state` is refused without a
    /// typed yes, with everything kept, and nothing changed (the runtime still serves,
    /// the projection and the user file are as they were). The reviewer's reproduction
    /// (`--non-interactive`, stdin from /dev/null) and a bare non-TTY stdin exit 3
    /// `INTERACTION_REQUIRED` with no `decision_ref` before anything is read or started;
    /// on a terminal, a no, an unrecognised answer and end of input exit 3 the same way,
    /// after the prompt listed the database with its counts and the backup. A refusal is
    /// final: it is not the incomplete-rollback refusal (exit 6) and purges nothing.
    #[test]
    fn uninstall_purge_state_is_refused_without_a_typed_yes_and_keeps_everything() {
        let (w, _) = single(true);
        let (backup, backup_bytes) = plant_backup(&w);
        let db = heimdall_store::layout::db_path(&w.home.state_dir).unwrap();
        let tree = w.tree();
        let intact = |what: &str| {
            assert!(db.exists(), "{what}: the state database is kept");
            assert_eq!(
                std::fs::read(&backup).unwrap(),
                backup_bytes,
                "{what}: the backup is kept"
            );
            assert_eq!(w.tree(), tree, "{what}: nothing else changed");
            assert!(w.serving(), "{what}: the runtime was not stopped");
        };
        let refused = |env: &Value, why: &str| {
            assert_envelope_valid(env);
            assert_eq!(env["code"], "INTERACTION_REQUIRED", "{env}");
            assert!(
                env["next"]["decision_ref"].is_null(),
                "client-side: no decision_ref: {env}"
            );
            assert_eq!(env["data"]["error"]["effect_status"], "none", "{env}");
            let message = env["data"]["error"]["message"].as_str().unwrap_or_default();
            assert!(
                message.contains("--purge-state not confirmed")
                    && message.contains("nothing was changed")
                    && message.contains(why),
                "{why}: {message}"
            );
        };
        // Unattended: the flag stands in for nothing here.
        for (args, why) in [
            (
                &["--json", "--non-interactive", "uninstall", "--purge-state"][..],
                "--non-interactive",
            ),
            (
                &["--json", "uninstall", "--purge-state"][..],
                "stdin is not a terminal",
            ),
        ] {
            let out = w.cli(args);
            assert_eq!(out.code, Some(3), "{why}: {out:?}");
            refused(&out.json(), why);
            assert!(
                !out.stdout.contains("State database:") && !out.stderr.contains("State database:"),
                "nothing was listed or asked: {out:?}"
            );
            intact(why);
        }
        // Attended, but not a typed yes.
        for (answer, why) in [
            (&b"no\n"[..], "answered no"),
            (&b"sure\n"[..], "answered no"),
            (&b"\x04"[..], "end of input"),
        ] {
            let (code, t) = terminal::answer(
                &w.env(),
                &w.home.root,
                &["--json", "uninstall", "--purge-state"],
                answer,
            );
            assert_eq!(code, Some(3), "{answer:?}: {t}");
            refused(&terminal::envelope(&t), why);
            // What would have been discarded was shown before the answer.
            let prompt_at = t.find("[y/N]").unwrap_or_else(|| panic!("no prompt: {t}"));
            let shown = &t[..prompt_at];
            // Two backups: the snapshot the writer took of the original user file when the
            // fixture applied the projection (ADR-0007 §12.32 item 2), and the planted one.
            for needle in [
                "--purge-state permanently deletes",
                "State database:",
                "operations:",
                "1 identities, 1 destinations, 1 profiles",
                "Backups of your original files (2):",
                "ssh_config.20260101T000000Z.orig",
            ] {
                assert!(shown.contains(needle), "{answer:?}: {needle}: {t}");
            }
            assert_counts_shown(shown);
            assert_eq!(t.matches("[y/N]").count(), 1, "asked once: {t}");
            intact(why);
        }
    }

    /// ADR-0007 §12.31 item 1: with the attended typed yes the purge is done: the
    /// database and the backups are deleted, the runtime stopped, the report says so, and
    /// what was discarded was listed before the answer. Nothing to roll back here, so the
    /// purge prompt is the only prompt.
    #[test]
    fn uninstall_purge_state_with_a_typed_yes_discards_the_state() {
        let (w, _) = single(false);
        let (backup, _) = plant_backup(&w);
        let db = heimdall_store::layout::db_path(&w.home.state_dir).unwrap();
        assert!(db.exists());
        let (code, env, t) = owner(&w, &["uninstall", "--purge-state"]);
        assert_eq!(code, Some(0), "{t}");
        assert_eq!(env["code"], "OK", "{env}");
        assert_eq!(env["data"]["purged"], true, "{env}");
        assert_eq!(env["data"]["runtime_stopped"], true, "{env}");
        assert!(!db.exists(), "the state database is deleted");
        assert!(!backup.exists(), "the backup is deleted");
        assert!(!w.home.state_dir.join("backups").exists());
        let kinds: Vec<&str> = env["data"]["remaining"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["kind"].as_str().unwrap())
            .collect();
        assert!(
            !kinds.contains(&"state_store") && !kinds.contains(&"backup"),
            "{env}"
        );
        assert_eq!(t.matches("[y/N]").count(), 1, "one prompt: {t}");
        let shown = &t[..t.find("[y/N]").unwrap()];
        for needle in [
            "State database:",
            "1 identities, 1 destinations, 1 profiles",
            "Backups of your original files (1):",
            "ssh_config.20260101T000000Z.orig",
        ] {
            assert!(shown.contains(needle), "{needle}: {t}");
        }
        assert_counts_shown(shown);
    }

    /// The full uninstall: after a purge was confirmed, the rollback of an installed
    /// projection runs as usual (the user file is restored byte for byte, P and the
    /// keys are removed) and the state is then purged.
    #[test]
    fn uninstall_purge_state_confirmed_then_rolls_back_and_purges() {
        let (w, _) = single(true);
        let db = heimdall_store::layout::db_path(&w.home.state_dir).unwrap();
        assert_ne!(user(&w), USER, "the projection is installed");
        let (code, env, t) = owner(&w, &["uninstall", "--purge-state"]);
        assert_eq!(code, Some(0), "{t}");
        assert_eq!(env["data"]["purged"], true, "{env}");
        assert_eq!(user(&w), USER, "restored byte for byte");
        assert!(!w.p().exists(), "P removed");
        assert!(!db.exists(), "the state database is deleted");
        let purge_at = t.find("--purge-state permanently deletes");
        assert!(purge_at.is_some(), "the loss was listed: {t}");
        let first_prompt = t.find("[y/N]").unwrap();
        assert!(
            purge_at.unwrap() < first_prompt,
            "listed before the first answer: {t}"
        );
    }
}

/// The A01 and A35 cases against the loopback fixture sshd (m02-plan U9 "Tests"; U7's
/// `LoopbackSshd`, non-root, `127.0.0.1`, per-run keys). Every client gets only the
/// isolation arguments, after the default-identity guard; `SSH_AUTH_SOCK` is the decoy.
///
/// **On Windows** (ADR-0007 §12.47 items 6 and 8, WU-1; audit G-1; m02-plan §4 "fixture pipe
/// agent × in-box ssh, scp, sftp"): the server is the harness's WSL sshd on `127.0.0.1`,
/// which `LoopbackSshd::start` adopts, and whose account ([`LoopbackSshd::account`]) is
/// the catalog destinations' account; the clients are the in-box `ssh.exe`, `scp.exe` and
/// `sftp.exe`; agent A is the FakeAgent pipe and the decoy B the scratch home's second
/// pipe at `SSH_AUTH_SOCK`. Setup is applied through `--json --non-interactive`, with the
/// decision it asks for approved by the attended owner in process: the typed confirmation
/// is Unix-only (ADR-0007 §12.32 item 4).
#[cfg(any(unix, windows))]
mod ssh {
    use heimdall_contract::catalog::CatalogRequest;
    use heimdall_contract::ids::IdentityId;
    use heimdall_testkit::agent::AgentMode;
    use heimdall_testkit::home::ssh_config_quote;
    use heimdall_testkit::sshd::{LoopbackSshd, SshdConfig};

    use super::world::{World, platform_env};
    use super::*;

    const ALPHA: &str = "alpha";

    /// One `ssh_config` argument naming `path` (a socket, a pipe or a file): quoted, with
    /// `\` and `"` escaped, so a Windows path or `\\.\pipe\…` reaches ssh unchanged.
    fn q(path: &OsStr) -> String {
        ssh_config_quote(&path.to_string_lossy())
    }

    /// The account a client logs in as: the harness sshd's when it names one (the WSL
    /// account of the Windows runs), else this account, which a non-root local sshd
    /// authenticates.
    fn account_of(sshd: &LoopbackSshd) -> String {
        if let Some(account) = sshd.account() {
            return account.to_owned();
        }
        #[cfg(unix)]
        {
            account_name()
        }
        #[cfg(not(unix))]
        {
            panic!("the harness sshd names no account (HM_FIXTURE_SSHD_USER)")
        }
    }

    /// `path` as the server names it: the same path where the server shares this
    /// filesystem (Unix); on Windows the WSL harness sshd's view of the scratch,
    /// `/mnt/<drive>/…` (WSL's drive automount).
    fn remote_path(path: &Path) -> String {
        if cfg!(windows) {
            let text = path.to_string_lossy();
            let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
            let (drive, rest) = text
                .split_once(":\\")
                .unwrap_or_else(|| panic!("not a drive path: {text}"));
            format!(
                "/mnt/{}/{}",
                drive.to_ascii_lowercase(),
                rest.replace('\\', "/")
            )
        } else {
            path.display().to_string()
        }
    }

    /// `path` for an sftp batch line: as it is on Unix; with `/` separators on Windows,
    /// which sftp's batch splitting leaves alone and Windows accepts.
    fn batch_path(path: &Path) -> String {
        if cfg!(windows) {
            path.display().to_string().replace('\\', "/")
        } else {
            path.display().to_string()
        }
    }

    /// `chmod 600` on a private key: on Windows Heimdall's owner-only DACL, the form
    /// `ssh.exe` accepts for a key file (testkit `win`).
    fn owner_only_key(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(windows)]
        heimdall_testkit::win::set_owner_only(path).unwrap();
    }

    /// The harness sshd's authorized-keys file and its bytes, when the server is the
    /// harness's (Windows: the WSL sshd reads a file outside the test's scratch).
    /// `LoopbackSshd` names no accessor for it, so its variable is read here.
    fn harness_authorized_keys(out: &mut Vec<(PathBuf, Vec<u8>)>) {
        if cfg!(windows)
            && let Some(path) = std::env::var_os("HM_FIXTURE_SSHD_AUTHORIZED_KEYS")
        {
            let path = PathBuf::from(path);
            out.push((path.clone(), std::fs::read(&path).unwrap()));
        }
    }

    #[cfg(unix)]
    fn account_name() -> String {
        let out = Command::new("/usr/bin/id")
            .arg("-un")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    struct Fix {
        w: World,
        sshd: LoopbackSshd,
        ssh: PathBuf,
        account: String,
    }

    /// `heimdall --json <args>` on a terminal, `yes` at every prompt.
    #[cfg(unix)]
    fn owner(w: &World, args: &[&str]) -> (Option<i32>, Value, String) {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        let (code, t) = terminal::answer(&w.env(), &w.home.root, &all, b"yes\n");
        (code, terminal::envelope(&t), t)
    }

    /// `setup apply` as the owner: the exit status, the envelope and the output. On a
    /// terminal with the owner's typed yes (Unix).
    #[cfg(unix)]
    fn setup_apply(w: &World) -> (Option<i32>, Value, String) {
        owner(w, &["setup", "apply"])
    }

    /// `setup apply` as the owner (Windows): `--json --non-interactive`; the decision it
    /// asks for (exit 3 with a `decision_ref`) is approved by the attended owner in
    /// process, and a new request applies, as in
    /// `json::setup_preview_apply_and_status_json_on_every_platform`.
    #[cfg(not(unix))]
    fn setup_apply(w: &World) -> (Option<i32>, Value, String) {
        let apply = |w: &World| {
            let id = w.next_id("cli-apply");
            w.cli(&[
                "--json",
                "--non-interactive",
                "setup",
                "apply",
                "--request-id",
                id.as_str(),
            ])
        };
        let mut out = apply(w);
        if out.code == Some(3) {
            assert_eq!(out.code_str(), "INTERACTION_REQUIRED", "{out:?}");
            let decision = out.json()["next"]["decision_ref"]
                .as_str()
                .unwrap_or_else(|| panic!("a decision reference: {out:?}"))
                .to_owned();
            w.approve(&decision);
            out = apply(w);
        }
        let env = out.json();
        assert_envelope_valid(&env);
        (out.code, env, format!("{out:?}"))
    }

    impl Fix {
        /// The fixture sshd accepting `authorized` (indices into the world's keys) with
        /// `max_auth_tries`; the user file `user` (`{port}` and `{account}` replaced);
        /// key 0 adopted at the world's agent endpoint for `alpha` (127.0.0.1, the
        /// account the non-root sshd authenticates, read at run time); profile `work`.
        fn build(w: World, authorized: &[usize], max_auth_tries: u32, user: &str) -> Fix {
            let sshd = LoopbackSshd::start(
                w.home.scratch(),
                SshdConfig {
                    authorized: authorized
                        .iter()
                        .map(|k| w.keys[*k].public().clone())
                        .collect(),
                    max_auth_tries,
                    ..SshdConfig::default()
                },
            )
            .unwrap_or_else(|e| panic!("{e}"));
            w.home.trust_host_key(&sshd.host_key_line).unwrap();
            let account = account_of(&sshd);
            let text = user
                .replace("{port}", &sshd.port.to_string())
                .replace("{account}", &account);
            w.home.write_user_config(&text).unwrap();
            let id = w.adopt(0);
            w.managed(ALPHA, &sshd.host, Some(sshd.port), &account, &id);
            w.profile(&[ALPHA], &account);
            let ssh = heimdall_testkit::home::find_program("ssh").expect("an ssh client");
            Fix {
                w,
                sshd,
                ssh,
                account,
            }
        }

        /// Apply through the CLI as the owner ([`setup_apply`]).
        fn apply(&self) {
            let (code, env, t) = setup_apply(&self.w);
            assert_eq!(code, Some(0), "{t}");
            assert_eq!(env["code"], "OK", "{env}");
        }

        /// `<client> <isolation> <args>`, the decoy at `SSH_AUTH_SOCK`, in scratch.
        fn client(&self, program: &Path, args: &[OsString]) -> std::process::Output {
            let mut cmd = Command::new(program);
            cmd.args(self.w.home.isolation_args())
                .args(args)
                .env_clear()
                .current_dir(&self.w.home.root);
            for (k, v) in self.w.env() {
                cmd.env(k, v);
            }
            cmd.stdin(Stdio::null()).output().unwrap()
        }

        /// Ordinary `ssh <isolation> <alias> true`, after the guard.
        fn login(&self, alias: &str) -> std::process::Output {
            self.w.home.check_alias(alias).unwrap();
            let ssh = self.ssh.clone();
            self.client(&ssh, &[alias.into(), "true".into()])
        }

        fn accepted(&self) -> Vec<String> {
            self.sshd
                .accepted_log()
                .into_iter()
                .map(|a| a.fingerprint)
                .collect()
        }

        fn fp(&self, k: usize) -> String {
            self.w.keys[k].fingerprint()
        }

        fn decoy(&self) -> usize {
            self.w.home.decoy_agent().contact_count()
        }

        /// The selection of `alias` in a passive doctor report.
        fn doctor_selection(&self, alias: &str) -> String {
            let out = self
                .w
                .cli(&["--json", "--non-interactive", "doctor", "--no-local-exec"]);
            let env = out.json();
            env["data"]["aliases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|a| a["alias"] == alias)
                .map(|a| {
                    a["identity_selection"]["selection"]
                        .as_str()
                        .unwrap_or("")
                        .to_owned()
                })
                .unwrap_or_else(|| panic!("{alias}: {env}"))
        }
    }

    /// m02-plan U9 `a01_cli_adopt_observed_and_managed_aliases_then_ordinary_ssh_with_scratch_F`:
    /// through the CLI, the agent's one key is adopted (`identity adopt --from-agent`,
    /// the explicit agent probe), a managed alias and an observed alias are added, and
    /// setup is applied; then ordinary `ssh -F <scratch>` logs in through both, the
    /// provider agent A is contacted and the decoy B never.
    #[test]
    fn a01_cli_adopt_observed_and_managed_aliases_then_ordinary_ssh_with_scratch_f() {
        let w = World::new(1);
        let sshd = LoopbackSshd::start(
            w.home.scratch(),
            SshdConfig {
                authorized: vec![w.keys[0].public().clone()],
                ..SshdConfig::default()
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));
        w.home.trust_host_key(&sshd.host_key_line).unwrap();
        let account = account_of(&sshd);
        let agent = w.agent.endpoint().locator();
        let pubfile = w.home.root.join("k0.pub");
        w.keys[0].write_public(&pubfile).unwrap();
        w.home
            .write_user_config(&format!(
                "Host obs\n    HostName 127.0.0.1\n    Port {}\n    User {account}\n    IdentityAgent {}\n    IdentityFile {}\n    IdentitiesOnly yes\n",
                sshd.port,
                q(&agent),
                q(pubfile.as_os_str())
            ))
            .unwrap();
        let at_agent: [(&str, &OsStr); 1] = [("SSH_AUTH_SOCK", agent.as_os_str())];
        let adopted = w.cli_with(
            &[
                "--json",
                "--non-interactive",
                "identity",
                "adopt",
                "--from-agent",
                "--active-probe",
                "agent",
            ],
            &at_agent,
        );
        assert_eq!(adopted.code, Some(0), "{adopted:?}");
        let identity = adopted.json()["data"]["identity_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let port = sshd.port.to_string();
        let added = w.cli(&[
            "--json",
            "--non-interactive",
            "destination",
            "add",
            ALPHA,
            "--hostname",
            "127.0.0.1",
            "--port",
            &port,
            "--account",
            &account,
            "--identity",
            &identity,
        ]);
        assert_eq!(added.code, Some(0), "{added:?}");
        let obs = w.cli(&[
            "--json",
            "--non-interactive",
            "destination",
            "add",
            "obs",
            "--observed",
        ]);
        assert_eq!(obs.code, Some(0), "{obs:?}");
        let listed = w.cli(&["--json", "--non-interactive", "destination", "list"]);
        let text = listed.json()["data"].to_string();
        assert!(text.contains(ALPHA) && text.contains("obs"), "{text}");
        let (code, _, t) = setup_apply(&w);
        assert_eq!(code, Some(0), "{t}");
        let ssh = heimdall_testkit::home::find_program("ssh").unwrap();
        let before = w.agent.contact_count();
        for alias in [ALPHA, "obs"] {
            w.home.check_alias(alias).unwrap();
            let mut cmd = Command::new(&ssh);
            cmd.args(w.home.isolation_args())
                .arg(alias)
                .arg("true")
                .env_clear();
            for (k, v) in w.env() {
                cmd.env(k, v);
            }
            let out = cmd.stdin(Stdio::null()).output().unwrap();
            assert!(
                out.status.success(),
                "{alias}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        assert!(
            w.agent.contact_count() > before,
            "provider agent A contacted"
        );
        assert_eq!(w.home.decoy_agent().contact_count(), 0, "decoy B never");
        let accepted = sshd.accepted_log();
        assert!(
            accepted.len() >= 2
                && accepted
                    .iter()
                    .all(|a| a.fingerprint == w.keys[0].fingerprint())
        );
    }

    /// m02-plan U9 `a01_unaffected_aliases_effective_config_identical_before_after`:
    /// aliases the projection does not manage keep their effective configuration, both
    /// statically (the doctor's observation) and by `ssh -G -F`.
    #[test]
    fn a01_unaffected_aliases_effective_config_identical_before_after() {
        let w = World::new(1);
        let user = "Host one\n    HostName one.example.invalid\n    Port 2201\n    User u1\nHost two *.example.invalid\n    ForwardAgent no\n    ServerAliveInterval 30\nHost *\n    Compression yes\n";
        w.home.write_user_config(user).unwrap();
        let ssh = heimdall_testkit::home::find_program("ssh").unwrap();
        let g = |alias: &str| {
            let out = Command::new(&ssh)
                .args(w.home.isolation_args())
                .arg("-G")
                .arg(alias)
                .env_clear()
                // Unix `PATH=/usr/bin:/bin` and `HOME`; the Windows minimum.
                .envs(platform_env(&w.home.git_home))
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap()
        };
        let statics = || {
            let out = w.cli(&[
                "--json",
                "--non-interactive",
                "doctor",
                "--no-local-exec",
                "--alias",
                "one",
                "--alias",
                "two",
            ]);
            // Values and certainties: provenance line numbers move by the block's lines,
            // which is not behaviour.
            let mut aliases = out.json()["data"]["aliases"].clone();
            for a in aliases.as_array_mut().unwrap() {
                for d in a["behavior"].as_array_mut().unwrap() {
                    d.as_object_mut().unwrap().remove("provenance");
                }
                if let Some(entries) = a["identity_selection"]["entries"].as_array_mut() {
                    for e in entries {
                        e.as_object_mut().unwrap().remove("provenance");
                    }
                }
            }
            aliases
        };
        let before = (g("one"), g("two"), statics());
        let id = w.adopt(0);
        w.managed(ALPHA, "alpha.example.invalid", None, "fixture", &id);
        let (code, _, t) = setup_apply(&w);
        assert_eq!(code, Some(0), "{t}");
        assert!(
            std::fs::read_to_string(&w.home.user_config)
                .unwrap()
                .contains("heimdall managed include")
        );
        let after = (g("one"), g("two"), statics());
        assert_eq!(after.0, before.0, "ssh -G one");
        assert_eq!(after.1, before.1, "ssh -G two");
        assert_eq!(after.2, before.2, "static observation");
    }

    /// m02-plan U9 `a01_no_remote_change`: setup and logins change nothing on the server
    /// (the fixture sshd's authorized-keys digest is unchanged; on Windows the WSL
    /// harness sshd's file).
    #[test]
    fn a01_no_remote_change() {
        let f = Fix::build(World::new(1), &[0], 6, "");
        let digest = || {
            let mut files = Vec::new();
            walk_named(&f.w.home.root, "authorized_keys", &mut files);
            harness_authorized_keys(&mut files);
            assert!(!files.is_empty());
            files
        };
        let before = digest();
        f.apply();
        assert!(f.login(ALPHA).status.success());
        assert_eq!(digest(), before);
    }

    fn walk_named(dir: &Path, name: &str, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() && !p.is_symlink() {
                walk_named(&p, name, out);
            } else if p.file_name().is_some_and(|n| n == name) {
                out.push((p.clone(), std::fs::read(&p).unwrap()));
            }
        }
    }

    /// m02-plan U9 `a01_no_key_export`: a private key file holding canary bytes (mode
    /// 000) beside its `.pub`; adopting by `--pub`, setup and a doctor run never read it:
    /// it stays mode 000, and its bytes appear in no output, managed file or store. On
    /// Windows "mode 000" is an explicit deny-read ACE for this user, first in the DACL
    /// (testkit `win::deny_read`), and "stays" is that DACL unchanged.
    #[test]
    fn a01_no_key_export() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt as _;
        let w = World::new(1);
        w.home
            .write_user_config("Host other\n    HostName other.example.invalid\n")
            .unwrap();
        let private = w.home.ssh_dir.join("id_canary");
        let canary = format!("{}PRIVATE_KEY_U9", heimdall_testkit::CANARY_PREFIX);
        std::fs::write(
            &private,
            format!("-----BEGIN OPENSSH {} KEY-----\n{canary}\n", "PRIVATE"),
        )
        .unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o000)).unwrap();
        #[cfg(windows)]
        let denied = heimdall_testkit::win::deny_read(&private).unwrap();
        #[cfg(windows)]
        let dacl = heimdall_testkit::win::dacl_sddl(&private).unwrap();
        #[cfg(windows)]
        assert_eq!(
            std::fs::read(&private).map_err(|e| e.kind()).err(),
            Some(std::io::ErrorKind::PermissionDenied),
            "the private key is unreadable"
        );
        let pubfile = w.home.ssh_dir.join("id_canary.pub");
        w.keys[0].write_public(&pubfile).unwrap();
        let adopted = w.cli(&[
            "--json",
            "--non-interactive",
            "identity",
            "adopt",
            "--pub",
            pubfile.to_str().unwrap(),
        ]);
        assert_eq!(adopted.code, Some(0), "{adopted:?}");
        let id =
            IdentityId::parse(adopted.json()["data"]["identity_id"].as_str().unwrap()).unwrap();
        w.managed(ALPHA, "alpha.example.invalid", None, "fixture", &id);
        let (code, _, t) = setup_apply(&w);
        assert_eq!(code, Some(0), "{t}");
        let doctor = w.cli(&["--json", "--non-interactive", "doctor", "--no-local-exec"]);
        assert_eq!(doctor.code, Some(0));
        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&private).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0, "the private key stays mode 000");
        }
        #[cfg(windows)]
        {
            assert!(
                heimdall_testkit::win::dacl_sddl(&private).unwrap() == dacl,
                "the private key stays unreadable (its deny-read DACL is unchanged)"
            );
            assert_eq!(
                std::fs::read(&private).map_err(|e| e.kind()).err(),
                Some(std::io::ErrorKind::PermissionDenied),
                "the private key is still unreadable"
            );
        }
        // Windows: the running store holds a byte-range lock on its database file (os
        // error 33 on a read), so the files are read once the runtime has stopped.
        #[cfg(windows)]
        let mut w = w;
        #[cfg(windows)]
        w.stop();
        let mut files = Vec::new();
        for dir in [&w.home.config_dir, &w.home.state_dir] {
            for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                if e.path().is_file() {
                    files.push(std::fs::read(e.path()).unwrap());
                }
            }
        }
        files.push(std::fs::read(&w.home.user_config).unwrap());
        for bytes in files {
            assert!(!String::from_utf8_lossy(&bytes).contains(&canary));
        }
        #[cfg(unix)]
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
        #[cfg(windows)]
        denied.restore().unwrap();
    }

    /// m02-plan U9 `a01_personal_profile_without_repository` (Q3), in the plan's wording
    /// (ADR-0007 §12.30 item 1): the working directory has no `.git`; the adopted key is
    /// **undeclared** (no interaction declaration, so nothing relies on one); ordinary
    /// ssh and `connect` work; an **interactive** `run --profile personal` (a terminal,
    /// no `--non-interactive`; no standing policy covers `personal`) asks for exactly one
    /// attended owner decision, and after the typed `yes` the launch runs: the server
    /// accepts the adopted key and nothing is left pending.
    ///
    /// Unix-only (escalated in wave 6x, WU-1): its two terminal-bound legs have no faithful
    /// Windows form in this suite. The attended `run` decision needs a terminal on stdin
    /// (`Ctx::interactive` is stdin-is-a-terminal without `--non-interactive`, client.rs),
    /// which on Windows is the pseudoconsole driver deferred to M04 with D2 and D3
    /// (ADR-0007 §12.47 item 3). And `connect` launches the pinned in-box
    /// `%WINDIR%\System32\OpenSSH\ssh.exe` (connect_cmd.rs, ADR-0004 E6), so no
    /// isolation-only wrapper can stand in for it and it would read the account's real
    /// configuration without `-F` (ADR-0007 §9 item 5).
    #[cfg(unix)]
    #[test]
    fn a01_personal_profile_without_repository() {
        use std::os::unix::fs::PermissionsExt as _;
        let f = Fix::build(World::new(1), &[0], 6, "");
        f.apply();
        let listed =
            f.w.cli(&["--json", "--non-interactive", "identity", "list"]);
        let identity = listed.json()["data"]["identities"][0].clone();
        assert!(identity["identity_id"].is_string(), "{identity}");
        assert!(
            identity["declaration"].is_null() && identity["declared_at"].is_null(),
            "the adopted key is undeclared: {identity}"
        );
        assert_ne!(identity["interaction_basis"], "declared", "{identity}");
        let cwd = f.w.home.root.join("not-a-repo");
        std::fs::create_dir_all(&cwd).unwrap();
        assert!(!cwd.join(".git").exists());
        assert!(f.login(ALPHA).status.success());
        // `connect` through a verified-client wrapper that adds only isolation.
        let dir = f.w.home.root.join("wrapper-bin");
        std::fs::create_dir_all(&dir).unwrap();
        let mut words = vec![f.ssh.clone().into_os_string()];
        words.extend(f.w.home.isolation_args());
        let wrapper = dir.join("ssh");
        std::fs::write(
            &wrapper,
            format!(
                "#!/bin/sh\nexec {} \"$@\" true\n",
                heimdall_testkit::home::sh_join(&words)
            ),
        )
        .unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = OsString::from(format!("{}:/usr/bin:/bin", dir.display()));
        let connected = Out::of(
            f.w.command(&os(&["connect", ALPHA]), &[("PATH", path.as_os_str())])
                .current_dir(&cwd)
                .output()
                .unwrap(),
        );
        assert_eq!(connected.code, Some(0), "{connected:?}");
        // `run --profile personal`: one attended decision, then the launch.
        f.w.catalog(CatalogRequest::UpsertProfile {
            profile: heimdall_contract::catalog::ProfileSpec {
                id: heimdall_contract::ids::ProfileId::parse("personal").unwrap(),
                pairs: [heimdall_contract::request::AccessPairRef {
                    destination: heimdall_contract::ids::DestinationId::parse("dst-alpha").unwrap(),
                    account: heimdall_contract::ids::AccountName::parse(&f.account).unwrap(),
                }]
                .into_iter()
                .collect(),
                label: None,
            },
            request_id: f.w.next_id("personal"),
        })
        .unwrap();
        let mut argv = vec![
            "run".to_owned(),
            "--profile".to_owned(),
            "personal".to_owned(),
            "--".to_owned(),
        ];
        argv.push(f.ssh.to_string_lossy().into_owned());
        argv.extend(
            f.w.home
                .isolation_args()
                .iter()
                .map(|a| a.to_string_lossy().into_owned()),
        );
        argv.extend([ALPHA.to_owned(), "true".to_owned()]);
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        let accepted_before = f.accepted().len();
        let (code, t) = terminal::answer(&f.w.env(), &cwd, &refs, b"yes\n");
        assert_eq!(code, Some(0), "{t}");
        assert_eq!(t.matches("[y/N]").count(), 1, "exactly one decision: {t}");
        assert!(
            !t.contains("INTERACTION_REQUIRED"),
            "the approved interactive run is never refused for interaction: {t}"
        );
        let accepted = f.accepted();
        assert!(
            accepted.len() > accepted_before
                && accepted[accepted_before..].iter().all(|fp| *fp == f.fp(0)),
            "the launch logged in with the adopted key: {accepted:?}"
        );
        let pending =
            f.w.cli(&["--json", "--non-interactive", "decision", "list"]);
        assert_eq!(
            pending.json()["data"]["decisions"].as_array().map(Vec::len),
            Some(0),
            "nothing left pending: {pending:?}"
        );
        // Still undeclared: the one decision was the profile's, not a declaration.
        let after =
            f.w.cli(&["--json", "--non-interactive", "identity", "list"]);
        assert!(
            after.json()["data"]["identities"][0]["declaration"].is_null(),
            "{after:?}"
        );
        assert_eq!(f.decoy(), 0);
    }

    /// ⟨M07 W7b⟩ A01's pseudoconsole row on Windows (ADR-0007 §12.49 item 4, §12.52; the
    /// console driver is `crate::windows_console`).
    #[cfg(windows)]
    mod console {
        use heimdall_testkit::home::ssh_option_path;
        use heimdall_testkit::pinned_ssh::WrapperConfig;

        use super::*;
        use crate::windows_console;

        /// The scratch wrapper the debug pinned-client redirect names (ADR-0007 §12.52):
        /// testkit's `hm-pinned-ssh` in `<root>/pinned`, adding `-F` with the scratch user
        /// configuration and the isolated known-hosts options (no `BatchMode`: an interactive
        /// client), then `trailing`. On Windows it starts the real in-box
        /// `%SystemRoot%\System32\OpenSSH\ssh.exe`; elsewhere `ssh`.
        fn pinned_wrapper(w: &World, ssh: &Path, trailing: &[&str]) -> PathBuf {
            let dir = w.home.root.join("pinned");
            std::fs::create_dir_all(&dir).unwrap();
            WrapperConfig {
                config: w.home.user_config.clone(),
                // ⟨M07 W7.1⟩ The scratch root: the wrapper's identity guard accepts only
                // identity, agent and known-hosts paths inside it (or a fixture pipe).
                scratch_root: w.home.root.clone(),
                options: vec![
                    format!(
                        "UserKnownHostsFile={}",
                        ssh_option_path(&w.home.known_hosts)
                    ),
                    format!(
                        "GlobalKnownHostsFile={}",
                        ssh_option_path(&w.home.global_known_hosts)
                    ),
                ],
                trailing: trailing.iter().map(|t| (*t).to_owned()).collect(),
                client: (!cfg!(windows)).then(|| ssh.to_owned()),
            }
            .install(&dir)
            .unwrap_or_else(|e| panic!("the pinned-client wrapper: {e}"))
        }

        /// `ssh::a01_personal_profile_without_repository` (m02-plan U9, Q3; ADR-0007 §12.30
        /// item 1) on a Windows pseudoconsole, through the debug pinned-client redirect
        /// (ADR-0007 §12.49 item 4, §12.52): the working directory has no `.git`; the adopted
        /// key is **undeclared**; ordinary ssh with the scratch `-F` logs in; `heimdall
        /// connect alpha`, with stdin the console, launches the redirect's wrapper, which
        /// adds only the scratch isolation (and the twin's remote `true`) and starts the real
        /// in-box `ssh.exe`, and the fixture sshd accepts the adopted key; an
        /// **interactive** `run --profile personal` (stdin the console, no
        /// `--non-interactive`; no standing policy covers `personal`) asks for exactly one
        /// attended owner decision, and after the typed `yes` the launch runs: the server
        /// accepts the adopted key and nothing is left pending. The decoy agent is never
        /// contacted. The "ordinary ssh without `-F`" rows stay blocked on B2.
        #[test]
        fn a01_personal_profile_without_repository() {
            let f = Fix::build(World::new(1), &[0], 6, "");
            f.apply();
            let listed =
                f.w.cli(&["--json", "--non-interactive", "identity", "list"]);
            let identity = listed.json()["data"]["identities"][0].clone();
            assert!(identity["identity_id"].is_string(), "{identity}");
            assert!(
                identity["declaration"].is_null() && identity["declared_at"].is_null(),
                "the adopted key is undeclared: {identity}"
            );
            assert_ne!(identity["interaction_basis"], "declared", "{identity}");
            let cwd = f.w.home.root.join("not-a-repo");
            std::fs::create_dir_all(&cwd).unwrap();
            assert!(!cwd.join(".git").exists());
            assert!(f.login(ALPHA).status.success());
            // `connect` through the redirect: only the program path differs.
            f.w.home.check_alias(ALPHA).unwrap();
            let wrapper = pinned_wrapper(&f.w, &f.ssh, &["true"]);
            let mut env = windows_console::with_system(&f.w.home.root, f.w.env());
            env.push((
                "HEIMDALL_TEST_PINNED_CLIENT".into(),
                wrapper.clone().into_os_string(),
            ));
            let accepted_before = f.accepted().len();
            let failed_before = f.sshd.failed_publickey_log().len();
            let mut case = windows_console::start(
                &f.w.home.root,
                &cwd,
                "connect",
                &os(&["connect", ALPHA]),
                &env,
            );
            let (connected, console) = case.finish();
            assert_eq!(connected.code, Some(0), "{connected:?}\nconsole: {console}");
            assert!(
                connected.stderr.contains("heimdall: verified client ")
                    && connected
                        .stderr
                        .contains(heimdall_testkit::pinned_ssh::NAME),
                "connect launched the redirect's wrapper: {connected:?}"
            );
            // The guard's verdict (ADR-0007 §12.52): the wrapper checked the effective
            // identity agent, found the fixture's pipe, and refused nothing, so the system
            // agent pipe was never named to the client.
            assert!(
                connected
                    .stderr
                    .contains("hm-pinned-ssh: checked: identity agent fixture pipe")
                    && !connected.stderr.contains("hm-pinned-ssh: refused:"),
                "the wrapper's identity check passed on the fixture's agent: {connected:?}"
            );
            let accepted = f.accepted();
            assert!(
                accepted.len() > accepted_before
                    && accepted[accepted_before..].iter().all(|fp| *fp == f.fp(0)),
                "connect logged in with the adopted key: {accepted:?}"
            );
            // No other key was offered (PC job 46's item 5, as evidence rather than by
            // construction): the server refused none during this connect.
            let offered = f.sshd.failed_publickey_log();
            let other = offered[failed_before.min(offered.len())..]
                .iter()
                .filter(|k| k.fingerprint != f.fp(0))
                .count();
            #[allow(clippy::print_stdout)] // a fact for the native run's report
            {
                println!("a01 console: other keys offered: {other}");
            }
            assert_eq!(other, 0, "only the adopted key was offered: {offered:?}");
            // `run --profile personal`: one attended decision on the console, then the
            // launch.
            f.w.catalog(CatalogRequest::UpsertProfile {
                profile: heimdall_contract::catalog::ProfileSpec {
                    id: heimdall_contract::ids::ProfileId::parse("personal").unwrap(),
                    pairs: [heimdall_contract::request::AccessPairRef {
                        destination: heimdall_contract::ids::DestinationId::parse("dst-alpha")
                            .unwrap(),
                        account: heimdall_contract::ids::AccountName::parse(&f.account).unwrap(),
                    }]
                    .into_iter()
                    .collect(),
                    label: None,
                },
                request_id: f.w.next_id("personal"),
            })
            .unwrap();
            let mut argv = os(&["run", "--profile", "personal", "--"]);
            argv.push(f.ssh.clone().into_os_string());
            argv.extend(f.w.home.isolation_args());
            argv.extend(os(&[ALPHA, "true"]));
            let accepted_before = f.accepted().len();
            let env = windows_console::with_system(&f.w.home.root, f.w.env());
            let mut case = windows_console::start(&f.w.home.root, &cwd, "run", &argv, &env);
            case.wait_stderr("[y/N]");
            case.send(b"yes\r");
            let (ran, console) = case.finish();
            assert_eq!(ran.code, Some(0), "{ran:?}\nconsole: {console}");
            assert_eq!(
                ran.stderr.matches("[y/N]").count(),
                1,
                "exactly one decision: {ran:?}"
            );
            assert!(
                !ran.stderr.contains("INTERACTION_REQUIRED"),
                "the approved interactive run is never refused for interaction: {ran:?}"
            );
            let accepted = f.accepted();
            assert!(
                accepted.len() > accepted_before
                    && accepted[accepted_before..].iter().all(|fp| *fp == f.fp(0)),
                "the launch logged in with the adopted key: {accepted:?}"
            );
            let pending =
                f.w.cli(&["--json", "--non-interactive", "decision", "list"]);
            assert_eq!(
                pending.json()["data"]["decisions"].as_array().map(Vec::len),
                Some(0),
                "nothing left pending: {pending:?}"
            );
            let after =
                f.w.cli(&["--json", "--non-interactive", "identity", "list"]);
            assert!(
                after.json()["data"]["identities"][0]["declaration"].is_null(),
                "{after:?}"
            );
            assert_eq!(f.decoy(), 0);
        }
    }

    /// m02-plan U9 `host_key_substitution_fails_closed_and_nothing_written_to_known_hosts`
    /// (MANIFEST row 5 pattern; R-SE-04): the trusted entry names another key; the
    /// login fails, through the CLI's `run` too, and known_hosts is byte-identical.
    #[test]
    fn host_key_substitution_fails_closed_and_nothing_written_to_known_hosts() {
        let f = Fix::build(World::new(1), &[0], 6, "");
        f.apply();
        f.w.declare(
            &IdentityId::parse(
                f.w.cli(&["--json", "--non-interactive", "identity", "list"])
                    .json()["data"]["identities"][0]["identity_id"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap(),
        );
        let other = heimdall_testkit::agent::FixtureKey::generate_many(1).remove(0);
        let substituted = format!(
            "[{}]:{} {}\n",
            f.sshd.host,
            f.sshd.port,
            other.public_line_without_comment()
        );
        std::fs::write(&f.w.home.known_hosts, &substituted).unwrap();
        let out = f.login(ALPHA);
        assert_eq!(
            out.status.code(),
            Some(255),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let mut argv = os(&[
            "--json",
            "--non-interactive",
            "run",
            "--profile",
            "work",
            "--",
        ]);
        argv.push(f.ssh.clone().into_os_string());
        argv.extend(f.w.home.isolation_args());
        argv.extend(os(&[ALPHA, "true"]));
        let run = Out::of(f.w.command(&argv, &[]).output().unwrap());
        assert_eq!(run.code, Some(255), "{run:?}");
        assert_eq!(
            std::fs::read_to_string(&f.w.home.known_hosts).unwrap(),
            substituted
        );
        assert!(f.accepted().is_empty());
        assert_eq!(f.decoy(), 0);
    }

    /// m02-plan U9 `a35_matrix_ssh_git_scp_sftp_ordinary_alias_and_run_bound`: a real
    /// disposable agent behind a counting proxy holds the adopted key; ordinary `ssh`,
    /// `scp`, `sftp` and Git over the managed alias, and `run`-bound `ssh`, all log in
    /// with exactly the adopted key; the resolved executable is recorded; proxy count
    /// > 0, decoy 0.
    ///
    /// On Windows agent A is the FakeAgent pipe holding the adopted key (m02-plan §4
    /// "fixture pipe agent"; the Windows system agent is B4 and never used), counted at
    /// the pipe; the remote paths are the WSL server's view of the scratch.
    #[test]
    fn a35_matrix_ssh_git_scp_sftp_ordinary_alias_and_run_bound() {
        let mut w = World::new(1);
        if cfg!(unix) {
            w.attach_real(&[0]);
        }
        let f = Fix::build(w, &[0], 6, "");
        let a_count = |f: &Fix| {
            f.w.real
                .as_ref()
                .map_or_else(|| f.w.agent.contact_count(), |r| r.proxy.count())
        };
        f.apply();
        let id = IdentityId::parse(
            f.w.cli(&["--json", "--non-interactive", "identity", "list"])
                .json()["data"]["identities"][0]["identity_id"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        f.w.declare(&id);
        let base = a_count(&f);
        let root = f.w.home.root.clone();
        let mut record = Vec::new();
        // ssh
        assert!(f.login(ALPHA).status.success());
        record.push(("ssh", f.ssh.clone()));
        // scp
        let scp = heimdall_testkit::home::find_program("scp").unwrap();
        let local = root.join("payload.bin");
        std::fs::write(&local, (0..=255u8).collect::<Vec<u8>>()).unwrap();
        let remote = root.join("copied.bin");
        let out = f.client(
            &scp,
            &[
                local.clone().into(),
                format!("{ALPHA}:{}", remote_path(&remote)).into(),
            ],
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            std::fs::read(&remote).unwrap(),
            std::fs::read(&local).unwrap()
        );
        record.push(("scp", scp));
        // sftp
        let sftp = heimdall_testkit::home::find_program("sftp").unwrap();
        let batch = root.join("batch");
        let fetched = root.join("fetched.bin");
        std::fs::write(
            &batch,
            format!(
                "get \"{}\" \"{}\"\n",
                remote_path(&remote),
                batch_path(&fetched)
            ),
        )
        .unwrap();
        let out = f.client(&sftp, &["-b".into(), batch.into(), ALPHA.into()]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            std::fs::read(&fetched).unwrap(),
            std::fs::read(&local).unwrap()
        );
        record.push(("sftp", sftp));
        // git
        let git = heimdall_testkit::home::find_program("git").unwrap();
        let bare = root.join("repo.git");
        let mut init = Command::new(&git);
        init.args(["init", "-q", "--bare"]).arg(&bare).env_clear();
        if cfg!(windows) {
            // Git for Windows needs the platform minimum (`SystemRoot`, `PATH`, `TEMP`).
            init.envs(platform_env(&f.w.home.git_home));
        }
        let st = init
            .env("HOME", &f.w.home.git_home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", f.w.home.git_home.join(".gitconfig"))
            .status()
            .unwrap();
        assert!(st.success());
        let mut words = vec![f.ssh.clone().into_os_string()];
        words.extend(f.w.home.isolation_args());
        let mut cmd = Command::new(&git);
        cmd.args(["ls-remote"])
            .arg(format!("{ALPHA}:{}", remote_path(&bare)))
            .env_clear()
            .current_dir(&root);
        for (k, v) in f.w.env() {
            cmd.env(k, v);
        }
        cmd.env("GIT_SSH_COMMAND", heimdall_testkit::home::sh_join(&words))
            .env("GIT_SSH_VARIANT", "ssh");
        f.w.home.check_alias(ALPHA).unwrap();
        let out = cmd.stdin(Stdio::null()).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        record.push(("git", git));
        // run-bound
        let mut argv = os(&[
            "--json",
            "--non-interactive",
            "run",
            "--profile",
            "work",
            "--",
        ]);
        argv.push(f.ssh.clone().into_os_string());
        argv.extend(f.w.home.isolation_args());
        argv.extend(os(&[ALPHA, "true"]));
        let run = Out::of(f.w.command(&argv, &[]).output().unwrap());
        assert_eq!(run.code, Some(0), "{run:?}");
        let accepted = f.accepted();
        assert!(accepted.len() >= 5, "{accepted:?}");
        assert!(
            accepted.iter().all(|a| *a == f.fp(0)),
            "only the adopted key: {accepted:?}"
        );
        assert!(a_count(&f) > base, "agent A contacted");
        assert_eq!(f.decoy(), 0, "decoy B never");
        for (what, exe) in &record {
            eprintln!("a35 matrix: {what} resolved to {}", exe.display());
        }
    }

    /// m02-plan U9 `a35_wrong_key_exclusive_selection_fails_without_fallback`: the agent
    /// holds the adopted key (rejected by the server) and an accepted key; the
    /// selection is exclusive, so the login fails and the accepted key is never used.
    #[test]
    fn a35_wrong_key_exclusive_selection_fails_without_fallback() {
        let f = Fix::build(World::new(2), &[1], 6, "");
        f.apply();
        assert_eq!(f.doctor_selection(ALPHA), "exclusive");
        let out = f.login(ALPHA);
        assert_eq!(
            out.status.code(),
            Some(255),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(f.accepted().is_empty(), "no fallback to the accepted key");
        assert_eq!(f.decoy(), 0);
    }

    /// The inherited-fallback cases (M2-D01, M2-R05): `Host *` adds `other`, which the
    /// server accepts while rejecting the adopted key.
    fn inherited(file_backed: bool) {
        let w = World::new(2);
        let other_pub = w.home.ssh_dir.join("id_other.pub");
        w.keys[1].write_public(&other_pub).unwrap();
        let entry = if file_backed {
            let private = w.home.ssh_dir.join("id_other");
            w.keys[1].write_private(&private).unwrap();
            owner_only_key(&private);
            private
        } else {
            other_pub.clone()
        };
        let user = format!(
            "Host *\n    IdentityFile {}\n    IdentityAgent {}\n",
            q(entry.as_os_str()),
            q(&w.agent.endpoint().locator())
        );
        let f = Fix::build(w, &[1], 6, &user);
        f.apply();
        assert_eq!(f.doctor_selection(ALPHA), "not_exclusive");
        let ensure = f.w.cli(&[
            "--json",
            "access",
            "ensure",
            "--profile",
            "work",
            "--work-id",
            "w",
            "--request-id",
            "r-ens",
        ]);
        assert!(
            !ensure.stdout.contains("\"selection\":\"exclusive\""),
            "{ensure:?}"
        );
        // The ordinary interactive login still succeeds with the other key.
        let out = f.login(ALPHA);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            f.accepted().iter().all(|a| *a == f.fp(1)),
            "{:?}",
            f.accepted()
        );
        // Non-interactive `run`: refused before any agent contact.
        let before = f.w.agent.contact_count();
        let mut argv = os(&[
            "--json",
            "--non-interactive",
            "run",
            "--profile",
            "work",
            "--",
        ]);
        argv.push(f.ssh.clone().into_os_string());
        argv.extend(f.w.home.isolation_args());
        argv.extend(os(&[ALPHA, "true"]));
        let run = Out::of(f.w.command(&argv, &[]).output().unwrap());
        assert_eq!(run.code, Some(3), "{run:?}");
        assert_eq!(f.w.agent.contact_count(), before, "agent A delta 0");
        // Narrowed: exclusive, and the login fails (no fallback).
        let text = std::fs::read_to_string(&f.w.home.user_config).unwrap();
        std::fs::write(
            &f.w.home.user_config,
            text.replacen("Host *\n", &format!("Host * !{ALPHA}\n"), 1),
        )
        .unwrap();
        assert_eq!(f.doctor_selection(ALPHA), "exclusive");
        let accepted = f.accepted().len();
        let out = f.login(ALPHA);
        assert_eq!(out.status.code(), Some(255));
        assert_eq!(f.accepted().len(), accepted);
        assert_eq!(f.decoy(), 0);
    }

    /// m02-plan U9 `a35_inherited_identity_fallback_agent_backed_reported_not_exclusive`.
    #[test]
    fn a35_inherited_identity_fallback_agent_backed_reported_not_exclusive() {
        inherited(false);
    }

    /// m02-plan U9 `a35_inherited_identity_fallback_file_backed_reported_not_exclusive`.
    #[test]
    fn a35_inherited_identity_fallback_file_backed_reported_not_exclusive() {
        inherited(true);
    }

    /// m02-plan U9 `a35_too_many_keys_succeeds_for_managed_alias_only`: an agent with
    /// many keys and `MaxAuthTries 3`; the exclusive managed alias logs in, an ordinary
    /// alias offering every agent key fails.
    #[test]
    fn a35_too_many_keys_succeeds_for_managed_alias_only() {
        let w = World::with_mode(1, AgentMode::ManyKeys(10));
        let agent = w.agent.endpoint().locator();
        let user = format!(
            "Host plain\n    HostName 127.0.0.1\n    Port {{port}}\n    User {{account}}\n    IdentityAgent {}\n",
            q(&agent)
        );
        let f = Fix::build(w, &[0], 3, &user);
        f.apply();
        assert_eq!(f.doctor_selection(ALPHA), "exclusive");
        assert!(f.login(ALPHA).status.success());
        let out = f.client(
            &f.ssh,
            &[
                "-o".into(),
                "IdentityFile=none".into(),
                "plain".into(),
                "true".into(),
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(255),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(f.decoy(), 0);
    }

    /// m02-plan U9 `a35_identity_agent_overriding_ssh_auth_sock_is_reported_and_managed_alias_unaffected`:
    /// a user `Host *` IdentityAgent points at the decoy; the managed alias still uses
    /// the projected agent (P is read first), the decoy is never contacted, and the
    /// doctor reports the override for the aliases it affects.
    #[test]
    fn a35_identity_agent_overriding_ssh_auth_sock_is_reported_and_managed_alias_unaffected() {
        let w = World::new(1);
        let decoy = w.home.decoy_agent().endpoint().locator();
        let user = format!("Host *\n    IdentityAgent {}\n", q(&decoy));
        // How the doctor's value names the projected agent A: its socket's file name; on
        // Windows its pipe's name (`heimdall-hmtest-<random>-agent`).
        let projected = if cfg!(windows) {
            let locator = w.agent.endpoint().locator();
            let text = locator.to_string_lossy();
            text.rsplit('\\').next().unwrap().to_owned()
        } else {
            "agent.sock".to_owned()
        };
        let f = Fix::build(w, &[0], 6, &user);
        f.apply();
        assert!(f.login(ALPHA).status.success());
        assert!(f.accepted().iter().all(|a| *a == f.fp(0)));
        assert_eq!(f.decoy(), 0, "the projected agent wins");
        let doctor =
            f.w.cli(&["--json", "--non-interactive", "doctor", "--no-local-exec"]);
        assert_eq!(doctor.code, Some(0));
        let alpha = doctor.json()["data"]["aliases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["alias"] == ALPHA)
            .cloned()
            .unwrap();
        let agent = alpha["behavior"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["directive"] == "IdentityAgent")
            .cloned()
            .unwrap();
        assert!(
            agent.to_string().contains(&projected),
            "the projected agent: {agent}"
        );
    }

    /// m02-plan U9 `a35_mutation_broken_identity_agent_is_detected` (M2-D09): the
    /// rendered P's IdentityAgent pointed at the decoy, or removed: the same oracle
    /// reports failure (the decoy contacted, or the login failed).
    #[test]
    fn a35_mutation_broken_identity_agent_is_detected() {
        let f = Fix::build(World::new(1), &[0], 6, "");
        f.apply();
        assert!(f.login(ALPHA).status.success());
        let p = f.w.p();
        let good = std::fs::read_to_string(&p).unwrap();
        let line = good
            .lines()
            .find(|l| l.trim_start().starts_with("IdentityAgent"))
            .unwrap()
            .to_owned();
        let decoy = f.w.home.decoy_agent().endpoint().locator();
        for broken in [
            good.replace(&line, &format!("    IdentityAgent {}", q(&decoy))),
            good.replace(&format!("{line}\n"), ""),
        ] {
            std::fs::write(&p, &broken).unwrap();
            let before = f.decoy();
            let out = f.client(&f.ssh, &[ALPHA.into(), "true".into()]);
            let detected = f.decoy() > before || !out.status.success();
            assert!(detected, "the oracle must report the broken IdentityAgent");
        }
        std::fs::write(&p, &good).unwrap();
    }
}
