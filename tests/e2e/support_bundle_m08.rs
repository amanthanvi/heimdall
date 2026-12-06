//! ⟨M08 U6b⟩ `heimdall support bundle` through the real binary (m08-plan U6b, §7.3 A33;
//! ADR-0014 §5.1). Cargo test target `e2e_support_bundle`, hosted by `heimdall`.
//!
//! * `a33_support_bundle_journey`: §7.3's support-bundle rows on a fixture world with canaries
//!   in host names, user names, aliases, paths, a key comment, a fixture session's command and
//!   output (in the log and in a stored operation's result), environment values, the
//!   configuration's free-form table, the store's labels and the page tokens' key, beside a
//!   fake private key block and a fake public key: every string in the bundle is a code, a
//!   typed safe value or a pseudonym; no free text, unmarked secret, key material, canary,
//!   database or session content is in it; `--include-identifiers` exports no value that fails
//!   the secret checks; the runtime is never started. On Unix, a confirmed write on a
//!   pseudo-terminal: nothing exists while the owner is asked, the written bytes are the
//!   previewed bytes, and the inverse map beside them is not in them.
//! * `bundle_works_with_a_corrupt_store`, `bundle_writes_nothing_without_the_command`,
//!   `bundle_counts_see_state_that_is_only_in_the_write_ahead_log`,
//!   `the_page_token_key_never_reaches_the_bundle`.
//!
//! **What is modelled:** the runtime is "down" because none is ever started (a debug build's
//! test configuration records every `service run` start, and none is found); the store's
//! write-ahead-log state is held by this test process's own open connection, as a running
//! runtime's would be. The page tokens' key is planted by name: no writer of it is on this base
//! (M07's `bbe92261` is not), so the exclusion is also proved against every `meta` class of
//! `META_RECOVERY`.
//!
//! **Isolation:** every run gets a scratch `HEIMDALL_HOME`, `HOME` and `HEIMDALL_TEST_SSH_HOME`,
//! and the scratch secret, management and transport stores. The doctor's static pass inside
//! the command reads only the scratch SSH home. **No planted value is printed or written:** a
//! failure names the field and the first 16 hex digits of the planted value's SHA-256; the
//! outputs are never printed. Canaries are `HEIMDALL_CANARY_` and a per-run suffix.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use heimdall_contract::canonical::RequestHash;
use heimdall_contract::envelope::EffectStatus;
use heimdall_contract::ids::{DestinationId, OperationId, RequestId};
use heimdall_contract::{OperationState, Timestamp};
use heimdall_domain::catalog::{DestinationDefinition, DestinationRecord};
use heimdall_domain::idempotency::{IdempotencyKey, IdempotencyRecord};
use heimdall_domain::operation::{EffectClass, OperationKind, OperationRecord, RecoveryMetadata};
use heimdall_domain::principal::{CallerContext, ClientRole, PrincipalRef};
use heimdall_runtime::Paths;
use heimdall_store::{NoFaults, Store};

const PREVIEW_BEGIN: &str = ">>> bundle bytes begin\n";
const PREVIEW_END: &str = "<<< bundle bytes end\n";

// --- per-run values and the leak report ---------------------------------------------------

/// `n` lowercase hex digits drawn for this run only (std's `RandomState`).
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

fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(A[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn run_bytes(n: usize) -> Vec<u8> {
    let hex = run_hex(n * 2);
    (0..n)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// A canary for this run: `HEIMDALL_CANARY_` and a per-run suffix.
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

/// The canary marker in any casing or separator form.
fn has_canary_marker(text: &str) -> bool {
    let normalized: String = text
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    normalized.contains("heimdallcanary")
}

/// The planted values of a world, each with the field it was planted in.
#[derive(Default)]
struct Plants {
    values: Vec<(String, String)>,
}

impl Plants {
    fn add(&mut self, field: &str, value: impl Into<String>) -> String {
        let value = value.into();
        self.values.push((field.to_owned(), value.clone()));
        value
    }

    /// Panic naming the field and a digest when a planted value, or a piece of `window`
    /// characters of it, is in `text` (`where_` says which output).
    fn assert_absent_from(&self, text: &str, where_: &str, window: usize) {
        for (field, planted) in &self.values {
            let chars: Vec<char> = planted.chars().collect();
            let width = window.min(chars.len()).max(1);
            for piece in chars.windows(width) {
                let piece: String = piece.iter().collect();
                assert!(
                    !text.contains(&piece),
                    "{field}: the planted value (sha256 {}) reached {where_}",
                    digest(planted)
                );
            }
        }
        assert!(!has_canary_marker(text), "a canary marker reached {where_}");
    }
}

// --- the scratch world ----------------------------------------------------------------------

struct World {
    dir: tempfile::TempDir,
    plants: Plants,
    /// Extra environment for the command (the planted environment values).
    env: Vec<(String, String)>,
}

impl World {
    fn new() -> World {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        for sub in ["account", "ssh-home/.ssh", "ssh-home/etc-ssh"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        World {
            dir,
            plants: Plants::default(),
            env: Vec::new(),
        }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn paths(&self) -> Paths {
        Paths::under(&self.root().join("hh"))
    }

    /// A store in its generation, as a runtime's start makes it (the instance lock held),
    /// with `fill` run in one transaction. Returns the store, still open, and its database.
    fn store(
        &self,
        fill: impl FnOnce(&mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()>,
    ) -> (Store, PathBuf) {
        let (store, db, _lock) = self.store_held(fill);
        (store, db)
    }

    /// [`Self::store`], and the instance lock it took, still held. ⟨M08 W4-RF4b, item 9⟩ A
    /// test that needs the lock held after the store is made keeps this one rather than
    /// taking it again: the lock is `flock`, so a sibling test's child, between its `fork`
    /// and its `exec`, shares the released lock's open file description and holds the lock
    /// on, and a second `try_acquire` here could fail with `AlreadyRunning`.
    fn store_held(
        &self,
        fill: impl FnOnce(&mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()>,
    ) -> (Store, PathBuf, heimdall_runtime::InstanceLock) {
        let paths = self.paths();
        paths.ensure().unwrap();
        let lock = heimdall_runtime::InstanceLock::try_acquire(&paths.state_dir).unwrap();
        let opened = heimdall_runtime::state_store::open_locked(
            &paths.state_dir,
            Arc::new(NoFaults),
            Timestamp::now(),
        )
        .unwrap();
        opened.store.transaction(fill).unwrap();
        (opened.store, opened.db, lock)
    }

    /// `heimdall <args>` in the scratch environment (stdin closed), waited for at most two
    /// minutes (then killed: nothing here runs on).
    fn heimdall(&self, args: &[&str]) -> Output {
        let mut cmd = self.command(args);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let started = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if started.elapsed() > Duration::from_secs(120) {
                let _ = child.kill();
                panic!("heimdall {args:?} did not end");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        child.wait_with_output().unwrap()
    }

    fn command(&self, args: &[&str]) -> Command {
        let root = self.root();
        let bin = std::env::var("HEIMDALL_E2E_BIN")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_heimdall").to_owned());
        let mut cmd = Command::new(bin);
        cmd.env_clear()
            .env("HEIMDALL_HOME", root.join("hh"))
            .env("HOME", root.join("account"))
            .env("HEIMDALL_TEST_SSH_HOME", root.join("ssh-home"))
            .env("HEIMDALL_TEST_SECRET_STORE", "scratch")
            .env(
                "HEIMDALL_TEST_MGMT_STORE",
                format!("fixture-file:{}", root.join("mgmt-store").to_str().unwrap()),
            )
            .env("HEIMDALL_TEST_IROH_KEY_STORE", root.join("iroh-store"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("LANG", "C")
            .env("TERM", "dumb")
            .current_dir(root)
            .args(args);
        #[cfg(unix)]
        cmd.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
        #[cfg(windows)]
        {
            let windows = std::env::var_os("SystemRoot").expect("SystemRoot");
            cmd.env("SystemRoot", &windows)
                .env("PATH", PathBuf::from(&windows).join("System32"))
                .env("USERPROFILE", root.join("account"))
                .env("TEMP", root)
                .env("TMP", root);
        }
        for (k, v) in &self.env {
            cmd.env(k, v);
        }
        cmd
    }

    /// Every file under the scratch root, by relative path, with its bytes.
    fn snapshot(&self) -> BTreeMap<String, Vec<u8>> {
        self.snapshot_inner(None)
    }

    /// [`Self::snapshot`] for a test that holds the instance lock ([`Self::store_held`]),
    /// whose file is `held`. ⟨ruling 39; PC job C5⟩ On Windows the held lock is a byte-range
    /// lock, so this process's own read of that file fails with ERROR_LOCK_VIOLATION (33).
    /// That one file, and only when its read fails that way, is recorded by its length and
    /// last-write time; every other file, and `held` whenever it can be read, by its bytes.
    fn snapshot_holding(&self, held: &Path) -> BTreeMap<String, Vec<u8>> {
        self.snapshot_inner(Some(held))
    }

    fn snapshot_inner(&self, held: Option<&Path>) -> BTreeMap<String, Vec<u8>> {
        fn locked_by_us(e: &std::io::Error) -> bool {
            // ERROR_LOCK_VIOLATION: the region is locked (here, by the lock this test holds).
            cfg!(windows) && e.raw_os_error() == Some(33)
        }
        fn walk(base: &Path, dir: &Path, held: Option<&Path>, out: &mut BTreeMap<String, Vec<u8>>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                if path.is_dir() {
                    out.insert(format!("{rel}/"), Vec::new());
                    walk(base, &path, held, out);
                } else {
                    let bytes = match std::fs::read(&path) {
                        Ok(bytes) => bytes,
                        Err(e) if held == Some(path.as_path()) && locked_by_us(&e) => {
                            let m = std::fs::metadata(&path).unwrap();
                            format!(
                                "held lock: len {} modified {:?}",
                                m.len(),
                                m.modified().unwrap()
                            )
                            .into_bytes()
                        }
                        Err(e) => panic!("read {rel}: {e}"),
                    };
                    out.insert(rel, bytes);
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(self.root(), self.root(), held, &mut out);
        out
    }

    /// The paths that differ between two snapshots (names, sizes and contents). ⟨M08 W4-RF1,
    /// U6b ruling 1⟩ No exemption: a diagnostic open of a stopped store writes no file of its
    /// family, not even an empty log or its index.
    fn changed(&self, before: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
        Self::diff(before, &self.snapshot())
    }

    /// [`Self::changed`] against [`Self::snapshot_holding`].
    fn changed_holding(&self, before: &BTreeMap<String, Vec<u8>>, held: &Path) -> Vec<String> {
        Self::diff(before, &self.snapshot_holding(held))
    }

    fn diff(before: &BTreeMap<String, Vec<u8>>, after: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
        let mut keys: BTreeSet<&String> = before.keys().collect();
        keys.extend(after.keys());
        keys.into_iter()
            .filter(|k| before.get(*k) != after.get(*k))
            .cloned()
            .collect()
    }

    /// ⟨M08 W4-RF1⟩ Every file under the state directory, by relative path, with its bytes.
    fn state_snapshot(&self) -> BTreeMap<String, Vec<u8>> {
        let state = self.paths().state_dir;
        let prefix = state
            .strip_prefix(self.root())
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        self.snapshot()
            .into_iter()
            .filter(|(k, _)| k.starts_with(&format!("{prefix}/")))
            .collect()
    }
}

/// The fake private key block and public key of a run (random bytes; not keys).
struct FakeKeys {
    private: String,
    private_lines: Vec<String>,
    public_body: String,
}

impl FakeKeys {
    fn new() -> FakeKeys {
        let mut raw = b"openssh-key-v1\0".to_vec();
        raw.extend(run_bytes(220));
        let body = base64(&raw);
        let lines: Vec<String> = body
            .as_bytes()
            .chunks(70)
            .map(|c| String::from_utf8(c.to_vec()).unwrap())
            .collect();
        let mut private = vec![format!("-----BEGIN OPENSSH {} KEY-----", "PRIVATE")];
        private.extend(lines.iter().cloned());
        private.push(format!("-----END OPENSSH {} KEY-----", "PRIVATE"));
        let mut public = b"\0\0\0\x0bssh-ed25519\0\0\0 ".to_vec();
        public.extend(run_bytes(32));
        FakeKeys {
            private: private.join("\n") + "\n",
            private_lines: lines,
            public_body: base64(&public),
        }
    }
}

/// The A33 world: canaries everywhere the bundle could read (module docs).
fn a33_world() -> World {
    let mut w = World::new();
    let ssh = w.root().join("ssh-home/.ssh");
    let alias = w.plants.add("ssh alias", canary("ALIAS"));
    let host = w.plants.add("ssh host name", canary("HOST"));
    let user = w.plants.add("ssh user name", canary("USER"));
    let path = w.plants.add("ssh identity path", canary("IDPATH"));
    let include = w.plants.add("ssh include path", canary("INCLUDE"));
    let command = w.plants.add("ssh proxy command", canary("PROXYCMD"));
    let comment = w.plants.add("ssh config comment", canary("COMMENT"));
    std::fs::write(
        ssh.join("config"),
        format!(
            "# {comment}\nInclude ~/.ssh/missing-{include}\nHost {alias}\n    HostName \
             {host}.invalid\n    User {user}\n    IdentityFile /srv/{path}/id_fixture\n    \
             ProxyCommand nc %h %p {command}\nHost fixture-weak\n    HostName \
             fixture-weak.invalid\n    StrictHostKeyChecking no\n"
        ),
    )
    .unwrap();
    let keys = FakeKeys::new();
    let key_comment = w.plants.add("public key comment", canary("KEYCOMMENT"));
    for (i, line) in keys.private_lines.iter().enumerate() {
        w.plants.add(&format!("private key line {i}"), line.clone());
    }
    w.plants.add("public key body", keys.public_body.clone());
    let key = ssh.join("id_fixture");
    std::fs::write(&key, &keys.private).unwrap();
    std::fs::write(
        ssh.join("id_fixture.pub"),
        format!("ssh-ed25519 {} {key_comment}\n", keys.public_body),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    // The configuration: valid, with free text in its free-form table.
    let paths = w.paths();
    paths.ensure().unwrap();
    let note = w.plants.add("config note", canary("CONFIGNOTE"));
    std::fs::write(
        paths.config_dir.join("config.toml"),
        format!(
            "schema_version = 1\n[session]\nmax_window = \"6h\"\n[x]\nnote = \"{note}\"\nowner = \
             \"{user}\"\n"
        ),
    )
    .unwrap();
    // A fixture session's command and output, in the log and in a stored operation's result.
    let session_command = w.plants.add(
        "session command",
        format!("ssh fixture-host -- cat /srv/{}", canary("SESSIONCMD")),
    );
    let session_output = w.plants.add(
        "session output",
        format!("{} {}", canary("SESSIONOUT"), run_hex(24)),
    );
    let log_secret = w
        .plants
        .add("log secret", format!("p4ss-{}-word", run_hex(6)));
    std::fs::write(
        paths.log_dir.join("heimdall.log"),
        format!(
            "2026-11-27T10:00:00.000001Z  INFO heimdall_runtime::service: started\n\
             2026-11-27T10:00:01.000002Z  WARN heimdall_runtime::launcher: run {session_command}\n\
             2026-11-27T10:00:02.000003Z  INFO heimdall_runtime::launcher: output {session_output}\n\
             2026-11-27T10:00:03.000004Z ERROR heimdall_app: password {log_secret}\n{}\n",
            keys.private_lines[1]
        ),
    )
    .unwrap();
    std::fs::write(
        paths.log_dir.join("heimdall.log.1"),
        "2026-11-26T09:00:00.000000Z  INFO heimdall_runtime::service: started\n",
    )
    .unwrap();
    // The store: a destination with planted names and label, an unresolved operation whose
    // result carries the session, and the page tokens' key.
    let label = w.plants.add("destination label", canary("LABEL"));
    let dest_alias = w.plants.add("destination alias", canary("DESTALIAS"));
    let env_value = w.plants.add("environment value", canary("ENVVALUE"));
    let now = Timestamp::now();
    let (store, db) = w.store(|tx| {
        tx.upsert_destination(&DestinationRecord {
            id: DestinationId::parse(&dest_alias).unwrap(),
            alias: dest_alias.clone(),
            revision: 1,
            definition: DestinationDefinition::Observed,
            label: Some(label.clone()),
            updated_at: now,
        })?;
        let (op, idem) = operation(
            7,
            now,
            serde_json::json!({
                "session": {"command": session_command, "output": session_output},
                "environment": {"FIXTURE_TOKEN": env_value},
            }),
        );
        tx.insert_operation(&op, &idem)
    });
    drop(store);
    let page_key = w.plants.add("page token key", run_hex(64));
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('page_token_hmac_key', ?1)",
        [&page_key],
    )
    .unwrap();
    drop(conn);
    // Environment values of the command itself.
    let token = w.plants.add("environment token", canary("ENVTOKEN"));
    w.env.push(("FIXTURE_SESSION_TOKEN".to_owned(), token));
    let agent = w.plants.add("agent socket path", canary("AGENTSOCK"));
    w.env.push((
        "SSH_AUTH_SOCK".to_owned(),
        w.root()
            .join(format!("{agent}.sock"))
            .to_string_lossy()
            .into_owned(),
    ));
    let git = w.plants.add("git ssh command", canary("GITSSH"));
    w.env.push((
        "GIT_SSH_COMMAND".to_owned(),
        format!("ssh -i /srv/{git}/key"),
    ));
    w
}

/// An operation in `outcome_unknown` with `result` (listed by the store's unresolved reads).
fn operation(
    n: u64,
    at: Timestamp,
    result: serde_json::Value,
) -> (OperationRecord, IdempotencyRecord) {
    let mut b = [0u8; 16];
    b[8..].copy_from_slice(&n.to_be_bytes());
    let key = IdempotencyKey {
        caller: CallerContext {
            principal: PrincipalRef::UnixUser { uid: 501 },
            role: ClientRole::Owner,
            remote_client: None,
        },
        kind: OperationKind::Ensure,
        request_id: RequestId::parse(&format!("req-{n}")).unwrap(),
    };
    let hash = RequestHash([n as u8; 32]);
    let op = OperationRecord {
        id: OperationId::from_random_bytes(b),
        kind: OperationKind::Ensure,
        environment: heimdall_contract::ids::EnvironmentId::from_random_bytes([7; 16]),
        key: key.clone(),
        request_hash: hash,
        effect_class: EffectClass::Local,
        state: OperationState::OutcomeUnknown,
        code: None,
        effect_status: EffectStatus::Unknown,
        result: Some(result),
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

// --- reading what the command printed --------------------------------------------------------

/// The bundle bytes between the preview's marker lines (`None` without them).
fn bundle_of(preview: &str) -> Option<&str> {
    let start = preview.find(PREVIEW_BEGIN)? + PREVIEW_BEGIN.len();
    let end = preview.rfind(PREVIEW_END)?;
    preview.get(start..end)
}

/// The one JSON envelope on standard output.
fn envelope(out: &Output) -> serde_json::Value {
    let text = String::from_utf8(out.stdout.clone()).expect("UTF-8");
    serde_json::from_str(text.trim()).expect("one JSON envelope")
}

/// The bundle a `--json --preview` run carried in its envelope.
fn json_preview(out: &Output) -> String {
    let env = envelope(out);
    assert_eq!(env["code"], "OK", "the preview did not succeed");
    let preview = env["data"]["preview"].as_str().expect("the preview");
    bundle_of(preview).expect("the markers").to_owned()
}

/// The bundle's files, by name, as JSON, cut out strictly by their lengths.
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
        let body = after.get(..len).expect("the section's bytes");
        out.insert(name, serde_json::from_str(body).expect("each file is JSON"));
        rest = &after[len..];
    }
    out
}

/// Every string in a JSON value, keys included, with its path.
fn strings<'a>(v: &'a serde_json::Value, path: &str, out: &mut Vec<(String, &'a str)>) {
    match v {
        serde_json::Value::String(s) => out.push((path.to_owned(), s)),
        serde_json::Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                strings(item, &format!("{path}[{i}]"), out);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, item) in map {
                let p = format!("{path}.{k}");
                out.push((format!("{p} (key)"), k));
                strings(item, &p, out);
            }
        }
        _ => {}
    }
}

/// `^[A-Za-z][A-Za-z0-9]*([_.:-][A-Za-z0-9]+)*$`, at most 64 bytes.
fn is_code(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 64 || !b[0].is_ascii_alphabetic() {
        return false;
    }
    let mut sep = false;
    for &c in b {
        if c.is_ascii_alphanumeric() {
            sep = false;
        } else if b"_.:-".contains(&c) && !sep {
            sep = true;
        } else {
            return false;
        }
    }
    !sep
}

/// `^(user|host|alias|label|path|fp|comment|id)-[1-9][0-9]*$`.
fn is_pseudonym(s: &str) -> bool {
    s.split_once('-').is_some_and(|(kind, n)| {
        [
            "user", "host", "alias", "label", "path", "fp", "comment", "id",
        ]
        .contains(&kind)
            && !n.starts_with('0')
            && !n.is_empty()
            && n.bytes().all(|b| b.is_ascii_digit())
    })
}

/// A version, lowercase hex (a digest) or an RFC 3339 UTC second.
fn is_safe(s: &str) -> bool {
    let b = s.as_bytes();
    let version = !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_digit()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b".+-".contains(c));
    let hex =
        (7..=64).contains(&b.len()) && b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    let time = b.len() == 20
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        });
    version || hex || time
}

/// The test's own, weaker checks on an included identifier.
fn independently_clean(value: &str) -> bool {
    let longest_run = value
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/'))
        .map(str::len)
        .max()
        .unwrap_or(0);
    !value.chars().any(char::is_control)
        && !value.contains("----")
        && longest_run < 40
        && !has_canary_marker(value)
}

/// Every string of the bundle is a code, a safe value or a pseudonym; with inclusion, an
/// identifier that passes the test's own checks. Reports a path and a digest only.
fn check_shapes(bundle: &str, included: bool) {
    for (name, value) in files(bundle) {
        let mut found = Vec::new();
        strings(&value, &name, &mut found);
        for (path, s) in found {
            let ok = is_pseudonym(s)
                || is_safe(s)
                || is_code(s)
                || (included && !path.ends_with("(key)") && independently_clean(s));
            assert!(
                ok,
                "{path}: a string that is not a code, a safe value or a pseudonym (sha256 {})",
                digest(s)
            );
        }
    }
}

/// Every output of a run: standard output and standard error.
fn outputs(out: &Output) -> String {
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    text
}

fn no_runtime_was_started(w: &World) {
    let starts = w.paths().state_dir.join("test-service-starts");
    assert!(!starts.exists(), "a runtime was started");
}

// --- the tests --------------------------------------------------------------------------------

/// m08-plan §7.3, A33's support-bundle rows (module docs).
#[test]
fn a33_support_bundle_journey() {
    let w = a33_world();
    let before = w.snapshot();
    // The default preview (human), and with identifier inclusion (machine).
    let human = w.heimdall(&["--non-interactive", "support", "bundle", "--preview"]);
    assert_eq!(human.status.code(), Some(0), "the human preview failed");
    let human_text = String::from_utf8(human.stdout.clone()).unwrap();
    let default = bundle_of(&human_text)
        .expect("the preview's markers")
        .to_owned();
    let included_run = w.heimdall(&[
        "--json",
        "--non-interactive",
        "support",
        "bundle",
        "--preview",
        "--include-identifiers",
    ]);
    assert_eq!(included_run.status.code(), Some(0));
    let included = json_preview(&included_run);
    for (out, where_) in [
        (&human, "the default run"),
        (&included_run, "the inclusion run"),
    ] {
        let text = outputs(out);
        w.plants.assert_absent_from(&text, where_, 12);
        assert!(
            !text.contains("SQLite format 3"),
            "database bytes in {where_}"
        );
        assert!(
            !text.contains(&format!("BEGIN OPENSSH {}", "PRIVATE")),
            "key armor in {where_}"
        );
    }
    check_shapes(&default, false);
    check_shapes(&included, true);
    // What the bundle holds.
    let doc = files(&default);
    assert_eq!(doc["store.json"]["readable"], true);
    assert_eq!(doc["store.json"]["integrity"], "ok");
    let rows: BTreeMap<String, u64> = doc["store.json"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["table"].as_str().unwrap().to_owned(),
                r["count"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(rows["destinations"], 1);
    assert_eq!(rows["operations"], 1);
    let ops = doc["operations.json"]["operations"].as_array().unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0]["kind"], "ensure");
    assert_eq!(ops[0]["state"], "outcome_unknown");
    assert!(
        ops[0]["withheld"]
            .as_array()
            .is_some_and(|w| w.iter().any(|f| f == "fields.result")),
        "the operation's result was not withheld"
    );
    let findings = doc["doctor.json"]["findings"].as_array().unwrap();
    assert!(!findings.is_empty(), "the doctor's findings are missing");
    assert!(
        findings
            .iter()
            .all(|f| f["code"].as_str().is_some_and(is_code)),
        "a finding without a code"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["code"] == "executable_directive_present"),
        "the static pass did not run"
    );
    let log = &doc["log.json"];
    assert_eq!(log["records"], 6);
    assert_eq!(log["lines_withheld"], 6);
    let settings = doc["config.json"]["settings"].as_array().unwrap();
    assert!(
        settings
            .iter()
            .any(|s| s["key"] == "config.file" && s["value"] == "ok")
    );
    assert!(
        settings
            .iter()
            .any(|s| s["key"] == "session.max_window" && s["value"] == 6 * 3_600_000)
    );
    assert_eq!(files(&included)["manifest.json"]["identifiers"], "included");
    no_runtime_was_started(&w);
    assert_eq!(
        w.changed(&before),
        Vec::<String>::new(),
        "a preview wrote something"
    );
    // Without a terminal, `--out` is refused after the preview and writes nothing.
    let out = w.root().join("bundle.txt");
    let inverse = w.root().join("bundle.txt.inverse-map.json");
    let refused = w.heimdall(&[
        "--json",
        "--non-interactive",
        "support",
        "bundle",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(refused.status.code(), Some(3));
    assert_eq!(envelope(&refused)["code"], "INTERACTION_REQUIRED");
    assert!(!out.exists() && !inverse.exists());
    #[cfg(unix)]
    pty::confirmed_write(&w, &out, &inverse);
    no_runtime_was_started(&w);
}

/// m08-plan U6b: a store that will not open contributes its integrity code and nothing from
/// inside, and the rest of the bundle is still built. A damaged database in its generation,
/// and a pointer that names no generation.
#[test]
fn bundle_works_with_a_corrupt_store() {
    for damage in ["database", "pointer"] {
        let w = World::new();
        let (store, db) = w.store(|_| Ok(()));
        drop(store);
        match damage {
            "database" => {
                for suffix in ["-wal", "-shm"] {
                    let mut p = db.as_os_str().to_owned();
                    p.push(suffix);
                    let _ = std::fs::remove_file(PathBuf::from(p));
                }
                std::fs::write(&db, format!("not a database {}", run_hex(64))).unwrap();
            }
            _ => std::fs::write(
                w.paths().state_dir.join("CURRENT"),
                format!("no-such-generation-{}\n", run_hex(8)),
            )
            .unwrap(),
        }
        let out = w.heimdall(&[
            "--json",
            "--non-interactive",
            "support",
            "bundle",
            "--preview",
        ]);
        assert_eq!(out.status.code(), Some(0), "{damage}: the bundle failed");
        let bundle = json_preview(&out);
        check_shapes(&bundle, false);
        let doc = files(&bundle);
        let store = &doc["store.json"];
        assert_eq!(store["readable"], false, "{damage}");
        let integrity = store["integrity"].as_str().unwrap();
        assert!(
            ["corrupt", "layout_unreadable"].contains(&integrity),
            "{damage}: integrity {integrity}"
        );
        assert!(store.get("rows").is_none() && store.get("schema_version").is_none());
        assert_eq!(doc["operations.json"]["available"], false);
        assert!(doc["build.json"]["version"].is_string());
        assert!(doc["platform.json"]["os"].is_string());
        assert!(doc["doctor.json"]["findings"].is_array());
        no_runtime_was_started(&w);
    }
}

/// ADR-0014 §5.1 "Opt-in" and "The preview is the bundle": no run writes a bundle without the
/// command and its confirmation. `--preview` (human and machine), `--out` under
/// `--non-interactive`, `--out` with a standard input that is not a terminal, and `--out` on
/// an existing name write nothing (the existing file is unchanged), and no runtime starts.
/// (No other crate or command builds one: `heimdall`'s unit test
/// `no_other_command_or_process_builds_a_bundle`.)
#[test]
fn bundle_writes_nothing_without_the_command() {
    let w = World::new();
    let (store, _db) = w.store(|_| Ok(()));
    drop(store);
    let out = w.root().join("bundle.txt");
    let out_arg = out.to_str().unwrap().to_owned();
    let before = w.snapshot();
    for (args, exit) in [
        (
            vec!["--non-interactive", "support", "bundle", "--preview"],
            0,
        ),
        (
            vec![
                "--json",
                "--non-interactive",
                "support",
                "bundle",
                "--preview",
            ],
            0,
        ),
        (
            vec!["--non-interactive", "support", "bundle", "--out", &out_arg],
            3,
        ),
        // No `--non-interactive`, but standard input is not a terminal.
        (vec!["--json", "support", "bundle", "--out", &out_arg], 3),
        (
            vec![
                "--json",
                "support",
                "bundle",
                "--out",
                &out_arg,
                "--include-identifiers",
            ],
            3,
        ),
    ] {
        let run = w.heimdall(&args);
        assert_eq!(run.status.code(), Some(exit), "{args:?}");
        assert_eq!(
            w.changed(&before),
            Vec::<String>::new(),
            "{args:?} wrote something"
        );
    }
    // An existing name is never replaced, and nothing is read or written first.
    let held = format!("held {}", run_hex(16));
    std::fs::write(&out, &held).unwrap();
    let before = w.snapshot();
    let run = w.heimdall(&[
        "--json",
        "--non-interactive",
        "support",
        "bundle",
        "--out",
        &out_arg,
    ]);
    assert_eq!(run.status.code(), Some(2));
    assert_eq!(envelope(&run)["code"], "USAGE_ERROR");
    assert_eq!(w.changed(&before), Vec::<String>::new());
    assert!(
        std::fs::read_to_string(&out).unwrap() == held,
        "an existing file was replaced"
    );
    no_runtime_was_started(&w);
}

/// m08-plan U6b, from U6a's review: the bundle reads the store through SQLite, as a family. The
/// destinations written here are only in the write-ahead log (this process's connection, as a
/// running runtime's, keeps the log), and the main database file alone does not hold them;
/// the bundle's count does.
#[test]
fn bundle_counts_see_state_that_is_only_in_the_write_ahead_log() {
    let w = World::new();
    let (store, db) = w.store(|_| Ok(()));
    let now = Timestamp::now();
    store
        .transaction(|tx| {
            for i in 0..7 {
                tx.upsert_destination(&DestinationRecord {
                    id: DestinationId::parse(&format!("wal-only-{i}")).unwrap(),
                    alias: format!("wal-only-{i}"),
                    revision: 1,
                    definition: DestinationDefinition::Observed,
                    label: None,
                    updated_at: now,
                })?;
            }
            Ok(())
        })
        .unwrap();
    let mut wal = db.as_os_str().to_owned();
    wal.push("-wal");
    let wal = PathBuf::from(wal);
    assert!(
        std::fs::metadata(&wal).is_ok_and(|m| m.len() > 0),
        "the write-ahead log is empty"
    );
    // The main file alone (a scratch copy without its log, outside any home) does not hold
    // them.
    let alone = w.root().join("alone");
    std::fs::create_dir_all(&alone).unwrap();
    let main_only = alone.join("main-file-only.db");
    std::fs::copy(&db, &main_only).unwrap();
    let copy = Store::open_read_only(&main_only, Arc::new(NoFaults)).unwrap();
    let in_main = copy.transaction(|tx| tx.table_counts()).unwrap();
    assert_eq!(in_main.destinations, 0, "the state is not only in the log");
    drop(copy);
    let main_before = std::fs::read(&db).unwrap();
    let out = w.heimdall(&[
        "--json",
        "--non-interactive",
        "support",
        "bundle",
        "--preview",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let doc = files(&json_preview(&out));
    assert_eq!(doc["store.json"]["readable"], true);
    let destinations = doc["store.json"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["table"] == "destinations")
        .and_then(|r| r["count"].as_u64());
    assert_eq!(destinations, Some(7), "the log's state was not counted");
    assert!(
        std::fs::read(&db).unwrap() == main_before,
        "the database changed"
    );
    drop(store);
    no_runtime_was_started(&w);
}

/// m08-w3-units §2b, "M07's page-token key": the bundle excludes the `meta` entry
/// `page_token_hmac_key`. The key has no writer on this base, so it is planted by name, and
/// so is a value in every other `meta` class `META_RECOVERY` lists (exact keys, and prefixes
/// with a suffix); the installation's environment ID and the restore epoch keep their typed
/// values (the store's reads key on the one and its open checks the other), and the ID is
/// checked too. None reaches any output of a preview, with or without identifier inclusion,
/// and the store was read.
#[test]
fn the_page_token_key_never_reaches_the_bundle() {
    let mut w = World::new();
    let (store, db) = w.store(|_| Ok(()));
    drop(store);
    let page_key = w.plants.add("page_token_hmac_key", run_hex(64));
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('page_token_hmac_key', ?1)",
        [&page_key],
    )
    .unwrap();
    // The installation's environment ID keys the store's reads and the store refuses a
    // malformed restore epoch at open, so both keep their typed values; the ID is planted as it
    // is (it must not be exported either).
    let environment: String = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'self_environment_id'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    w.plants.add("meta self_environment_id", environment);
    let mut planted = 1;
    for (key, _) in heimdall_store::ext_m03::META_RECOVERY {
        if ["self_environment_id", "restore_epoch"].contains(key) {
            continue;
        }
        let value = w.plants.add(&format!("meta {key}"), canary("META"));
        let row = if key.ends_with(':') {
            format!("{key}{}", run_hex(8))
        } else {
            (*key).to_owned()
        };
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
            [&row, &value],
        )
        .unwrap();
        planted += 1;
    }
    drop(conn);
    assert!(planted > 20, "too few meta classes were planted");
    for args in [
        vec!["--non-interactive", "support", "bundle", "--preview"],
        vec![
            "--json",
            "--non-interactive",
            "support",
            "bundle",
            "--preview",
            "--include-identifiers",
        ],
    ] {
        let out = w.heimdall(&args);
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        w.plants.assert_absent_from(&outputs(&out), "a preview", 12);
        let text = String::from_utf8(out.stdout.clone()).unwrap();
        let bundle = if args.contains(&"--json") {
            json_preview(&out)
        } else {
            bundle_of(&text).unwrap().to_owned()
        };
        let store = &files(&bundle)["store.json"];
        assert_eq!(
            store["readable"], true,
            "the store was not read (integrity {})",
            store["integrity"]
        );
    }
    no_runtime_was_started(&w);
}

/// The confirmed write on a pseudo-terminal (Unix): the command's standard input is the
/// terminal (its output streams are pipes, so the preview's bytes arrive unchanged).
#[cfg(unix)]
mod pty {
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::path::Path;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

    use super::{World, bundle_of, check_shapes};

    /// A pseudo-terminal: the master, and the slave's descriptor (the child's stdin).
    fn open() -> (OwnedFd, OwnedFd) {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let slave = rustix::fs::open(
            std::ffi::OsStr::new(name.to_str().unwrap()),
            rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        (master, slave)
    }

    /// Read `stream` on a thread into a shared buffer.
    fn drain(
        mut stream: impl std::io::Read + Send + 'static,
    ) -> std::sync::Arc<std::sync::Mutex<Vec<u8>>> {
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = std::sync::Arc::clone(&buf);
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = stream.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&chunk[..n]);
            }
        });
        buf
    }

    /// ⟨M08 W4-RF1, W4U-01⟩ `support bundle --out <out>` with the terminal as standard input
    /// and standard output a pipe whose reader is gone, so the preview cannot be written.
    /// Answers `yes` if asked; returns whether the owner was asked.
    pub(super) fn failed_preview(w: &World, out: &Path) -> bool {
        let (master, slave) = open();
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let mut cmd = w.command(&["support", "bundle", "--out", out.to_str().unwrap()]);
        cmd.stdin(Stdio::from(slave))
            .stdout(Stdio::from(writer))
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        drop(cmd);
        let stderr = drain(child.stderr.take().unwrap());
        let _echo = drain(std::fs::File::from(master.try_clone().unwrap()));
        let mut master = Some(std::fs::File::from(master));
        let mut asked = false;
        let started = Instant::now();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                let _ = status;
                break;
            }
            if !asked
                && String::from_utf8_lossy(&stderr.lock().unwrap())
                    .contains("Type 'yes' to confirm")
            {
                asked = true;
                if let Some(mut m) = master.take() {
                    let _ = m.write_all(b"yes\n");
                }
            }
            if started.elapsed() > Duration::from_secs(120) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the command did not end");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        asked
    }

    /// ⟨M08 W4-RF1b⟩ `heimdall <args>` with the terminal as standard input: once the owner is
    /// asked, `check` runs; then the answer is `no`, and the command must end with exit 3.
    /// Returns what `check` returned.
    pub(super) fn at_prompt(w: &World, args: &[&str], check: impl FnOnce() -> bool) -> bool {
        let (master, slave) = open();
        let mut cmd = w.command(args);
        cmd.stdin(Stdio::from(slave))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        drop(cmd);
        let _stdout = drain(child.stdout.take().unwrap());
        let stderr = drain(child.stderr.take().unwrap());
        let _echo = drain(std::fs::File::from(master.try_clone().unwrap()));
        let started = Instant::now();
        while !String::from_utf8_lossy(&stderr.lock().unwrap()).contains("Type 'yes' to confirm") {
            assert!(
                child.try_wait().unwrap().is_none(),
                "{args:?} ended before asking"
            );
            assert!(
                started.elapsed() < Duration::from_secs(120),
                "{args:?} did not ask"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let checked = check();
        std::fs::File::from(master).write_all(b"no\n").unwrap();
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() > Duration::from_secs(120) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{args:?} did not end after the answer");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(status.code(), Some(3), "{args:?} answered no");
        checked
    }

    pub(super) fn confirmed_write(w: &World, out: &Path, inverse: &Path) {
        let (master, slave) = open();
        let mut cmd = w.command(&["support", "bundle", "--out", out.to_str().unwrap()]);
        cmd.stdin(Stdio::from(slave))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        // The slave's descriptor was moved into the child's stdin; drop ours.
        drop(cmd);
        let stdout = drain(child.stdout.take().unwrap());
        let stderr = drain(child.stderr.take().unwrap());
        // The master's echo of the answer, drained so the terminal never fills.
        let echo = drain(std::fs::File::from(master.try_clone().unwrap()));
        let started = Instant::now();
        loop {
            let asked =
                String::from_utf8_lossy(&stderr.lock().unwrap()).contains("Type 'yes' to confirm");
            if asked {
                break;
            }
            assert!(
                child.try_wait().unwrap().is_none(),
                "the command ended before asking"
            );
            assert!(
                started.elapsed() < Duration::from_secs(120),
                "the command did not ask"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        // Nothing exists while the owner is asked.
        assert!(
            !out.exists() && !inverse.exists(),
            "written before the confirmation"
        );
        std::fs::File::from(master).write_all(b"yes\n").unwrap();
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() > Duration::from_secs(120) {
                let _ = child.kill();
                panic!("the confirmed write did not end");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        std::thread::sleep(Duration::from_millis(100));
        assert!(status.success(), "the confirmed write failed");
        let shown = String::from_utf8(stdout.lock().unwrap().clone()).unwrap();
        let written = std::fs::read_to_string(out).unwrap();
        assert!(
            bundle_of(&shown) == Some(written.as_str()),
            "the written bytes are not the previewed bytes"
        );
        check_shapes(&written, false);
        let text = format!(
            "{shown}{}{}",
            String::from_utf8_lossy(&stderr.lock().unwrap()),
            String::from_utf8_lossy(&echo.lock().unwrap())
        );
        w.plants.assert_absent_from(&text, "the confirmed run", 12);
        w.plants
            .assert_absent_from(&written, "the written bundle", 12);
        let map: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(inverse).unwrap()).unwrap();
        w.plants
            .assert_absent_from(&map.to_string(), "the inverse map", 12);
        let entries = map["entries"].as_array().unwrap();
        assert!(!entries.is_empty(), "nothing was pseudonymized");
        for entry in entries {
            let value = entry["value"].as_str().unwrap();
            assert!(
                !written.contains(&format!("\"{value}\"")),
                "an inverse-map value is in the bundle"
            );
        }
        use std::os::unix::fs::PermissionsExt as _;
        for path in [out, inverse] {
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "not owner-only");
        }
        let _ = std::io::stdout().flush();
    }
}

// --- ⟨M08 W4-RF1⟩ U6b's rulings and review findings ---------------------------------------------

/// The contract suite's JSON Schema validator (`tests/contracts/jsonschema_lite.rs`).
#[allow(dead_code, clippy::all)]
#[path = "../contracts/jsonschema_lite.rs"]
mod jsonschema_lite;

/// ⟨M08 W4-RF1, U6b ruling 1 (W4U-05)⟩ A diagnostic open writes nothing into a stopped home.
/// Over a store a runtime left at a clean stop (no write-ahead log, no index), `heimdall
/// doctor` and `support bundle --preview` (whose doctor pass opens the store the same way)
/// each leave the state directory byte-identical: the same names, sizes and contents.
#[test]
fn doctor_and_the_bundle_preview_write_nothing_into_a_stopped_home() {
    let w = World::new();
    let (store, _db) = w.store(|_| Ok(()));
    drop(store);
    let before = w.state_snapshot();
    assert!(
        before
            .keys()
            .all(|k| !k.ends_with("-wal") && !k.ends_with("-shm")),
        "the fixture's stop left a log: {:?}",
        before.keys().collect::<Vec<_>>()
    );
    for args in [
        vec!["--json", "--non-interactive", "doctor"],
        vec!["--non-interactive", "doctor"],
        vec![
            "--json",
            "--non-interactive",
            "support",
            "bundle",
            "--preview",
        ],
        vec!["--non-interactive", "support", "bundle", "--preview"],
    ] {
        let run = w.heimdall(&args);
        assert!(run.status.code().is_some(), "{args:?} did not end");
        let after = w.state_snapshot();
        let mut changed: Vec<&String> = before
            .keys()
            .chain(after.keys())
            .filter(|k| before.get(*k) != after.get(*k))
            .collect();
        changed.dedup();
        assert!(
            changed.is_empty(),
            "{args:?} changed the stopped home's state directory: {changed:?}"
        );
    }
    no_runtime_was_started(&w);
}

/// ⟨W-RC1, the orchestrator's ruling 9⟩ "Writes nothing" holds when a process that is not a
/// runtime holds the instance lock over a stopped home (another `doctor` or bundle read, or a
/// child that inherited the lock's descriptor; here this test process). The reads see the lock
/// taken, and with no log and index they read the store quiescent: `doctor` and
/// `support bundle --preview` leave the home byte-identical, removals included. (Before the
/// fix, the normal read-only open created `state.db-wal` and `state.db-shm`.)
#[test]
fn a_foreign_lock_holder_does_not_make_doctor_or_the_preview_write() {
    let w = World::new();
    // The lock the store was made under, kept (`store_held`): taking it again could fail
    // while a sibling test's child shares the released one (W4-RF4b item 9).
    let (store, _db, lock) = w.store_held(|_| Ok(()));
    drop(store);
    // ⟨ruling 39⟩ On Windows this process cannot read the lock file it holds (a byte-range
    // lock): that one file is compared by its length and last-write time.
    let held = w.paths().state_dir.join("service.lock");
    let before = w.snapshot_holding(&held);
    let runs: [(Vec<&str>, Option<i32>); 4] = [
        (
            vec!["--non-interactive", "support", "bundle", "--preview"],
            Some(0),
        ),
        (
            vec![
                "--json",
                "--non-interactive",
                "support",
                "bundle",
                "--preview",
            ],
            Some(0),
        ),
        (vec!["--json", "--non-interactive", "doctor"], None),
        (vec!["--non-interactive", "doctor"], None),
    ];
    for (args, exit) in runs {
        let run = w.heimdall(&args);
        assert!(run.status.code().is_some(), "{args:?} did not end");
        if let Some(exit) = exit {
            assert_eq!(run.status.code(), Some(exit), "{args:?}");
        }
        assert_eq!(
            w.changed_holding(&before, &held),
            Vec::<String>::new(),
            "{args:?} wrote into the stopped home while another process held its lock"
        );
    }
    drop(lock);
    no_runtime_was_started(&w);
}

/// ⟨M08 W4-RF1, U6b ruling 3⟩ `support bundle --json`'s data validates against its declared
/// schema (`schemas/public-api/declared/support-bundle.schema.json`), for a preview.
#[test]
fn the_bundles_json_data_validates_against_its_declared_schema() {
    let w = World::new();
    let (store, _db) = w.store(|_| Ok(()));
    drop(store);
    let path =
        heimdall_testkit::repo::repo_path("schemas/public-api/declared/support-bundle.schema.json");
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&path).expect("the declared support-bundle schema"),
    )
    .unwrap();
    for args in [
        vec![
            "--json",
            "--non-interactive",
            "support",
            "bundle",
            "--preview",
        ],
        vec![
            "--json",
            "--non-interactive",
            "support",
            "bundle",
            "--preview",
            "--include-identifiers",
        ],
    ] {
        let run = w.heimdall(&args);
        assert_eq!(run.status.code(), Some(0), "{args:?}");
        let env = envelope(&run);
        if let Err(errors) = jsonschema_lite::validate(&schema, &env["data"]) {
            panic!("{args:?}: {errors:?}");
        }
    }
}

/// ⟨M08 W4-RF1, W4U-11⟩ A write refused without a terminal says what happened: under
/// `--json` no preview is shown, and the refusal does not say one was; without `--json` the
/// preview is on standard output, and the refusal says so.
#[test]
fn the_non_interactive_refusal_says_whether_the_bundle_was_shown() {
    let w = World::new();
    let (store, _db) = w.store(|_| Ok(()));
    drop(store);
    let out = w.root().join("bundle.txt");
    let json = w.heimdall(&[
        "--json",
        "--non-interactive",
        "support",
        "bundle",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(json.status.code(), Some(3));
    let env = envelope(&json);
    assert_eq!(env["code"], "INTERACTION_REQUIRED");
    let message = env["data"]["error"]["message"].as_str().unwrap();
    assert!(
        !String::from_utf8_lossy(&json.stderr).contains(PREVIEW_BEGIN.trim_end()),
        "a preview was shown under --json"
    );
    assert!(
        !message.contains("bundle was shown") && message.contains("nothing was shown"),
        "the refusal says the bundle was shown: {message}"
    );
    let human = w.heimdall(&[
        "--non-interactive",
        "support",
        "bundle",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(human.status.code(), Some(3));
    let text = outputs(&human);
    assert!(
        bundle_of(&text).is_some(),
        "the human refusal shows the preview"
    );
    assert!(!out.exists());
}

/// ⟨M08 W4-RF1, W4U-01⟩ The owner confirms only a bundle they were shown: when the preview
/// cannot be written whole (here standard output is a pipe nobody reads), the command refuses
/// before the owner is asked, and nothing is written, although the owner is at a terminal.
#[cfg(unix)]
#[test]
fn a_failed_preview_refuses_before_the_owner_is_asked() {
    let w = World::new();
    let (store, _db) = w.store(|_| Ok(()));
    drop(store);
    let out = w.root().join("bundle.txt");
    let inverse = w.root().join("bundle.txt.inverse-map.json");
    let asked = pty::failed_preview(&w, &out);
    assert!(!asked, "the owner was asked after a failed preview");
    assert!(
        !out.exists() && !inverse.exists(),
        "a bundle was written after a failed preview"
    );
    no_runtime_was_started(&w);
}

/// ⟨M08 W4-RF1, W4U-06; ADR-0014 §5.1⟩ The bundle's doctor pass never contacts a runtime. A
/// registered issuer CA is what makes `heimdall doctor` ask a running runtime for the issuer's
/// status; here a stand-in runtime is advertised (an `instance.json` naming this process, with
/// owner-only sockets at the endpoint paths that count every connection), and the preview
/// makes no connection to it. The bundle records the issuer's row as not collected, because
/// the runtime was not contacted.
#[cfg(unix)]
#[test]
fn the_bundles_doctor_pass_contacts_no_runtime() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let w = World::new();
    let (store, _db) = w.store(|tx| {
        tx.insert_issuer(&heimdall_store::ext_m03::IssuerRecord {
            ca_fingerprint: heimdall_contract::ids::CaFingerprint::parse(&format!(
                "SHA256:{}",
                "C".repeat(43)
            ))
            .unwrap(),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIfixtureca".to_owned(),
            state: heimdall_contract::issuer::CaState::Active,
            store_kind: heimdall_contract::issuer::StoreKind::LinuxSecretService,
            backup_sha256: "ab".repeat(32),
            backup_created_at: Timestamp::now(),
            restored_without_log: false,
            created_at: Timestamp::now(),
            retired_at: None,
        })
    });
    // ⟨M07 S2-07⟩ The stand-in advertises the home's environment ID, as a runtime does, so a
    // client would trust it and the absence of contact is the bundle's own.
    let environment = store
        .transaction(|tx| tx.self_environment())
        .unwrap()
        .map(|e| e.to_string());
    drop(store);
    let runtime_dir = w.paths().runtime_dir;
    let endpoints = heimdall_ipc::EndpointPaths::for_runtime(&runtime_dir, "");
    let stop = Arc::new(AtomicBool::new(false));
    let contacts = Arc::new(AtomicUsize::new(0));
    let mut listeners = Vec::new();
    for kind in [
        heimdall_ipc::EndpointKind::Control,
        heimdall_ipc::EndpointKind::Signing,
    ] {
        let path = endpoints.path(kind).to_path_buf();
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (stop, contacts) = (Arc::clone(&stop), Arc::clone(&contacts));
        listeners.push(std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((conn, _)) => {
                        contacts.fetch_add(1, Ordering::SeqCst);
                        drop(conn);
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        }));
    }
    let pid = std::process::id();
    heimdall_runtime::instance::InstanceInfo {
        pid,
        started_at: heimdall_runtime::platform::process_start_time(pid).unwrap(),
        version: "fixture".to_owned(),
        control_endpoint: endpoints
            .path(heimdall_ipc::EndpointKind::Control)
            .to_string_lossy()
            .into_owned(),
        signing_endpoint: endpoints
            .path(heimdall_ipc::EndpointKind::Signing)
            .to_string_lossy()
            .into_owned(),
        environment_id: environment,
    }
    .write(&runtime_dir)
    .unwrap();
    let run = w.heimdall(&[
        "--json",
        "--non-interactive",
        "support",
        "bundle",
        "--preview",
    ]);
    stop.store(true, Ordering::SeqCst);
    for l in listeners {
        l.join().unwrap();
    }
    assert_eq!(run.status.code(), Some(0), "the preview failed");
    let contacted = contacts.load(Ordering::SeqCst);
    let bundle = json_preview(&run);
    let rows = files(&bundle)["capabilities.json"].to_string();
    assert!(
        contacted == 0
            && rows.contains("\"issuer_status\"")
            && rows.contains("runtime_not_contacted"),
        "the doctor pass made {contacted} connections to the advertised runtime, or the issuer \
         row is not recorded as not collected: {rows}"
    );
}

/// ⟨M08 W4-RF1b, W4-RF1 question 4⟩ Neither `heimdall doctor` nor `heimdall support bundle` holds
/// the instance lock across its prompt. In a stopped home (the lock file a runtime's start left,
/// and no runtime holding it), each reads the store holding the lock (W4U-07); while it waits for
/// the owner (the doctor's `--allow-config-commands` question, the bundle's write confirmation),
/// this process can take the lock, so a runtime could start. Each is answered no: nothing runs
/// and nothing is written.
#[cfg(unix)]
#[test]
fn neither_doctor_nor_the_bundle_holds_the_instance_lock_at_its_prompt() {
    let w = World::new();
    let (store, _db) = w.store(|_| Ok(()));
    drop(store);
    std::fs::write(
        w.root().join("ssh-home/.ssh/config"),
        "Host lab\n    HostName 127.0.0.1\n    Port 9\n",
    )
    .unwrap();
    let state_dir = w.paths().state_dir;
    assert!(
        state_dir.join("service.lock").exists(),
        "the fixture left no lock file, so no read would take the lock"
    );
    let out = w.root().join("bundle.txt");
    let inverse = w.root().join("bundle.txt.inverse-map.json");
    for args in [
        &[
            "doctor",
            "--allow-config-commands",
            "--active-probe",
            "evaluate",
            "--alias",
            "lab",
        ][..],
        &["support", "bundle", "--out", out.to_str().unwrap()],
    ] {
        let free = pty::at_prompt(&w, args, || {
            heimdall_runtime::InstanceLock::try_acquire(&state_dir).is_ok()
        });
        assert!(
            free,
            "{args:?} held the instance lock while it waited for the owner"
        );
    }
    assert!(
        !out.exists() && !inverse.exists(),
        "a bundle was written after a no"
    );
    no_runtime_was_started(&w);
}

/// ⟨M08 W4-RF3b, item 7⟩ An effectful command that starts the runtime on demand while a
/// diagnostic read holds the instance lock (this process holds it, standing in for a running
/// `heimdall doctor` or `heimdall support bundle` reading the stopped store) reports the lock's
/// refusal as soon as the runtime it spawned exits on it: `SERVICE_UNAVAILABLE` (exit 5),
/// effect `none`, the lock's text and `retry_after` (1000 ms). Before, the client waited the
/// start's 30 s and said "the runtime did not become ready in time". No runtime serves.
#[test]
fn an_on_demand_start_refused_by_the_instance_lock_says_so_at_once() {
    let w = World::new();
    // ⟨M08 W4-RF4b, item 9⟩ The lock the store was made under, held on without a gap
    // ([`World::store_held`]).
    let (store, _db, held) = w.store_held(|_| Ok(()));
    drop(store);
    let paths = w.paths();
    let started = Instant::now();
    let out = w.heimdall(&["--json", "access", "pause", "pol"]);
    let waited = started.elapsed();
    drop(held);
    let env = envelope(&out);
    assert_eq!(out.status.code(), Some(5), "{}", env["data"]["error"]);
    assert_eq!(env["code"], "SERVICE_UNAVAILABLE");
    let error = &env["data"]["error"];
    assert_eq!(error["effect_status"], "none");
    let message = error["message"].as_str().unwrap();
    assert!(
        message.contains("holds the instance lock briefly while it reads the state"),
        "not the lock's refusal (waited {waited:?}): {message}"
    );
    assert_eq!(env["next"]["action"], "retry_after", "{}", env["next"]);
    assert_eq!(env["next"]["retry_after_ms"], 1000, "{}", env["next"]);
    assert!(
        waited < Duration::from_secs(30),
        "the client waited the start's timeout: {waited:?}"
    );
    assert!(
        heimdall_runtime::instance::InstanceInfo::read_valid(&paths.runtime_dir)
            .unwrap()
            .is_none(),
        "a runtime serves"
    );
}
