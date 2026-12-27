//! End-to-end tests for the `cfc` binary, against a fake daemon.
//!
//! The interesting parts of prompts, live and log (subscribe, answer,
//! stream loss, exit codes) only happen across a real socket. This stands
//! up a minimal Firewall service on a UDS and drives the actual binary
//! against it, so what is tested is what a user runs.

use cfc_proto::v1 as pb;
use cfc_proto::v1::firewall_server::{Firewall, FirewallServer};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UnixListener;
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tonic::{Request, Response, Status};

#[derive(Debug, Clone)]
struct Verdict {
    prompt_id: String,
    action: i32,
    duration: i32,
    scope: Option<pb::RuleScope>,
    keep_quiet: bool,
    inbound_from: pb::InboundFrom,
}

impl From<pb::VerdictRequest> for Verdict {
    fn from(req: pb::VerdictRequest) -> Self {
        Verdict {
            inbound_from: req.inbound_from(),
            prompt_id: req.prompt_id,
            action: req.action,
            duration: req.duration,
            scope: req.persist_scope,
            keep_quiet: req.keep_quiet,
        }
    }
}

/// How the daemon refuses a regular user: `standing` in cfc-daemon's ipc/mod.rs.
const READ_ONLY: &str = "read-only access: cfc changes nothing unless root runs it. \
    Firewall changes are accepted only from the installed Colony Firewall app and tray, or \
    from root (sudo cfc ...).";

/// How the daemon refuses an answer to a prompt it no longer lists for the
/// caller, after another UI answered it first: `submit_verdict` in ipc/mod.rs.
const NOT_DELIVERED: &str = cfc_proto::PROMPT_NOT_DELIVERED_DENIAL;

#[derive(Default)]
struct FakeDaemon {
    verdicts: Arc<Mutex<Vec<Verdict>>>,
    /// Rules the daemon already holds, served by `ListRules`.
    existing: Arc<Mutex<Vec<pb::RuleInfo>>>,
    /// Every mutation in the order it arrived. `import` correctness is entirely
    /// about that order, so recording it is the test.
    calls: Arc<Mutex<Vec<Call>>>,
    /// Answer SubmitVerdict with "applied, but the rule was not saved" - the
    /// state a full or read-only /var/lib produces.
    rule_persist_fails: bool,
    /// Answer SubmitVerdict with accepted=false, as when another UI answered
    /// the prompt first.
    verdict_too_late: bool,
    /// Fail SubmitVerdict with this code and message, for one prompt id or
    /// for every prompt (None).
    verdict_error: Option<(Option<&'static str>, tonic::Code, &'static str)>,
    /// Prompts sent per subscription, ids 42, 43, ...; 0 means one.
    prompts: u32,
    /// Send prompt 42 as the daemon replays one raised before the client
    /// subscribed: its deadline is 10 s short of a full prompt timeout.
    first_prompt_replayed: bool,
    /// Take this long to answer SubmitVerdict and DeleteRule, as with a slow
    /// disk or a busy kernel.
    write_delay: Duration,
    /// Mark every prompt as binding a persisted Allow to the image's digest.
    binds_to_hash: bool,
    /// Mark every prompt as raised by a program the daemon cannot name.
    cannot_block_program: bool,
    /// Rule names whose upsert should fail, so a mid-file import failure can be
    /// tested. Without this the fake daemon has no failure mode at all and the
    /// central atomicity claim goes unexercised.
    upsert_fails_for: Arc<Mutex<Vec<String>>>,
    /// Rule ids whose delete should fail.
    delete_fails_for: Vec<String>,
    /// Sent right after the first prompt: updates about it, or its end.
    after_first_prompt: Vec<pb::PromptEvent>,
    /// The options of every prompt subscription.
    subscriptions: Arc<Mutex<Vec<pb::SubscribeRequest>>>,
    /// Report one prompt per program and a 10 min quiet period. False: a
    /// daemon from before them, which has no blocked list either.
    groups_prompts: bool,
    /// Served by `ListBlockedPrograms`.
    blocked: Vec<pb::BlockedProgram>,
    decisions: Arc<Mutex<Vec<pb::DecideBlockedProgramRequest>>>,
    /// Refuse `DecideBlockedProgram` with this code and message.
    decision_error: Option<(tonic::Code, &'static str)>,
    /// Set when a prompt subscriber goes away.
    unsubscribed: Arc<std::sync::atomic::AtomicBool>,
    /// Comes back with every change of a rule.
    note: &'static str,
    /// What the prompts are about when another machine connects: the peer, and
    /// what else the daemon says of it.
    incoming: Option<pb::ConnectionInfo>,
    /// `StatusResponse.inbound`; `None` is a daemon from before 0.12.
    inbound: Option<pb::InboundStatus>,
    /// Served by `ListInbound`; `None` is a daemon from before 0.12.
    listening: Option<pb::ListInboundResponse>,
    /// Every `SetInbound`.
    switches: Arc<Mutex<Vec<pb::SetInboundRequest>>>,
    /// What `SetInbound` refuses for until all of it is accepted.
    losses: Vec<pb::InboundLoss>,
    /// What the kernel does after a `SetInbound`, when that is not what was
    /// asked for.
    after_switch: Option<pb::InboundState>,
    /// Fail `SetInbound` with this code and message.
    switch_error: Option<(tonic::Code, &'static str)>,
}

/// One mutation seen by the fake daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    Upsert(String),
    Delete(String),
}

#[tonic::async_trait]
impl Firewall for FakeDaemon {
    type StreamPromptsStream = ReceiverStream<Result<pb::PromptEvent, Status>>;
    type StreamConnectionsStream = ReceiverStream<Result<pb::ConnectionEvent, Status>>;

    async fn stream_prompts(
        &self,
        req: Request<pb::SubscribeRequest>,
    ) -> Result<Response<Self::StreamPromptsStream>, Status> {
        self.subscriptions.lock().unwrap().push(req.into_inner());
        let mut after_first = self.after_first_prompt.clone();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let unsubscribed = self.unsubscribed.clone();
        let prompts = self.prompts.max(1);
        let first_prompt_replayed = self.first_prompt_replayed;
        let binds_to_hash = self.binds_to_hash;
        let cannot_block_program = self.cannot_block_program;
        let incoming = self.incoming.clone();
        tokio::spawn(async move {
            for id in 42..42 + prompts {
                let now = chrono::Utc::now().timestamp_millis();
                let outgoing = || pb::ConnectionInfo {
                    dst_host_verified: false,
                    id: "c1".into(),
                    timestamp_unix_ms: chrono::Utc::now().timestamp_millis(),
                    protocol: pb::Protocol::Tcp as i32,
                    direction: pb::Direction::Outbound as i32,
                    src_ip: "192.0.2.10".into(),
                    src_port: 5555,
                    dst_ip: "93.184.216.34".into(),
                    dst_port: 443,
                    dst_host: "example.com".into(),
                    ..Default::default()
                };
                let ev = pb::PromptEvent {
                    prompt_id: id.to_string(),
                    connection: Some(incoming.clone().unwrap_or_else(outgoing)),
                    process: Some(pb::ProcessInfo {
                        pid: 4242,
                        ppid: 1,
                        uid: Some(1000),
                        gid: Some(1000),
                        exe: "/usr/bin/curl".into(),
                        cmdline: vec!["curl".into(), "https://example.com".into()],
                        cwd: "/home/u".into(),
                        sha256: "9f2c1a3b4d5e6f70".into(),
                        package: "curl 8.21.0-1".into(),
                        provenance: pb::Provenance::Verified as i32,
                        ..Default::default()
                    }),
                    // Far enough out that a slow CI box cannot expire it. A
                    // replayed prompt was raised 10 s ago, with the 15 s
                    // timeout `get_status` reports.
                    deadline_unix_ms: if first_prompt_replayed && id == 42 {
                        now - 10_000 + 15_000
                    } else {
                        now + 60_000
                    },
                    binds_to_hash,
                    cannot_block_program,
                    undecided_rule_id: String::new(),
                    ..Default::default()
                };
                let _ = tx.send(Ok(ev)).await;
                for ev in after_first.drain(..) {
                    let _ = tx.send(Ok(ev)).await;
                }
            }
            // Hold the stream open; the CLI is expected to leave on its own
            // once --count is satisfied.
            tokio::select! {
                _ = tx.closed() => unsubscribed.store(true, std::sync::atomic::Ordering::SeqCst),
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn submit_verdict(
        &self,
        req: Request<pb::VerdictRequest>,
    ) -> Result<Response<pb::VerdictResponse>, Status> {
        let req = req.into_inner();
        let wanted_rule =
            req.persist_scope.is_some() || req.inbound_from() != pb::InboundFrom::Unspecified;
        if let Some((only, code, message)) = self.verdict_error {
            if only.is_none_or(|id| id == req.prompt_id) {
                self.verdicts.lock().unwrap().push(Verdict::from(req));
                return Err(Status::new(code, message));
            }
        }
        self.verdicts.lock().unwrap().push(Verdict::from(req));
        tokio::time::sleep(self.write_delay).await;
        // A real daemon reports the rule separately from the verdict, and can
        // apply one without saving the other.
        let persisted = wanted_rule && !self.rule_persist_fails;
        Ok(Response::new(pb::VerdictResponse {
            accepted: !self.verdict_too_late,
            persisted_rule_id: if persisted {
                "11111111-1111-4111-8111-111111111111".to_string()
            } else {
                String::new()
            },
            persist_error: if wanted_rule && self.rule_persist_fails {
                "storage: disk full".to_string()
            } else {
                String::new()
            },
            persist_note: String::new(),
        }))
    }

    async fn get_status(
        &self,
        _req: Request<pb::StatusRequest>,
    ) -> Result<Response<pb::StatusResponse>, Status> {
        Ok(Response::new(pb::StatusResponse {
            version: "test".into(),
            uptime_seconds: 5,
            rules_count: 0,
            prompts_pending: 1,
            connections_seen: 0,
            connections_allowed: 0,
            connections_denied: 0,
            paused: false,
            resume_at_unix_ms: 0,
            timeout_action: pb::Action::Deny as i32,
            no_ui_action: pb::Action::Deny as i32,
            prompt_timeout_secs: 15,
            skipped_rules: 2,
            enforcing: false,
            enforcement: "pinned".to_string(),
            quiet_seconds: if self.groups_prompts { 600 } else { 0 },
            blocked_programs: self.blocked.len() as u64,
            groups_prompts: self.groups_prompts,
            inbound: self.inbound.clone(),
        }))
    }

    async fn list_rules(
        &self,
        _req: Request<pb::ListRulesRequest>,
    ) -> Result<Response<pb::ListRulesResponse>, Status> {
        Ok(Response::new(pb::ListRulesResponse {
            rules: self.existing.lock().unwrap().clone(),
        }))
    }

    async fn upsert_rule(
        &self,
        req: Request<pb::UpsertRuleRequest>,
    ) -> Result<Response<pb::UpsertRuleResponse>, Status> {
        let r = req
            .into_inner()
            .rule
            .ok_or_else(|| Status::invalid_argument("rule required"))?;
        if self.upsert_fails_for.lock().unwrap().contains(&r.name) {
            return Err(Status::invalid_argument(format!(
                "rule `{}` refused by this test daemon",
                r.name
            )));
        }
        // A real daemon parses the id and stores the canonical form, so an
        // uppercase or braced spelling comes back lowercase-hyphenated. Echoing
        // it verbatim is what let the import bug hide.
        let id = if r.id.is_empty() {
            format!("minted-{}", self.calls.lock().unwrap().len())
        } else {
            r.id.to_ascii_lowercase()
        };
        self.calls.lock().unwrap().push(Call::Upsert(id.clone()));
        Ok(Response::new(pb::UpsertRuleResponse {
            id,
            note: self.note.into(),
        }))
    }

    async fn apply_rules(
        &self,
        req: Request<pb::ApplyRulesRequest>,
    ) -> Result<Response<pb::ApplyRulesResponse>, Status> {
        let req = req.into_inner();
        for rule in &req.rules {
            if self.upsert_fails_for.lock().unwrap().contains(&rule.name) {
                return Err(Status::invalid_argument(format!(
                    "rule `{}` refused by this test daemon",
                    rule.name
                )));
            }
        }
        let mut ids = Vec::new();
        for rule in req.rules {
            ids.push(
                self.upsert_rule(Request::new(pb::UpsertRuleRequest { rule: Some(rule) }))
                    .await?
                    .into_inner()
                    .id,
            );
        }
        let mut removed = 0;
        if req.replace {
            let old = self.existing.lock().unwrap().clone();
            for rule in old.into_iter().filter(|rule| !ids.contains(&rule.id)) {
                self.delete_rule(Request::new(pb::DeleteRuleRequest { id: rule.id }))
                    .await?;
                removed += 1;
            }
        }
        Ok(Response::new(pb::ApplyRulesResponse {
            ids,
            removed,
            note: self.note.into(),
        }))
    }

    async fn delete_rule(
        &self,
        req: Request<pb::DeleteRuleRequest>,
    ) -> Result<Response<pb::DeleteRuleResponse>, Status> {
        tokio::time::sleep(self.write_delay).await;
        let id = req.into_inner().id;
        if self.delete_fails_for.contains(&id) {
            return Err(Status::internal("storage: disk full"));
        }
        self.calls.lock().unwrap().push(Call::Delete(id));
        Ok(Response::new(pb::DeleteRuleResponse {
            deleted: true,
            note: self.note.into(),
        }))
    }

    /// Sends one event and then closes the stream, which is what a daemon
    /// restart looks like to a subscriber.
    async fn stream_connections(
        &self,
        _req: Request<pb::SubscribeRequest>,
    ) -> Result<Response<Self::StreamConnectionsStream>, Status> {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            let _ = tx
                .send(Ok(pb::ConnectionEvent {
                    connection: Some(pb::ConnectionInfo {
                        dst_host_verified: false,
                        id: "c1".into(),
                        timestamp_unix_ms: chrono::Utc::now().timestamp_millis(),
                        protocol: pb::Protocol::Tcp as i32,
                        direction: pb::Direction::Outbound as i32,
                        src_ip: "192.0.2.10".into(),
                        src_port: 5555,
                        dst_ip: "93.184.216.34".into(),
                        dst_port: 443,
                        dst_host: "example.com".into(),
                        ..Default::default()
                    }),
                    process: Some(pb::ProcessInfo {
                        pid: 4242,
                        ppid: 1,
                        uid: Some(1000),
                        gid: Some(1000),
                        exe: "/usr/bin/curl".into(),
                        cmdline: vec![],
                        cwd: String::new(),
                        sha256: String::new(),
                        package: String::new(),
                        provenance: pb::Provenance::Unspecified as i32,
                        ..Default::default()
                    }),
                    verdict: pb::Action::Deny as i32,
                    rule_id: "r-7".into(),
                }))
                .await;
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn set_paused(
        &self,
        _req: Request<pb::SetPausedRequest>,
    ) -> Result<Response<pb::SetPausedResponse>, Status> {
        Err(Status::unimplemented("not used by this test"))
    }

    async fn list_events(
        &self,
        _req: Request<pb::ListEventsRequest>,
    ) -> Result<Response<pb::ListEventsResponse>, Status> {
        let events = vec![
            pb::Event {
                ts_unix_ms: chrono::Utc::now().timestamp_millis(),
                proto: "tcp".into(),
                src_ip: "192.0.2.10".into(),
                src_port: 5555,
                dst_ip: "93.184.216.34".into(),
                dst_port: 443,
                dst_host: "example.com".into(),
                exe: "/usr/bin/curl".into(),
                pid: 4242,
                uid: Some(1000),
                action: pb::Action::Deny as i32,
                source: "rule".into(),
                rule_id: "r-7".into(),
                ..Default::default()
            },
            pb::Event {
                // As the daemon writes it about a flood.
                ts_unix_ms: chrono::Utc::now().timestamp_millis(),
                dst_host: "1234 packets accepted without being recorded".into(),
                action: pb::Action::Allow as i32,
                source: "rule".into(),
                direction: pb::Direction::Inbound as i32,
                ..Default::default()
            },
        ];
        Ok(Response::new(pb::ListEventsResponse { events }))
    }

    async fn list_blocked_programs(
        &self,
        _req: Request<pb::ListBlockedProgramsRequest>,
    ) -> Result<Response<pb::ListBlockedProgramsResponse>, Status> {
        if !self.groups_prompts {
            return Err(Status::unimplemented(""));
        }
        Ok(Response::new(pb::ListBlockedProgramsResponse {
            programs: self.blocked.clone(),
        }))
    }

    async fn decide_blocked_program(
        &self,
        req: Request<pb::DecideBlockedProgramRequest>,
    ) -> Result<Response<pb::DecideBlockedProgramResponse>, Status> {
        self.decisions.lock().unwrap().push(req.into_inner());
        if let Some((code, message)) = self.decision_error {
            return Err(Status::new(code, message));
        }
        Ok(Response::new(pb::DecideBlockedProgramResponse {
            rule_id: "11111111-1111-4111-8111-111111111111".into(),
            note: "bound to the binary's sha256".into(),
        }))
    }

    async fn list_inbound(
        &self,
        _: Request<pb::ListInboundRequest>,
    ) -> Result<Response<pb::ListInboundResponse>, Status> {
        let list = self.listening.clone();
        list.map(Response::new)
            .ok_or_else(|| Status::unimplemented(""))
    }

    /// As the daemon does: nothing is changed while a loss is not accepted.
    async fn set_inbound(
        &self,
        req: Request<pb::SetInboundRequest>,
    ) -> Result<Response<pb::SetInboundResponse>, Status> {
        if self.listening.is_none() {
            return Err(Status::unimplemented(""));
        }
        let req = req.into_inner();
        self.switches.lock().unwrap().push(req.clone());
        if let Some((code, message)) = self.switch_error {
            return Err(Status::new(code, message));
        }
        let mut inbound = self.inbound.clone().unwrap_or_default();
        let mut losses = self.losses.clone();
        losses.retain(|loss| req.on && !req.accept_loss.contains(&loss.id));
        let mut rule_ids = Vec::new();
        if losses.is_empty() {
            inbound.on_at_boot = req.on;
            inbound.state = if req.on {
                pb::InboundState::On as i32
            } else {
                pb::InboundState::Off as i32
            };
            rule_ids = req.keep.iter().map(|k| k.listener_id.clone()).collect();
            if let Some(state) = self.after_switch {
                inbound.state = state as i32;
            }
        }
        Ok(Response::new(pb::SetInboundResponse {
            inbound: Some(inbound),
            rule_ids,
            losses,
        }))
    }
}

/// A socket path short enough for `sun_path` (108 bytes), unlike a path
/// under a deeply nested target dir.
fn socket_path(tag: &str) -> std::path::PathBuf {
    let unique = format!(
        "cfc-test-{tag}-{}-{}.sock",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    );
    std::env::temp_dir().join(unique)
}

fn run_cli(args: &[&str], timeout: Duration) -> std::process::Output {
    run_cli_with_stdin(args, None, timeout)
}

/// `cfc rules list | head -1` left a core dump: the release build aborts at a
/// panic.
#[test]
fn a_reader_that_goes_away_is_no_error() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_cfc"))
        .args(["completions", "bash"])
        .stdout(writer)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(141), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
}

/// Runs the real binary, optionally feeding it keystrokes.
///
/// Piped stdin is not a terminal, so the CLI takes its documented
/// line-mode path: one answer per line, confirmed with Enter.
fn run_cli_with_stdin(
    args: &[&str],
    stdin_text: Option<&str>,
    timeout: Duration,
) -> std::process::Output {
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_cfc"))
        .args(args)
        .stdin(if stdin_text.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawning cfc");

    if let Some(text) = stdin_text {
        use std::io::Write;
        let mut pipe = child.stdin.take().expect("stdin pipe");
        pipe.write_all(text.as_bytes()).expect("writing stdin");
        // Dropping the pipe is EOF, which the CLI reads as "the user
        // left". Every byte written above is already queued for the
        // reader, so the answers are consumed before that lands.
    }

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().expect("polling cfc") {
            Some(_) => break,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                panic!("cfc {args:?} did not exit within {timeout:?}");
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    child.wait_with_output().expect("collecting cfc output")
}

async fn serve(path: std::path::PathBuf, fake: FakeDaemon) -> tokio::task::JoinHandle<()> {
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("binding the test socket");
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(FirewallServer::new(fake))
            .serve_with_incoming(UnixListenerStream::new(listener))
            .await;
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_deny_answers_one_prompt_and_exits() {
    let path = socket_path("prompts");
    let verdicts = Arc::new(Mutex::new(Vec::new()));
    let server = serve(
        path.clone(),
        FakeDaemon {
            verdicts: verdicts.clone(),
            ..Default::default()
        },
    )
    .await;

    let sock = path.to_string_lossy().into_owned();
    let out = tokio::task::spawn_blocking(move || {
        run_cli(
            &[
                "--socket",
                &sock,
                "prompts",
                "--auto-deny",
                "--count",
                "1",
                "--json",
            ],
            Duration::from_secs(20),
        )
    })
    .await
    .unwrap();

    server.abort();
    let _ = std::fs::remove_file(&path);

    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "cfc prompts failed: {:?}\n{stderr}",
        out.status
    );

    // The verdict actually reached the daemon...
    let got = verdicts.lock().unwrap().clone();
    assert_eq!(got.len(), 1, "expected exactly one verdict, got {got:?}");
    assert_eq!(got[0].prompt_id, "42");
    assert_eq!(got[0].action, pb::Action::Deny as i32);
    // ...as a one-shot answer: an unattended run must not write rules.
    assert_eq!(got[0].duration, pb::Duration::Once as i32);
    assert!(got[0].scope.is_none(), "auto mode must not persist a scope");

    // ...and the NDJSON line describes it.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find(|l| l.contains("\"verdict\""))
        .unwrap_or_else(|| panic!("no verdict line in output:\n{stdout}"));
    let v: serde_json::Value = serde_json::from_str(line).expect("NDJSON line parses");
    assert_eq!(v["prompt_id"], "42");
    assert_eq!(v["verdict"], "deny");
    assert_eq!(v["accepted"], true);
    assert_eq!(v["exe"], "/usr/bin/curl");
    assert_eq!(v["uid"], 1000);
    assert_eq!(v["dst_host"], "example.com");
    assert_eq!(v["package"], "curl 8.21.0-1");
    assert_eq!(v["provenance"], "verified");
}

/// Runs `cfc prompts` with `args` against `fake`, feeding it `keys`.
async fn run_prompts(
    tag: &str,
    fake: FakeDaemon,
    args: &'static [&'static str],
    keys: Option<&'static str>,
) -> (Vec<Verdict>, std::process::Output) {
    let path = socket_path(tag);
    let verdicts = fake.verdicts.clone();
    let server = serve(path.clone(), fake).await;

    let sock = path.to_string_lossy().into_owned();
    let out = tokio::task::spawn_blocking(move || {
        let mut argv = vec!["--socket", &sock, "prompts"];
        argv.extend_from_slice(args);
        run_cli_with_stdin(&argv, keys, Duration::from_secs(20))
    })
    .await
    .unwrap();

    server.abort();
    let _ = std::fs::remove_file(&path);
    let got = verdicts.lock().unwrap().clone();
    (got, out)
}

/// Drives the interactive decision tree over piped stdin (line mode).
async fn answer_interactively(tag: &str, keys: &'static str) -> (Vec<Verdict>, String) {
    let (got, out) = run_prompts(tag, FakeDaemon::default(), &["--count", "1"], Some(keys)).await;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "cfc prompts failed: {:?}\n{}\n{stdout}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    (got, stdout)
}

// Prompts go to every UI and the daemon takes the first answer. The CLI used
// to report a late one as "expired (daemon applied deny)" while the GUI's
// allow had been applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_lost_the_race_says_nothing_was_applied() {
    let fake = FakeDaemon {
        verdict_too_late: true,
        ..Default::default()
    };
    let (got, out) = run_prompts("late", fake, &["--count", "1"], Some("d\n1\n")).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(stdout.contains("already resolved"), "{stdout}");
    assert!(!stdout.contains("daemon applied"), "{stdout}");
}

// The daemon refuses a regular user's answers. `cfc prompts` used to exit 1
// at the first one; it now says why and keeps watching.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_answer_leaves_the_session_watching() {
    let fake = FakeDaemon {
        verdict_error: Some((None, tonic::Code::PermissionDenied, READ_ONLY)),
        prompts: 2,
        ..Default::default()
    };
    let (got, out) = run_prompts("denied", fake, &["--count", "2"], Some("a\n1\na\n1\n")).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("read-only access"), "{stdout}");
    assert!(stdout.contains("watching only"), "{stdout}");
    // The second prompt is shown, not asked.
    assert!(stdout.contains("prompt 43"), "{stdout}");
    assert_eq!(got.len(), 1, "{got:?}");

    // --auto-* has nothing to fall back to, so it still fails.
    let fake = FakeDaemon {
        verdict_error: Some((None, tonic::Code::PermissionDenied, READ_ONLY)),
        ..Default::default()
    };
    let (_, out) = run_prompts("denied-auto", fake, &["--auto-deny", "--count", "1"], None).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("read-only access"));
}

// When another UI answers first, the daemon refuses a late answer from an
// official non-root client as "not delivered to you". That refusal is about
// one prompt and must not stop the session from answering the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prompt_answered_elsewhere_does_not_stop_the_next_answer() {
    let fake = FakeDaemon {
        verdict_error: Some((Some("42"), tonic::Code::PermissionDenied, NOT_DELIVERED)),
        prompts: 2,
        ..Default::default()
    };
    let (got, out) = run_prompts("lost", fake, &["--count", "2"], Some("a\n1\nd\n1\n")).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert!(stdout.contains("already resolved"), "{stdout}");
    assert!(!stdout.contains("watching only"), "{stdout}");
    assert!(stderr.contains(NOT_DELIVERED), "{stderr}");
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[1].prompt_id, "43");
    assert_eq!(got[1].action, pb::Action::Deny as i32);

    let fake = FakeDaemon {
        verdict_error: Some((Some("42"), tonic::Code::PermissionDenied, NOT_DELIVERED)),
        prompts: 2,
        ..Default::default()
    };
    let (got, out) = run_prompts(
        "lost-auto",
        fake,
        &["--auto-deny", "--count", "2", "--json"],
        None,
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(got.len(), 2, "{got:?}");
    let accepted: Vec<_> = stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v.get("verdict").is_some())
        .map(|v| (v["prompt_id"].clone(), v["accepted"].clone()))
        .collect();
    assert_eq!(
        accepted,
        [
            (serde_json::json!("42"), serde_json::json!(false)),
            (serde_json::json!("43"), serde_json::json!(true)),
        ],
        "{stdout}"
    );
}

// The daemon sends a new subscriber the prompts still pending. `--auto-allow`
// answered those too, though a user may still be reading them in the app,
// and each one used up --count before the install's own prompts arrived.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_modes_leave_prompts_raised_before_they_started_alone() {
    let fake = FakeDaemon {
        prompts: 2,
        first_prompt_replayed: true,
        ..Default::default()
    };
    let (got, out) = run_prompts("replayed", fake, &["--auto-allow", "--count", "1"], None).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].prompt_id, "43");
    assert_eq!(got[0].action, pb::Action::Allow as i32);
    assert!(
        stdout.contains("left alone: prompt 42 was raised before this command started"),
        "{stdout}"
    );
}

// A program's connections all join its open prompt. Leaving that prompt alone
// because it is older than the command would leave the connections the
// command is there for unanswered as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_modes_answer_an_older_prompt_once_a_new_connection_joins_it() {
    let now = chrono::Utc::now().timestamp_millis();
    let fake = FakeDaemon {
        first_prompt_replayed: true,
        after_first_prompt: vec![pb::PromptEvent {
            prompt_id: "42".into(),
            state: pb::PromptState::Updated as i32,
            revision: 2,
            // Raised before the command, joined after it started.
            deadline_unix_ms: now + 5_000,
            waiting_connections: 2,
            last_joined_unix_ms: now + 60_000,
            ..Default::default()
        }],
        groups_prompts: true,
        ..Default::default()
    };
    let subscriptions = fake.subscriptions.clone();
    let (got, out) = run_prompts("joined", fake, &["--auto-allow", "--count", "1"], None).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("left alone: prompt 42"), "{stdout}");
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].prompt_id, "42");
    assert_eq!(got[0].action, pb::Action::Allow as i32);
    // Quiet periods must not hold back what an unattended run is there for.
    assert_eq!(
        subscriptions.lock().unwrap()[0],
        pb::SubscribeRequest {
            updates: true,
            unattended: true,
            inbound: false,
        }
    );
}

// The daemon may take 10 s to store a rule, and stores it whether or not the
// client still waits. `cfc prompts` gave up after 5 s and reported a failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_that_takes_the_daemon_six_seconds_is_not_reported_as_a_failure() {
    let fake = FakeDaemon {
        write_delay: Duration::from_secs(6),
        ..Default::default()
    };
    let (got, out) = run_prompts("slow", fake, &["--count", "1"], Some("a\n3\n2\n")).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].scope.is_some(), "{got:?}");
    assert!(stdout.contains("allow -> 42"), "{stdout}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("answer failed"), "{stderr}");
}

// It closes the port of the rule in the kernel first, and nft gets 5 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_that_takes_the_daemon_six_seconds_is_not_reported_as_a_failure() {
    let args = &["rules", "remove", "33333333-3333-4333-8333-333333333333"];
    let fake = FakeDaemon {
        write_delay: Duration::from_secs(6),
        ..Default::default()
    };
    let (out, _) = run_against("slow-removal", fake, args).await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctrl_c_ends_the_session_while_the_daemon_stores_a_rule() {
    let path = socket_path("interrupt");
    let fake = FakeDaemon {
        write_delay: Duration::from_secs(60),
        ..Default::default()
    };
    let verdicts = fake.verdicts.clone();
    let server = serve(path.clone(), fake).await;
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_cfc"))
        .args(["--socket", path.to_str().unwrap(), "prompts", "--auto-deny"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawning cfc");
    let deadline = Instant::now() + Duration::from_secs(20);
    while verdicts.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline, "no answer was sent");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let pid = i32::try_from(child.id().unwrap()).unwrap();
    // SAFETY: a signal to our own child, which has not been waited for.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGINT) }, 0);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    server.abort();
    let _ = std::fs::remove_file(&path);
    assert!(status.expect("still waiting").unwrap().success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_for_now_is_one_key_and_writes_no_rule() {
    let grouped = |groups_prompts| FakeDaemon {
        groups_prompts,
        ..Default::default()
    };
    let fake = grouped(true);
    let subscriptions = fake.subscriptions.clone();
    let (got, out) = run_prompts("for-now", fake, &["--count", "1"], Some("b\n")).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("[b]lock for now (10m)"), "{stdout}");
    assert!(
        stdout.contains("no new prompt about it for 10m"),
        "{stdout}"
    );
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].keep_quiet);
    assert_eq!(got[0].action, pb::Action::Deny as i32);
    assert_eq!(got[0].duration, pb::Duration::Once as i32);
    assert!(got[0].scope.is_none(), "{got:?}");
    // A person answers here.
    assert!(!subscriptions.lock().unwrap()[0].unattended);

    // The daemon keeps quiet about this destination only, and lists nothing.
    let fake = FakeDaemon {
        cannot_block_program: true,
        ..grouped(true)
    };
    let (_, out) = run_prompts("for-now-unknown", fake, &["--count", "1"], Some("b\n")).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("no new prompt about this destination for 10m"),
        "{stdout}"
    );
    assert!(!stdout.contains("cfc blocked"), "{stdout}");

    // An older daemon would take it for a deny of one connection.
    let (got, out) = run_prompts(
        "for-now-old",
        grouped(false),
        &["--count", "1"],
        Some("b\ns\n"),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(got.is_empty(), "{got:?}");
    assert!(!stdout.contains("block for now"), "{stdout}");
    assert!(stdout.contains("skipped"), "{stdout}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_marks_updates_and_ends_so_they_are_not_taken_for_prompts() {
    let about_the_first = |state, waiting_connections| pb::PromptEvent {
        prompt_id: "42".into(),
        state: state as i32,
        waiting_connections,
        ..Default::default()
    };
    let fake = FakeDaemon {
        prompts: 2,
        after_first_prompt: vec![
            about_the_first(pb::PromptState::Updated, 9),
            about_the_first(pb::PromptState::Resolved, 0),
        ],
        groups_prompts: true,
        ..Default::default()
    };
    let (_, out) = run_prompts("changes", fake, &["--json", "--count", "2"], None).await;
    assert!(out.status.success());
    let lines: Vec<serde_json::Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).expect("NDJSON"))
        .collect();
    let seen: Vec<_> = lines
        .iter()
        .map(|v| (v["event"].as_str(), v["prompt_id"].as_str().unwrap()))
        .collect();
    assert_eq!(
        seen,
        [
            (None, "42"),
            (Some("updated"), "42"),
            (Some("resolved"), "42"),
            (None, "43"),
        ]
    );
    assert_eq!(lines[1]["waiting_connections"], 9);
}

fn blocked_program(id: &str, exe: &str) -> pb::BlockedProgram {
    pb::BlockedProgram {
        id: id.into(),
        process: Some(pb::ProcessInfo {
            pid: 4242,
            uid: Some(1000),
            exe: exe.into(),
            ..Default::default()
        }),
        direction: pb::Direction::Outbound as i32,
        refused: 12,
        first_unix_ms: 1_700_000_000_000,
        last_unix_ms: 1_700_000_060_000,
        targets: vec![pb::PromptTarget {
            ip: "93.184.216.34".into(),
            port: 443,
            protocol: pb::Protocol::Tcp as i32,
            ..Default::default()
        }],
        reason: pb::BlockedReason::Unanswered as i32,
        ..Default::default()
    }
}

fn with_blocked() -> FakeDaemon {
    FakeDaemon {
        groups_prompts: true,
        blocked: vec![
            blocked_program("1f0a5c7e-1111-4000-8000-000000000001", "/usr/bin/curl"),
            blocked_program("1f0a9999-2222-4000-8000-000000000002", "/opt/tool\nx"),
        ],
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_lists_programs_in_both_modes() {
    let (out, _) = run_against("blocked-json", with_blocked(), &["blocked", "--json"]).await;
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 2);
    assert_eq!(v[0]["exe"], "/usr/bin/curl");
    assert_eq!(v[0]["reason"], "unanswered");
    assert_eq!(v[0]["refused"], 12);
    assert_eq!(v[0]["targets"][0]["ip"], "93.184.216.34");

    let (out, _) = run_against("blocked", with_blocked(), &["blocked"]).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("1f0a5c7e"), "{stdout}");
    assert!(stdout.contains("not answered"), "{stdout}");
    assert!(stdout.contains("tcp 93.184.216.34:443"), "{stdout}");
    // A path is chosen by whoever named the file.
    assert!(stdout.contains("/opt/tool\\nx"), "{stdout}");

    let empty = FakeDaemon {
        groups_prompts: true,
        ..Default::default()
    };
    let (out, _) = run_against("blocked-none", empty, &["blocked"]).await;
    assert!(String::from_utf8_lossy(&out.stdout).contains("(no blocked programs)"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deciding_a_blocked_program_sends_the_whole_id_and_the_lifetime() {
    let fake = with_blocked();
    let decisions = fake.decisions.clone();
    let (out, _) = run_against(
        "blocked-allow",
        fake,
        &["blocked", "allow", "1f0a5", "--for", "1h"],
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("allowed /usr/bin/curl (rule 1111"),
        "{stdout}"
    );
    assert!(
        stdout.contains("note: bound to the binary's sha256"),
        "{stdout}"
    );
    assert_eq!(
        *decisions.lock().unwrap(),
        [pb::DecideBlockedProgramRequest {
            id: "1f0a5c7e-1111-4000-8000-000000000001".into(),
            action: pb::Action::Allow as i32,
            duration: pb::Duration::Seconds as i32,
            duration_seconds: 3600,
            ..Default::default()
        }]
    );

    let fake = with_blocked();
    let decisions = fake.decisions.clone();
    let (out, _) = run_against(
        "blocked-block",
        fake,
        &["blocked", "block", "1f0a9", "--json"],
    )
    .await;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["action"], "deny");
    assert_eq!(v["rule_id"], "11111111-1111-4111-8111-111111111111");
    let sent = decisions.lock().unwrap()[0].clone();
    assert_eq!(sent.action, pb::Action::Deny as i32);
    assert_eq!(sent.duration, pb::Duration::Always as i32);
    assert_eq!(sent.duration_seconds, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blocked_program_that_cannot_be_decided_says_why() {
    // An id that names two programs decides neither.
    let fake = with_blocked();
    let decisions = fake.decisions.clone();
    let (out, _) = run_against("blocked-two", fake, &["blocked", "allow", "1f0a"]).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(decisions.lock().unwrap().is_empty());

    let (out, _) = run_against("blocked-404", with_blocked(), &["blocked", "block", "ff"]).await;
    assert_eq!(out.status.code(), Some(3));

    const CHANGED: &str = "the program's file has changed since it was refused";
    let fake = FakeDaemon {
        decision_error: Some((tonic::Code::FailedPrecondition, CHANGED)),
        ..with_blocked()
    };
    let (out, _) = run_against("blocked-changed", fake, &["blocked", "allow", "1f0a5"]).await;
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stderr.trim(), format!("cfc: {CHANGED}"));

    // A daemon that still runs from before the upgrade.
    let (out, _) = run_against("blocked-old", FakeDaemon::default(), &["blocked"]).await;
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("systemctl restart colony-firewalld"),
        "{stderr}"
    );
}

// An answer lost to a daemon restart used to count toward --count, so
// `--auto-deny --count 1` exited 0 with nothing answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undelivered_auto_answer_does_not_count() {
    let fake = FakeDaemon {
        verdict_error: Some((Some("42"), tonic::Code::Unavailable, "restarting")),
        prompts: 2,
        ..Default::default()
    };
    let (got, out) = run_prompts(
        "undelivered",
        fake,
        &["--auto-deny", "--count", "1", "--json"],
        None,
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert!(stderr.contains("answer not delivered"), "{stderr}");
    assert_eq!(got.len(), 2, "{got:?}");
    let records: Vec<serde_json::Value> = stdout
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    assert!(
        records
            .iter()
            .any(|v| v["event"] == "not_delivered" && v["prompt_id"] == "42"),
        "{stdout}"
    );
    assert!(
        records
            .iter()
            .any(|v| v["prompt_id"] == "43" && v["accepted"] == true),
        "{stdout}"
    );

    // An error the daemon itself returned still ends an unattended run.
    let fake = FakeDaemon {
        verdict_error: Some((None, tonic::Code::Internal, "boom")),
        ..Default::default()
    };
    let (_, out) = run_prompts("failed-auto", fake, &["--auto-deny", "--count", "1"], None).await;
    assert_eq!(out.status.code(), Some(1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answering_once_persists_no_rule() {
    // allow -> once
    let (got, stdout) = answer_interactively("once", "a\n1\n").await;

    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].action, pb::Action::Allow as i32);
    assert_eq!(got[0].duration, pb::Duration::Once as i32);
    // "Once" must send no scope: the daemon rejects DURATION_ONCE for a
    // persisted rule, so a scope here would fail the whole verdict.
    assert!(got[0].scope.is_none(), "{got:?}");

    // The prompt was actually rendered with the details a user needs.
    assert!(stdout.contains("/usr/bin/curl"), "{stdout}");
    assert!(stdout.contains("uid 1000"), "{stdout}");
    assert!(stdout.contains("example.com:443"), "{stdout}");
    assert!(stdout.contains("9f2c1a3b4d5e"), "sha256 missing:\n{stdout}");
    // Package provenance: the whole point is that it reaches the user's
    // eyes at decision time, not just the wire.
    assert!(
        stdout.contains("curl 8.21.0-1 (verified)"),
        "provenance missing:\n{stdout}"
    );
}

// The daemon pins only an allow that names the program. The binding line
// said "allow-always will pin", while "this endpoint IP" saves an unpinned
// allow for every program.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_binding_line_pins_only_an_allow_for_this_app() {
    let fake = FakeDaemon {
        binds_to_hash: true,
        ..Default::default()
    };
    let (_, out) = run_prompts("binding", fake, &["--count", "1"], Some("s\n")).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("binding  an allow for this app will pin to this binary's sha256"),
        "{stdout}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answering_with_a_scope_persists_a_rule() {
    // deny -> always -> this app
    let (got, _) = answer_interactively("scope", "d\n3\n2\n").await;

    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].action, pb::Action::Deny as i32);
    assert_eq!(got[0].duration, pb::Duration::Always as i32);
    let scope = got[0].scope.clone().expect("expected a persisted scope");
    assert_eq!(scope.exe_path, "/usr/bin/curl");
    assert!(!scope.has_dst_port, "'this app' must not pin the port");
    assert!(!scope.has_uid);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exe_and_port_scope_pins_the_port_and_protocol() {
    // reject -> until restart -> this app + port
    let (got, _) = answer_interactively("exeport", "r\n2\n1\n").await;

    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].action, pb::Action::Reject as i32);
    assert_eq!(got[0].duration, pb::Duration::UntilRestart as i32);
    let scope = got[0].scope.clone().expect("expected a persisted scope");
    assert_eq!(scope.exe_path, "/usr/bin/curl");
    assert_eq!(scope.dst_port, 443);
    assert!(scope.has_dst_port);
    assert_eq!(scope.protocol, pb::Protocol::Tcp as i32);
    assert!(scope.has_protocol);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn skipping_submits_nothing() {
    let (got, stdout) = answer_interactively("skip", "s\n").await;
    assert!(got.is_empty(), "skip must not submit a verdict: {got:?}");
    assert!(stdout.contains("skipped"), "{stdout}");
    // The user is told what the daemon will do instead.
    assert!(stdout.contains("deny"), "{stdout}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_json_round_trips_over_a_real_socket() {
    let path = socket_path("status");
    let server = serve(path.clone(), FakeDaemon::default()).await;

    let sock = path.to_string_lossy().into_owned();
    let out = tokio::task::spawn_blocking(move || {
        run_cli(
            &["--socket", &sock, "status", "--json"],
            Duration::from_secs(20),
        )
    })
    .await
    .unwrap();

    server.abort();
    let _ = std::fs::remove_file(&path);

    assert!(out.status.success());
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("status --json is valid JSON");
    assert_eq!(v["version"], "test");
    assert_eq!(v["enforcing"], false);
    assert_eq!(v["skipped_rules"], 2);
    assert_eq!(v["timeout_action"], "deny");
    assert_eq!(v["quiet_seconds"], 0);
    assert_eq!(v["groups_prompts"], false);
    // The removed Fast Allow field must not come back under its old name.
    assert!(v.get("fast_allow").is_none(), "{v}");
    // Both warnings must be machine-readable too, not just printed.
    let warnings = v["warnings"].as_array().expect("warnings array");
    assert_eq!(warnings.len(), 2, "{warnings:?}");
}

#[test]
fn unknown_socket_exits_four_with_an_actionable_message() {
    let missing = socket_path("missing");
    let out = run_cli(
        &["--socket", &missing.to_string_lossy(), "status"],
        Duration::from_secs(20),
    );
    assert_eq!(out.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("colony-firewalld"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn log_renders_rows_in_both_modes() {
    let path = socket_path("log");
    let server = serve(path.clone(), FakeDaemon::default()).await;
    let sock = path.to_string_lossy().into_owned();

    let (human, json) = tokio::task::spawn_blocking(move || {
        let human = run_cli(
            &["--socket", &sock, "log", "--limit", "5"],
            Duration::from_secs(20),
        );
        let json = run_cli(
            &["--socket", &sock, "log", "--limit", "5", "--json"],
            Duration::from_secs(20),
        );
        (human, json)
    })
    .await
    .unwrap();

    server.abort();
    let _ = std::fs::remove_file(&path);

    assert!(human.status.success());
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("to / from"), "no header:\n{text}");
    assert!(text.contains("curl"), "no app column:\n{text}");
    assert!(text.contains("example.com:443"), "no hostname:\n{text}");
    assert!(text.contains("deny"), "no verdict:\n{text}");
    let whole = "1234 packets accepted without being recorded";
    assert!(text.contains(whole), "what is missing was cut:\n{text}");

    assert!(json.status.success());
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).expect("log --json parses");
    let rows = v.as_array().expect("log --json is an array");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["exe"], "/usr/bin/curl");
    assert_eq!(rows[0]["action"], "deny");
    assert_eq!(rows[0]["source"], "rule");
    assert_eq!(rows[0]["uid"], 1000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_without_follow_fails_when_the_stream_ends() {
    let path = socket_path("live");
    let server = serve(path.clone(), FakeDaemon::default()).await;
    let sock = path.to_string_lossy().into_owned();

    let out = tokio::task::spawn_blocking(move || {
        run_cli(
            &["--socket", &sock, "live", "--json"],
            Duration::from_secs(20),
        )
    })
    .await
    .unwrap();

    server.abort();
    let _ = std::fs::remove_file(&path);

    // The event was emitted...
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .next()
        .unwrap_or_else(|| panic!("no event line:\n{stdout}"));
    let v: serde_json::Value = serde_json::from_str(line).expect("NDJSON parses");
    assert_eq!(v["exe"], "/usr/bin/curl");
    assert_eq!(v["dst_host"], "example.com");
    assert_eq!(v["verdict"], "deny");
    assert_eq!(v["rule_id"], "r-7");

    // ...and losing the stream is an error, not a silent exit 0.
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--follow"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_filters_are_applied_client_side() {
    let path = socket_path("livefilter");
    let server = serve(path.clone(), FakeDaemon::default()).await;
    let sock = path.to_string_lossy().into_owned();

    let out = tokio::task::spawn_blocking(move || {
        run_cli(
            &["--socket", &sock, "live", "--json", "--exe", "wget"],
            Duration::from_secs(20),
        )
    })
    .await
    .unwrap();

    server.abort();
    let _ = std::fs::remove_file(&path);

    assert!(
        out.stdout.is_empty(),
        "a non-matching event was printed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.status.code(), Some(1));
}

// ---------------------------------------------------------------------------
// `cfc rules import`
//
// The correctness of import is entirely about *ordering and atomicity*, which
// no unit test on the conversion can see. These drive the real binary against
// a daemon that records every mutation in the order it arrives.
// ---------------------------------------------------------------------------

fn rule_json(id: &str, name: &str, action: &str) -> String {
    format!(
        r#"{{"id":"{id}","name":"{name}","enabled":true,"action":"{action}",
             "duration":"always","scope":{{"exe_path":"/usr/bin/curl"}}}}"#
    )
}

async fn import_fixture(
    tag: &str,
    existing: Vec<pb::RuleInfo>,
) -> (
    std::path::PathBuf,
    Arc<Mutex<Vec<Call>>>,
    tokio::task::JoinHandle<()>,
) {
    import_fixture_failing(tag, existing, Vec::new()).await
}

/// Same, but the daemon refuses the named rules - the only way to exercise a
/// failure that lands *after* some rules have already been applied.
async fn import_fixture_failing(
    tag: &str,
    existing: Vec<pb::RuleInfo>,
    refuse: Vec<String>,
) -> (
    std::path::PathBuf,
    Arc<Mutex<Vec<Call>>>,
    tokio::task::JoinHandle<()>,
) {
    let path = socket_path(tag);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let server = serve(
        path.clone(),
        FakeDaemon {
            existing: Arc::new(Mutex::new(existing)),
            calls: calls.clone(),
            upsert_fails_for: Arc::new(Mutex::new(refuse)),
            ..Default::default()
        },
    )
    .await;
    (path, calls, server)
}

fn stub_rule(id: &str, name: &str) -> pb::RuleInfo {
    pb::RuleInfo {
        duration_seconds: 0,
        id: id.into(),
        name: name.into(),
        enabled: true,
        action: pb::Action::Allow as i32,
        duration: pb::Duration::Always as i32,
        scope: None,
        created_at_unix_ms: 0,
        hit_count: 0,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_with_an_unknown_action_changes_nothing_at_all() {
    // The failure this replaces: delete everything, then abort on the first bad
    // rule, leaving an emptied rule set against a fail-closed nftables table -
    // i.e. a machine with no outbound network, from a typo.
    let existing = vec![stub_rule("11111111-1111-4111-8111-111111111111", "keep-me")];
    let (path, calls, server) = import_fixture("import-bad", existing).await;

    let good = rule_json("22222222-2222-4222-8222-222222222222", "ok", "deny");
    let bad = rule_json("33333333-3333-4333-8333-333333333333", "typo", "block");
    let json = format!("[{good},{bad}]");

    let out = run_cli_with_stdin(
        &[
            "--socket",
            path.to_str().unwrap(),
            "rules",
            "import",
            "--replace",
        ],
        Some(&json),
        Duration::from_secs(10),
    );

    assert!(
        !out.status.success(),
        "an unreadable file must fail the command"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unknown action"), "stderr: {err}");
    assert!(
        err.contains("typo"),
        "the offending rule must be named: {err}"
    );
    assert!(err.contains("nothing was changed"), "stderr: {err}");
    assert!(
        calls.lock().unwrap().is_empty(),
        "not one mutation may reach the daemon: {:?}",
        calls.lock().unwrap()
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_replace_requests_the_complete_new_policy() {
    // The fake expands an atomic batch into recorded changes; the real daemon
    // transaction and rollback are covered by ipc_integration and storage tests.
    let existing = vec![stub_rule("11111111-1111-4111-8111-111111111111", "old")];
    let (path, calls, server) = import_fixture("import-order", existing).await;

    let json = format!(
        "[{}]",
        rule_json("22222222-2222-4222-8222-222222222222", "new", "deny")
    );
    let out = run_cli_with_stdin(
        &[
            "--socket",
            path.to_str().unwrap(),
            "rules",
            "import",
            "--replace",
        ],
        Some(&json),
        Duration::from_secs(10),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let calls = calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![
            Call::Upsert("22222222-2222-4222-8222-222222222222".into()),
            Call::Delete("11111111-1111-4111-8111-111111111111".into()),
        ],
        "replacement includes the new rule and removes the old rule"
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_replace_does_not_delete_what_it_just_imported() {
    // The bug this test exists for: `--replace` deleting every pre-existing
    // rule would throw away the ones the import had just *updated*, because an
    // imported rule that shares an id with an existing one is an update.
    let shared = "11111111-1111-4111-8111-111111111111";
    let existing = vec![
        stub_rule(shared, "shared"),
        stub_rule("44444444-4444-4444-8444-444444444444", "stale"),
    ];
    let (path, calls, server) = import_fixture("import-shared", existing).await;

    let json = format!("[{}]", rule_json(shared, "shared-updated", "deny"));
    let out = run_cli_with_stdin(
        &[
            "--socket",
            path.to_str().unwrap(),
            "rules",
            "import",
            "--replace",
        ],
        Some(&json),
        Duration::from_secs(10),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let calls = calls.lock().unwrap().clone();
    assert!(
        calls.contains(&Call::Upsert(shared.into())),
        "the shared rule must have been updated: {calls:?}"
    );
    assert!(
        !calls.contains(&Call::Delete(shared.into())),
        "and must NOT then be deleted: {calls:?}"
    );
    assert!(
        calls.contains(&Call::Delete("44444444-4444-4444-8444-444444444444".into())),
        "while a rule absent from the file is still removed: {calls:?}"
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_without_replace_never_deletes() {
    let existing = vec![stub_rule("11111111-1111-4111-8111-111111111111", "old")];
    let (path, calls, server) = import_fixture("import-additive", existing).await;

    let json = format!(
        "[{}]",
        rule_json("22222222-2222-4222-8222-222222222222", "new", "allow")
    );
    let out = run_cli_with_stdin(
        &["--socket", path.to_str().unwrap(), "rules", "import"],
        Some(&json),
        Duration::from_secs(10),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let calls = calls.lock().unwrap().clone();
    assert!(
        !calls.iter().any(|c| matches!(c, Call::Delete(_))),
        "an additive import must not remove anything: {calls:?}"
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upsert_that_fails_midway_leaves_the_old_rules_in_place() {
    // The central claim of the reordering, and the one case the earlier tests
    // could not reach: validation passes, the apply phase starts, and the
    // daemon refuses a rule anyway (a duration it will not persist, a storage
    // error, version skew). "Old rules linger" must hold - an emptied rule set
    // against a fail-closed table is a machine with no outbound network.
    let existing = vec![
        stub_rule("11111111-1111-4111-8111-111111111111", "old-a"),
        stub_rule("55555555-5555-4555-8555-555555555555", "old-b"),
    ];
    let (path, calls, server) =
        import_fixture_failing("import-midway", existing, vec!["boom".to_string()]).await;

    let ok = rule_json("22222222-2222-4222-8222-222222222222", "fine", "deny");
    let bad = rule_json("33333333-3333-4333-8333-333333333333", "boom", "deny");
    let json = format!("[{ok},{bad}]");

    let out = run_cli_with_stdin(
        &[
            "--socket",
            path.to_str().unwrap(),
            "rules",
            "import",
            "--replace",
        ],
        Some(&json),
        Duration::from_secs(10),
    );
    assert!(
        !out.status.success(),
        "a refused rule must fail the command"
    );

    let calls = calls.lock().unwrap().clone();
    assert!(
        !calls.iter().any(|c| matches!(c, Call::Delete(_))),
        "nothing may be deleted once the apply phase has failed: {calls:?}"
    );
    assert!(
        calls.is_empty(),
        "a refused batch must mutate nothing: {calls:?}"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("boom"),
        "the message must name the rule that failed: {err}"
    );
    assert!(
        err.contains("no rules were changed"),
        "a failed batch must preserve the prior state: {err}"
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_uppercase_id_updates_the_rule_instead_of_deleting_it() {
    // `Uuid::parse_str` accepts uppercase; the daemon stores and lists the
    // canonical lowercase form. Keying the skip-set on the file's spelling meant
    // the rule was upserted and then deleted as "absent from the import" - and
    // the first version of this suite could not see it, because the fake daemon
    // echoed the id back verbatim instead of canonicalising it.
    let shared_lower = "11111111-1111-4111-8111-111111111111";
    let (path, calls, server) =
        import_fixture("import-case", vec![stub_rule(shared_lower, "shared")]).await;

    let json = format!(
        "[{}]",
        rule_json(&shared_lower.to_ascii_uppercase(), "shared", "deny")
    );
    let out = run_cli_with_stdin(
        &[
            "--socket",
            path.to_str().unwrap(),
            "rules",
            "import",
            "--replace",
        ],
        Some(&json),
        Duration::from_secs(10),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let calls = calls.lock().unwrap().clone();
    assert!(
        !calls.iter().any(|c| matches!(c, Call::Delete(_))),
        "the rule the import carried must survive it: {calls:?}"
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_rules_sharing_an_id_are_refused_before_anything_is_applied() {
    // The second upsert overwrites the first, so the file describes a state the
    // import cannot produce; the printed count would exceed what the daemon
    // holds, and under --replace a rule the operator believes they imported
    // would not exist.
    let (path, calls, server) = import_fixture("import-dup", Vec::new()).await;
    let id = "22222222-2222-4222-8222-222222222222";
    let json = format!(
        "[{},{}]",
        rule_json(id, "one", "allow"),
        rule_json(id, "two", "deny")
    );

    let out = run_cli_with_stdin(
        &["--socket", path.to_str().unwrap(), "rules", "import"],
        Some(&json),
        Duration::from_secs(10),
    );
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("share the id"), "{err}");
    assert!(
        calls.lock().unwrap().is_empty(),
        "a file describing a state it cannot produce must change nothing"
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_inbound_program_rule_names_the_option_that_is_missing() {
    let socket = socket_path("add-in");
    let fake = FakeDaemon::default();
    let calls = fake.calls.clone();
    let server = serve(socket.clone(), fake).await;
    let exe = std::fs::canonicalize(env!("CARGO_BIN_EXE_cfc")).unwrap();
    for (more, missing) in [
        (&[][..], Some("--uid")),
        (&["--uid", "1000"], Some("--src-net")),
        (&["--src-net", "local"], Some("--uid")),
        (&["--uid", "1000", "--src-net", "lan"], Some("--src-net")),
        (&["--action", "deny"], Some("--uid")),
        (&["--uid", "1000", "--src-net", "local"], None),
        (&["--uid", "1000", "--action", "deny"], None),
    ] {
        let mut args = vec!["--socket", socket.to_str().unwrap(), "rules", "add"];
        args.extend(["--direction", "in", "--exe", exe.to_str().unwrap()]);
        args.extend(more);
        let out = tokio::task::block_in_place(|| run_cli(&args, Duration::from_secs(5)));
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), missing.is_none(), "{more:?}: {err}");
        assert!(err.contains(missing.unwrap_or_default()), "{more:?}: {err}");
    }
    assert_eq!(calls.lock().unwrap().len(), 2, "the two complete rules");
    server.abort();
}

#[tokio::test]
async fn removing_a_bundle_preserves_a_manual_rule_with_the_same_name() {
    let dir = std::env::temp_dir().join(format!("cfc-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let socket = dir.join("cli.sock");
    let id = "22222222-2222-4222-8222-222222222222";
    let mut manual = stub_rule(id, "inbound-ssh-lan");
    manual.action = pb::Action::Deny as i32;
    let fake = FakeDaemon::default();
    fake.existing.lock().unwrap().push(manual);
    let calls = fake.calls.clone();
    let existing = fake.existing.clone();
    let server = serve(socket.clone(), fake).await;
    let socket_arg = socket.to_string_lossy().into_owned();
    let out = tokio::task::spawn_blocking(move || {
        run_cli(
            &[
                "--socket",
                &socket_arg,
                "rules",
                "bundle",
                "remove",
                "inbound",
            ],
            Duration::from_secs(5),
        )
    })
    .await
    .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(calls.lock().unwrap().is_empty());
    assert_eq!(existing.lock().unwrap()[0].id, id);
    server.abort();
    std::fs::remove_dir_all(dir).unwrap();
}

// The GUI editor keeps a rule's id, so a bundle rule turned into a Deny still
// carries the bundle's id. Removing the bundle must not delete that Deny.
#[tokio::test]
async fn removing_a_bundle_keeps_its_rule_edited_into_a_deny() {
    let id = bundle_rule_id("inbound", "inbound-ssh-lan");
    let dir = std::env::temp_dir().join(format!("cfc-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let socket = dir.join("cli.sock");
    let mut edited = stub_rule(&id, "inbound-ssh-lan");
    edited.action = pb::Action::Deny as i32;
    let fake = FakeDaemon::default();
    fake.existing.lock().unwrap().push(edited);
    let calls = fake.calls.clone();
    let server = serve(socket.clone(), fake).await;
    let socket_arg = socket.to_string_lossy().into_owned();
    let out = tokio::task::spawn_blocking(move || {
        run_cli(
            &[
                "--socket",
                &socket_arg,
                "rules",
                "bundle",
                "remove",
                "inbound",
            ],
            Duration::from_secs(5),
        )
    })
    .await
    .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("kept"));
    assert!(calls.lock().unwrap().is_empty());
    server.abort();
    std::fs::remove_dir_all(dir).unwrap();
}

fn bundle_rule_id(bundle: &str, name: &str) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(format!("colony-firewall-bundle\0{bundle}\0{name}"));
    uuid::Uuid::from_bytes(digest[..16].try_into().unwrap()).to_string()
}

/// Runs `cfc <args>` against `fake` and returns the output and the mutations.
async fn run_against(
    tag: &str,
    fake: FakeDaemon,
    args: &'static [&'static str],
) -> (std::process::Output, Vec<Call>) {
    let socket = socket_path(tag);
    let calls = fake.calls.clone();
    let server = serve(socket.clone(), fake).await;
    let socket_arg = socket.to_string_lossy().into_owned();
    let out = tokio::task::spawn_blocking(move || {
        let mut argv = vec!["--socket", &socket_arg];
        argv.extend_from_slice(args);
        run_cli(&argv, Duration::from_secs(10))
    })
    .await
    .unwrap();
    server.abort();
    let _ = std::fs::remove_file(socket);
    let calls = calls.lock().unwrap().clone();
    (out, calls)
}

// `bundle add` upserted one rule per RPC, so a refusal halfway left the
// first entries installed and printed no summary.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_bundle_entry_installs_none_of_the_others() {
    let args = &["rules", "bundle", "add", "inbound"];
    let fake = FakeDaemon {
        upsert_fails_for: Arc::new(Mutex::new(vec!["inbound-mdns-10".into()])),
        ..Default::default()
    };
    let (out, calls) = run_against("bundle-refused", fake, args).await;
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no rules were changed"), "{err}");
    assert!(err.contains("inbound-mdns-10"), "{err}");
    assert!(calls.is_empty(), "{calls:?}");

    let (out, calls) = run_against("bundle-added", FakeDaemon::default(), args).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(calls.contains(&Call::Upsert(bundle_rule_id("inbound", "inbound-ssh-lan"))));
    assert!(
        calls.iter().all(|c| matches!(c, Call::Upsert(_))),
        "{calls:?}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("added: inbound-ssh-lan"), "{stdout}");
}

// Removal has no batch RPC; a failure must still say what already went.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_bundle_removal_reports_what_was_removed() {
    let ssh = bundle_rule_id("inbound", "inbound-ssh-lan");
    let mdns = bundle_rule_id("inbound", "inbound-mdns-lan");
    let fake = FakeDaemon {
        existing: Arc::new(Mutex::new(vec![
            stub_rule(&ssh, "inbound-ssh-lan"),
            stub_rule(&mdns, "inbound-mdns-lan"),
        ])),
        delete_fails_for: vec![mdns],
        ..Default::default()
    };
    let (out, calls) = run_against(
        "bundle-remove-fails",
        fake,
        &["--json", "rules", "bundle", "remove", "inbound"],
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(calls, vec![Call::Delete(ssh)]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("one JSON summary");
    assert_eq!(v["removed"], 1);
    assert_eq!(v["rules"], serde_json::json!(["inbound-ssh-lan"]));
    assert!(v["error"].as_str().unwrap().contains("disk full"), "{v}");
}

/// Such as a disk too full to keep SSH open if the daemon cannot start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_daemon_says_about_a_rule_change_is_shown() {
    const ID: &str = "33333333-3333-4333-8333-333333333333";
    let cases: [&'static [&'static str]; 4] = [
        &["rules", "remove", ID],
        &["rules", "disable", ID],
        &["rules", "add", "--action", "deny", "--dst-port", "25"],
        &["rules", "bundle", "add", "inbound"],
    ];
    for args in cases {
        for json in [false, true] {
            let fake = FakeDaemon {
                note: "no room on the disk",
                ..Default::default()
            };
            fake.existing.lock().unwrap().push(stub_rule(ID, "web"));
            let args: Vec<&'static str> = json
                .then_some("--json")
                .into_iter()
                .chain(args.iter().copied())
                .collect();
            let (out, _) = run_against("note", fake, args.leak()).await;
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let shown = match json {
                false => stdout.contains("\nnote: no room on the disk\n"),
                true => stdout.contains("\"note\": \"no room on the disk\""),
            };
            assert!(shown, "{stdout}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remove_by_full_id_reaches_a_rule_the_daemon_does_not_list() {
    // A quarantined row is not in ListRules; the journal names its id.
    let socket = socket_path("remove-unlisted");
    let fake = FakeDaemon::default();
    let calls = fake.calls.clone();
    let server = serve(socket.clone(), fake).await;
    let socket_arg = socket.to_string_lossy().into_owned();
    let id = "33333333-3333-4333-8333-333333333333";
    let out = tokio::task::spawn_blocking(move || {
        run_cli(
            &["--socket", &socket_arg, "rules", "remove", id],
            Duration::from_secs(5),
        )
    })
    .await
    .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(*calls.lock().unwrap(), vec![Call::Delete(id.into())]);
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[tokio::test]
async fn a_partial_opensnitch_replace_changes_nothing() {
    let dir = std::env::temp_dir().join(format!("cfc-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let source = dir.join("source");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("valid.json"), r#"{"name":"scoped","action":"allow","duration":"always","operator":{"type":"simple","operand":"dest.port","data":"443"}}"#).unwrap();
    std::fs::write(source.join("unsupported.json"), r#"{"name":"unsupported","action":"deny","duration":"always","operator":{"type":"simple","operand":"unsupported","data":"value"}}"#).unwrap();
    let socket = dir.join("cli.sock");
    let fake = FakeDaemon::default();
    fake.existing.lock().unwrap().push(stub_rule(
        "22222222-2222-4222-8222-222222222222",
        "old-deny",
    ));
    let calls = fake.calls.clone();
    let server = serve(socket.clone(), fake).await;
    let socket_arg = socket.to_string_lossy().into_owned();
    let source_arg = source.to_string_lossy().into_owned();
    let out = tokio::task::spawn_blocking(move || {
        run_cli(
            &[
                "--socket",
                &socket_arg,
                "rules",
                "import-opensnitch",
                &source_arg,
                "--replace",
            ],
            Duration::from_secs(5),
        )
    })
    .await
    .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("nothing was changed"));
    assert!(calls.lock().unwrap().is_empty());
    server.abort();
    std::fs::remove_dir_all(dir).unwrap();
}

// An additive import used to drop the unconvertible deny, apply the allow and
// exit 0, so the imported policy was wider than the source.
#[tokio::test]
async fn an_opensnitch_import_with_unconvertible_rules_needs_consent() {
    let dir = std::env::temp_dir().join(format!("cfc-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let source = dir.join("source");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("allow.json"), r#"{"name":"scoped","action":"allow","duration":"always","operator":{"type":"simple","operand":"dest.port","data":"443"}}"#).unwrap();
    std::fs::write(source.join("deny.json"), r#"{"name":"tracker","action":"deny","duration":"always","operator":{"type":"simple","operand":"dest.host","data":"tracker.example"}}"#).unwrap();
    let socket = dir.join("cli.sock");
    let fake = FakeDaemon::default();
    let calls = fake.calls.clone();
    let server = serve(socket.clone(), fake).await;
    let socket_arg = socket.to_string_lossy().into_owned();
    let source_arg = source.to_string_lossy().into_owned();
    let run = |extra: &'static [&'static str]| {
        let socket_arg = socket_arg.clone();
        let source_arg = source_arg.clone();
        tokio::task::spawn_blocking(move || {
            let mut args = vec![
                "--socket",
                &socket_arg,
                "rules",
                "import-opensnitch",
                &source_arg,
            ];
            args.extend_from_slice(extra);
            run_cli(&args, Duration::from_secs(5))
        })
    };
    let out = run(&[]).await.unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("nothing was changed"));
    assert!(calls.lock().unwrap().is_empty());
    let out = run(&["--skip-unconvertible"]).await.unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(calls.lock().unwrap().len(), 1);
    server.abort();
    std::fs::remove_dir_all(dir).unwrap();
}

// A front end that drops its subscription (the GUI does on every disconnect)
// must unsubscribe at once. The pump used to notice only when the next event
// failed to send, so the daemon held that prompt for an absent listener.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_prompt_stream_unsubscribes_at_once() {
    use futures::StreamExt as _;
    let socket = socket_path("unsubscribe");
    let fake = FakeDaemon::default();
    let unsubscribed = fake.unsubscribed.clone();
    let server = serve(socket.clone(), fake).await;
    let mut stream = Box::pin(cfc_client::stream_resilient::<pb::PromptEvent>(&socket));
    loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.next()).await {
            Ok(Some(cfc_client::StreamItem::Event(_))) => break,
            Ok(Some(_)) => continue,
            other => panic!("no prompt arrived: {other:?}"),
        }
    }
    drop(stream);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !unsubscribed.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(
            Instant::now() < deadline,
            "the subscription outlived its consumer"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    server.abort();
    let _ = std::fs::remove_file(socket);
}

// ---------------------------------------------------------------------------
// Incoming connections
// ---------------------------------------------------------------------------

fn listener(id: &str, exe: &str, uid: u32, ports: &[(pb::Protocol, u32)]) -> pb::InboundListener {
    pb::InboundListener {
        id: id.into(),
        process: Some(pb::ProcessInfo {
            exe: exe.into(),
            uid: Some(uid),
            ..Default::default()
        }),
        owner: if uid == 0 {
            pb::ListenerOwner::System
        } else {
            pb::ListenerOwner::OtherUser
        } as i32,
        ports: ports
            .iter()
            .map(|(protocol, port)| pb::ListeningPort {
                protocol: *protocol as i32,
                port: *port,
                maybe_temporary: *port >= 32_768,
            })
            .collect(),
        by_port: uid == 0,
        ..Default::default()
    }
}

/// sshd, Avahi, Samba, two programs of a person, the same program of two
/// people, and WireGuard next to another socket nobody could name.
fn listening() -> pb::ListInboundResponse {
    use pb::Protocol::{Tcp, Udp};
    let ssh = pb::InboundListener {
        suggested: pb::InboundFrom::Anywhere as i32,
        ..listener("ssh", "/usr/bin/sshd", 0, &[(Tcp, 22)])
    };
    let mut mdns = listener("mdns", "/usr/bin/avahi-daemon", 0, &[(Udp, 5353)]);
    mdns.suggested = pb::InboundFrom::LocalNetwork as i32;
    let mut samba = listener("smb", "/usr/bin/smbd", 0, &[(Tcp, 139), (Tcp, 445)]);
    samba.process.as_mut().unwrap().service = "smb.service".into();
    let kernel = pb::InboundListener {
        owner: pb::ListenerOwner::None as i32,
        ..listener("kernel", "<unknown>", 0, &[(Udp, 51_820), (Udp, 40_001)])
    };
    pb::ListInboundResponse {
        listeners: vec![
            listener("jellyfin", "/usr/bin/jellyfin", 1000, &[(Tcp, 8096)]),
            listener(
                "syncthing",
                "/usr/bin/syncthing",
                1000,
                &[(Tcp, 22_000), (Udp, 21_027), (Udp, 40_002)],
            ),
            listener("python-a", "/usr/bin/python3.14", 1000, &[(Tcp, 8000)]),
            listener("python-b", "/usr/bin/python3.14", 1001, &[(Tcp, 8001)]),
            ssh,
            mdns,
            samba,
            kernel,
        ],
        sessions: vec![
            pb::InboundSession {
                peer_ip: "203.0.113.9".into(),
                peer_port: 50_000,
                port: 22,
                listener_id: "ssh".into(),
                ..Default::default()
            },
            pb::InboundSession {
                peer_ip: "192.168.1.20".into(),
                peer_port: 50_001,
                peer_is_local: true,
                port: 8096,
                listener_id: "jellyfin".into(),
            },
        ],
        ..Default::default()
    }
}

fn ssh_loss() -> pb::InboundLoss {
    pb::InboundLoss {
        id: "ssh-22".into(),
        kind: pb::InboundLossKind::SshPort as i32,
        port: 22,
        sessions: 2,
        ..Default::default()
    }
}

/// sshd was started on another port after the list was read.
fn late_loss() -> pb::InboundLoss {
    pb::InboundLoss {
        id: "ssh-2222".into(),
        port: 2222,
        sessions: 0,
        ..ssh_loss()
    }
}

/// A daemon that can filter incoming connections, and does not yet.
fn with_inbound() -> FakeDaemon {
    FakeDaemon {
        groups_prompts: true,
        inbound: Some(pb::InboundStatus {
            can_ask: true,
            kernel_filter: true,
            state: pb::InboundState::Off as i32,
            unmatched_action: pb::Action::Deny as i32,
            ..Default::default()
        }),
        listening: Some(listening()),
        ..Default::default()
    }
}

fn texts(out: &std::process::Output) -> (String, String) {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    (text(&out.stdout), text(&out.stderr))
}

/// Runs `cfc inbound on` with `args`, and returns what the daemon was asked.
async fn switch_on(
    tag: &str,
    fake: FakeDaemon,
    args: &[&'static str],
) -> (Vec<pb::SetInboundRequest>, std::process::Output) {
    let switches = fake.switches.clone();
    let mut argv = vec!["inbound", "on"];
    argv.extend(args);
    let argv: &'static [&'static str] = argv.leak();
    let (out, _) = run_against(tag, fake, argv).await;
    let asked = switches.lock().unwrap().clone();
    (asked, out)
}

fn kept(request: &pb::SetInboundRequest) -> Vec<(&str, pb::InboundFrom)> {
    let kept = request.keep.iter();
    let mut kept: Vec<_> = kept.map(|k| (k.listener_id.as_str(), k.from())).collect();
    kept.sort_unstable_by_key(|(id, _)| *id);
    kept
}

// A daemon that was not restarted after the upgrade, or one under --dry-run,
// which a restart does not change. Its silence must not read as an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_an_older_daemon_nothing_is_said_about_incoming_connections() {
    let (out, _) = run_against("in-old-status", FakeDaemon::default(), &["status"]).await;
    let (stdout, _) = texts(&out);
    assert!(
        stdout.contains(
            "inbound          unknown (this daemon is older than 0.12, or runs with --dry-run)"
        ),
        "{stdout}"
    );
    let (out, _) = run_against(
        "in-old-status-json",
        FakeDaemon::default(),
        &["status", "--json"],
    )
    .await;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["inbound"], serde_json::Value::Null);

    // The older one may well filter them.
    const EITHER: &str = "says nothing about incoming connections: it runs with --dry-run, or it \
                          is older than 0.12";
    for (args, says) in [
        (&["inbound"][..], EITHER),
        (&["inbound", "--json"], EITHER),
        (&["inbound", "on", "--yes"], EITHER),
        // Only an older one does not know the call.
        (&["inbound", "off"], "older than cfc"),
    ] {
        let (out, _) = run_against("in-old", FakeDaemon::default(), args).await;
        let (stdout, stderr) = texts(&out);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(stdout.is_empty(), "{args:?}: {stdout}");
        assert!(
            stderr.contains(says) && stderr.contains("restart colony-firewalld"),
            "{args:?}: {stderr}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbound_shows_what_listens_who_is_connected_and_what_is_wrong() {
    let mut fake = with_inbound();
    fake.listening.as_mut().unwrap().losses = vec![ssh_loss()];
    let (out, _) = run_against("in-show", fake, &["inbound"]).await;
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "{stderr}");
    for line in [
        "incoming connections: NOT filtered",
        "21027 udp, 22000 tcp, 40002 udp  /usr/bin/syncthing",
        "/usr/bin/smbd (smb.service)",
        "no program found",
        "203.0.113.9 -> :22  /usr/bin/sshd",
        "ssh-22",
        "rootlessport or pasta",
    ] {
        assert!(stdout.contains(line), "{line:?} in:\n{stdout}");
    }
    // Everything is open: a list of what is open "without a rule" would read
    // as if the rest was not.
    assert!(!stdout.contains("open without a rule"), "{stdout}");
    let to_open = "sudo cfc inbound on --no-default-keep --keep NAME=anywhere";
    assert!(!stdout.contains(to_open), "{stdout}");

    let mut fake = with_inbound();
    fake.inbound = Some(pb::InboundStatus {
        state: pb::InboundState::On as i32,
        on_at_boot: true,
        can_ask: false,
        cannot_ask_reason: "the second queue is taken".into(),
        closed_ports_refused: 12,
        ssh_ports_without_rule: vec![2222],
        other_input_filters: vec!["firewalld".into()],
        ..fake.inbound.unwrap()
    });
    let (out, _) = run_against("in-show-on", fake, &["inbound"]).await;
    let (stdout, _) = texts(&out);
    for line in [
        "incoming connections: filtered",
        "the second queue is taken",
        "sshd listens on port 2222 and no rule lets it in",
        "firewalld also filters incoming connections on this computer",
        "open without a rule",
        "12 connections to closed ports",
        to_open,
    ] {
        assert!(stdout.contains(line), "{line:?} in:\n{stdout}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbound_json_has_the_state_the_listeners_and_the_losses() {
    let mut fake = with_inbound();
    fake.listening.as_mut().unwrap().losses = vec![ssh_loss()];
    let (out, _) = run_against("in-json", fake, &["inbound", "--json"]).await;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["state"], "off");
    assert_eq!(v["can_ask"], true);
    assert_eq!(v["unmatched_action"], "deny");
    assert_eq!(v["off_reason"], serde_json::Value::Null);
    assert_eq!(v["incomplete"], false);
    let by_id = |id: &str| {
        let listeners = v["listeners"].as_array().unwrap();
        listeners.iter().find(|l| l["id"] == id).unwrap().clone()
    };
    assert_eq!(by_id("ssh")["suggested"], "anywhere");
    assert_eq!(by_id("ssh")["allowed_from"], serde_json::Value::Null);
    assert_eq!(by_id("smb")["service"], "smb.service");
    assert_eq!(by_id("kernel")["exe"], serde_json::Value::Null);
    assert_eq!(by_id("kernel")["owner"], "none");
    assert_eq!(v["sessions"][0]["listener_id"], "ssh");
    assert_eq!(
        v["losses"],
        serde_json::json!([{
            "id": "ssh-22", "kind": "ssh_port", "port": 22, "interface": null, "sessions": 2,
        }])
    );
}

// Nobody is there to read what would be blocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_terminal_and_without_yes_nothing_is_switched_on() {
    for args in [&[][..], &["--keep", "22"], &["--json"]] {
        let (asked, out) = switch_on("in-no-yes", with_inbound(), args).await;
        let (stdout, stderr) = texts(&out);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(asked.is_empty(), "{asked:?}");
        assert!(stderr.contains("nothing was changed"), "{stderr}");
        assert!(stdout.is_empty(), "{stdout}");
    }
}

// `sudo cfc inbound on > plan.txt` waited on a blank terminal, and a "y" typed
// to get out of it switched the filter on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_asked_when_the_question_would_go_to_a_file() {
    let fake = with_inbound();
    let switches = fake.switches.clone();
    let path = socket_path("in-redirected");
    let server = serve(path.clone(), fake).await;
    let sock = path.to_string_lossy().into_owned();
    let out = tokio::task::spawn_blocking(move || {
        let (mut terminal, theirs) = new_terminal();
        std::io::Write::write_all(&mut terminal, b"y\ny\n").unwrap();
        std::process::Command::new(env!("CARGO_BIN_EXE_cfc"))
            .args(["--socket", &sock, "inbound", "on"])
            .stdin(theirs)
            .output()
            .unwrap()
    });
    let out = out.await.unwrap();
    server.abort();
    let _ = std::fs::remove_file(&path);
    let (stdout, stderr) = texts(&out);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("nobody to ask"), "{stderr}");
    assert!(switches.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_keeps_what_the_daemon_proposes_and_what_the_user_names_and_nothing_else() {
    use pb::InboundFrom::{Anywhere, LocalNetwork};
    type Case = (
        &'static [&'static str],
        &'static [(&'static str, pb::InboundFrom)],
    );
    const PROPOSED: &[(&str, pb::InboundFrom)] = &[("mdns", LocalNetwork), ("ssh", Anywhere)];
    let cases: [Case; 8] = [
        (&[], PROPOSED),
        (&["--no-default-keep"], &[]),
        (
            &["--no-default-keep", "--keep", "8096"],
            &[("jellyfin", LocalNetwork)],
        ),
        (
            &["--no-default-keep", "--keep", "syncthing=anywhere"],
            &[("syncthing", Anywhere)],
        ),
        (
            &["--no-default-keep", "--keep", "smb=local"],
            &[("smb", LocalNetwork)],
        ),
        // The daemon proposes it to everybody, and somebody far away may need
        // it: narrowing it takes a word.
        (&["--no-default-keep", "--keep", "22"], &[("ssh", Anywhere)]),
        (
            &["--no-default-keep", "--keep", "/usr/bin/sshd=local"],
            &[("ssh", LocalNetwork)],
        ),
        (
            &["--keep", "8000/tcp"],
            &[
                ("mdns", LocalNetwork),
                ("python-a", LocalNetwork),
                ("ssh", Anywhere),
            ],
        ),
    ];
    for (args, expected) in cases {
        let mut args = args.to_vec();
        args.push("--yes");
        let (asked, out) = switch_on("in-keep", with_inbound(), &args).await;
        let (stdout, stderr) = texts(&out);
        assert!(out.status.success(), "{args:?}: {stderr}");
        assert_eq!(asked.len(), 1, "{args:?}");
        assert!(asked[0].on && asked[0].accept_loss.is_empty());
        assert_eq!(kept(&asked[0]), expected, "{args:?}");
        assert!(
            stdout.contains("now blocked unless a rule allows them"),
            "{stdout}"
        );
    }
}

// One number is not the name of every port of a program, and two people can
// run the same one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_that_would_open_more_than_it_says_opens_nothing() {
    for (keep, code, says) in [
        ("445", 1, "139 tcp, 445 tcp"),
        ("22000", 1, "--keep /usr/bin/syncthing"),
        ("51820=anywhere", 1, "--dst-port 51820 --src-net any"),
        ("python3.14", 1, "several programs"),
        ("8097", 3, "nothing listens on port 8097"),
        ("8096/udp", 3, "nothing listens on port 8096 udp"),
        ("jelly", 3, "no program or service called"),
        ("0", 2, "is not a port"),
    ] {
        let (asked, out) = switch_on("in-name", with_inbound(), &["--yes", "--keep", keep]).await;
        let (stdout, stderr) = texts(&out);
        assert_eq!(out.status.code(), Some(code), "{keep}: {stderr}");
        assert!(stderr.contains(says), "{keep}: {stderr}");
        // Every error is made safe where it is printed, line breaks included.
        assert!(!stderr.contains("\\n"), "{keep}: {stderr}");
        assert!(asked.is_empty(), "{keep}: {asked:?}");
        assert!(stdout.is_empty(), "{keep}: {stdout}");
    }
}

/// An inbound rule, for tcp/22 when `ssh`, else for every port and program.
fn rule_in(name: &str, action: pb::Action, ssh: bool, src_net: &str) -> pb::RuleInfo {
    pb::RuleInfo {
        id: format!("id-of-{name}"),
        name: name.into(),
        enabled: true,
        action: action as i32,
        duration: pb::Duration::Always as i32,
        scope: Some(pb::RuleScope {
            direction: pb::Direction::Inbound as i32,
            has_direction: true,
            protocol: pb::Protocol::Tcp as i32,
            has_protocol: ssh,
            dst_port: 22,
            has_dst_port: ssh,
            src_net: src_net.into(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn with_rule(rule: pb::RuleInfo) -> FakeDaemon {
    let fake = with_inbound();
    fake.existing.lock().unwrap().push(rule);
    fake
}

const FROM_THE_OFFICE: &str = "198.51.100.0/24";

// `--keep 22` names no address, and it opened SSH to all of them where a rule
// named one network, or the local one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_port_kept_by_its_number_alone_lets_nobody_in_whom_no_rule_lets_in() {
    use pb::InboundFrom::{Anywhere, LocalNetwork};
    type Case = (
        &'static [&'static str],
        &'static [(&'static str, pb::InboundFrom)],
    );
    let office = || with_rule(rule_in("office", pb::Action::Allow, true, FROM_THE_OFFICE));
    let cases: [Case; 5] = [
        (&["--keep", "22"], &[]),
        (&["--keep", "22=local"], &[("ssh", LocalNetwork)]),
        (&["--keep", "22=anywhere"], &[("ssh", Anywhere)]),
        // In either order: a bare one takes nothing back.
        (
            &["--keep", "22=local", "--keep", "sshd"],
            &[("ssh", LocalNetwork)],
        ),
        (
            &["--keep", "sshd", "--keep", "22=local"],
            &[("ssh", LocalNetwork)],
        ),
    ];
    for (keep, expected) in cases {
        let args = [&["--yes", "--no-default-keep"], keep].concat();
        let (asked, out) = switch_on("in-bare", office(), &args).await;
        assert!(out.status.success(), "{:?}", texts(&out));
        assert_eq!(kept(&asked[0]), expected, "{keep:?}");
    }
    let args = &["--yes", "--keep", "22=local", "--keep", "sshd=anywhere"];
    let (asked, out) = switch_on("in-both", with_inbound(), args).await;
    assert_eq!(out.status.code(), Some(2));
    assert!(asked.is_empty());
    assert!(texts(&out)
        .1
        .contains("another =anywhere for /usr/bin/sshd"));

    // What another rule lets in already gets a rule of its own when it is
    // named: that one can name the program, and SSH counts as lost then.
    for (allowed, keep, expected) in [
        (Anywhere, "22=anywhere", Anywhere),
        (Anywhere, "22", Anywhere),
        (LocalNetwork, "22", LocalNetwork),
    ] {
        let mut fake = with_inbound();
        for listener in &mut fake.listening.as_mut().unwrap().listeners {
            if listener.id == "ssh" {
                listener.allowed_from = allowed as i32;
            }
        }
        let args = &["--yes", "--no-default-keep", "--keep", keep];
        let (asked, _) = switch_on("in-again-named", fake, args).await;
        assert_eq!(kept(&asked[0]), [("ssh", expected)], "{keep}");
    }
}

// SSH was allowed for an hour, or by a rule that names sshd: the list said "open
// to any address", nothing was stored, and it closed later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_way_in_that_is_open_for_now_gets_a_rule_that_stays() {
    use pb::InboundFrom::{Anywhere, LocalNetwork};
    let mdns = ("mdns", LocalNetwork);
    let for_now = |ids: &[&str]| {
        let mut fake = with_inbound();
        for listener in &mut fake.listening.as_mut().unwrap().listeners {
            if ids.contains(&listener.id.as_str()) {
                listener.allowed_from = Anywhere as i32;
                listener.allowed_for_now = true;
            }
        }
        fake
    };
    let (asked, out) = switch_on("in-for-now", for_now(&["ssh", "smb"]), &["--yes"]).await;
    let (stdout, _) = texts(&out);
    assert_eq!(kept(&asked[0]), [mdns, ("ssh", Anywhere)], "not Samba");
    assert!(stdout.contains("the rule it has ends"), "{stdout}");
    // The ports go with the entry, as the list has them.
    let ssh = asked[0].keep.iter().find(|k| k.listener_id == "ssh");
    assert_eq!(ssh.unwrap().ports[0].port, 22);
    let args = &["--yes", "--no-default-keep"];
    let (asked, _) = switch_on("in-for-now-no", for_now(&["ssh"]), args).await;
    assert_eq!(kept(&asked[0]), []);
    let (out, _) = run_against("in-for-now-json", for_now(&["ssh"]), &["inbound", "--json"]).await;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let listeners = v["listeners"].as_array().unwrap();
    let ssh = listeners.iter().find(|l| l["id"] == "ssh").unwrap();
    assert_eq!(ssh["allowed_for_now"], true);
}

// "What is blocked until you allow it: docker-proxy, 8080 tcp", and everybody
// still reached it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_port_that_docker_publishes_is_never_called_blocked() {
    let docker = || {
        let mut fake = with_inbound();
        let proxy = listener(
            "docker",
            "/usr/bin/docker-proxy",
            0,
            &[(pb::Protocol::Tcp, 8080)],
        );
        fake.listening.as_mut().unwrap().listeners.push(proxy);
        fake
    };
    let (asked, out) = switch_on("in-docker", docker(), &["--yes"]).await;
    let (stdout, _) = texts(&out);
    let (before, after) = stdout
        .split_once("what other machines still reach, because Docker publishes it:")
        .expect("a part of its own");
    assert!(!before.contains("docker-proxy"), "{stdout}");
    assert!(
        after.contains("/usr/bin/docker-proxy, 8080 tcp"),
        "{stdout}"
    );
    assert!(after.contains("Podman run as root"), "{stdout}");
    assert!(!kept(&asked[0]).iter().any(|(id, _)| *id == "docker"));

    let (out, _) = run_against("in-docker-list", docker(), &["inbound"]).await;
    let (stdout, _) = texts(&out);
    let row = stdout.lines().find(|l| l.contains("docker-proxy")).unwrap();
    assert!(row.trim_start().starts_with("not filtered"), "{row}");
}

// A refusal of everything ranks below the rule that is proposed for SSH, which
// opened it to every address. One of port 22 wins, and SSH was listed as open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_is_not_proposed_where_the_user_refuses_it() {
    use pb::Action::Deny;
    let mdns = [("mdns", pb::InboundFrom::LocalNetwork)];
    for (tag, refusal, others) in [
        ("in-deny-all", rule_in("shut", Deny, false, ""), &[][..]),
        ("in-deny-ssh", rule_in("no-ssh", Deny, true, ""), &mdns[..]),
    ] {
        let (asked, out) = switch_on(tag, with_rule(refusal), &["--yes"]).await;
        let (stdout, stderr) = texts(&out);
        assert!(out.status.success(), "{stderr}");
        assert_eq!(kept(&asked[0]), others, "{tag}");
        let closed = stdout.split("what is blocked").nth(1).unwrap();
        assert!(
            closed.contains("/usr/bin/sshd, uid 0, 22 tcp: your own rules refuse it"),
            "{stdout}"
        );
    }
    // The new rule would open nothing.
    let refusal = rule_in("no-ssh", Deny, true, "");
    let args = &["--yes", "--keep", "22=anywhere"];
    let (asked, out) = switch_on("in-deny-keep", with_rule(refusal), args).await;
    let (_, stderr) = texts(&out);
    assert_eq!(out.status.code(), Some(1));
    assert!(asked.is_empty());
    assert!(stderr.contains("your rule \"no-ssh\" refuses"), "{stderr}");
    assert!(stderr.contains("disable id-of-no-ssh"), "{stderr}");
    // It wins over this one, for the local network until the user says more.
    let refusal = rule_in("shut", Deny, false, "");
    let args = &["--yes", "--keep", "22"];
    let (asked, _) = switch_on("in-deny-all-keep", with_rule(refusal), args).await;
    assert_eq!(kept(&asked[0]), [("ssh", pb::InboundFrom::LocalNetwork)]);
}

// "SSH from my office" must not become "SSH from anywhere".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_rule_has_decided_is_not_proposed_again() {
    let office = rule_in("office", pb::Action::Allow, true, FROM_THE_OFFICE);
    let (asked, out) = switch_on("in-office", with_rule(office), &["--yes"]).await;
    let (stdout, _) = texts(&out);
    assert_eq!(
        kept(&asked[0]),
        [("mdns", pb::InboundFrom::LocalNetwork)],
        "{stdout}"
    );
    assert!(
        stdout.contains("22 tcp: open in part (by your rules)"),
        "{stdout}"
    );
    // The person connected to it is not from the office.
    let lost = stdout.split("could not connect again").nth(1).unwrap();
    assert!(lost.contains("203.0.113.9 -> :22"), "{stdout}");
}

// The guide has the administrator move sshd with their session open on 22. They
// read that they could not connect again, with the new port open to everybody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_on_the_port_that_sshd_has_left_comes_back_on_the_new_one() {
    for (args, is_lost) in [
        (&["--yes"][..], false),
        (&["--yes", "--keep", "2222=local"], true),
    ] {
        let mut fake = with_inbound();
        let list = fake.listening.as_mut().unwrap();
        let ssh = list.listeners.iter_mut().find(|l| l.id == "ssh").unwrap();
        ssh.ports[0].port = 2222;
        list.sessions.retain(|session| session.listener_id == "ssh");
        list.sessions[0].listener_id.clear();
        let (_, out) = switch_on("in-moved", fake, args).await;
        let (stdout, _) = texts(&out);
        assert!(stdout.contains("2222 tcp: open to"), "{stdout}");
        let said = stdout.contains("could not connect again");
        assert_eq!(said, is_lost, "{stdout}");
    }
}

// `--yes` is for the list. This can lock somebody out for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_way_in_that_would_close_is_accepted_by_name_only() {
    let fake = || FakeDaemon {
        losses: vec![ssh_loss()],
        ..with_inbound()
    };
    let args = &["--yes", "--no-default-keep"];
    let (asked, out) = switch_on("in-loss", fake(), args).await;
    let (stdout, stderr) = texts(&out);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(asked.len(), 1, "not asked again");
    assert!(stdout.contains("whoever no rule lets in"), "{stdout}");
    // `--keep 22` is refused when sshd listens on another port as well.
    assert!(
        stdout.contains("sudo cfc rules add --name ssh-22 --direction in --protocol tcp"),
        "{stdout}"
    );
    assert!(!stdout.contains("now blocked"), "{stdout}");
    assert!(stderr.contains("--accept-loss ssh-22"), "{stderr}");

    let args = &["--yes", "--no-default-keep", "--json"];
    let (_, out) = switch_on("in-loss-json", fake(), args).await;
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["changed"], false);
    assert_eq!(v["inbound"]["state"], "off");
    assert_eq!(v["losses"][0]["id"], "ssh-22");

    // sshd was started after the list was read, and the daemon can tell.
    let shown = [22, 139, 445, 8000, 8001, 8096, 22_000];
    assert_eq!(asked[0].shown_tcp_ports, shown);
    const RULE: &str = "sudo cfc rules add --name ssh-2222 --direction in --protocol tcp \
                        --dst-port 2222 --src-net any";
    // The same command again would have closed a port that is not proposed:
    // with --yes nobody reads the new list.
    let first = format!(
        "cfc: nothing was changed. SSH on port 2222 was not in the list. To keep it open, add its \
         rule first ({RULE}). To switch on anyway, add --accept-loss ssh-2222"
    );
    for args in [&["--yes"][..], &["--yes", "--json"]] {
        let late = FakeDaemon {
            losses: vec![late_loss()],
            ..with_inbound()
        };
        let (_, out) = switch_on("in-loss-late", late, args).await;
        let (stdout, stderr) = texts(&out);
        assert_eq!(stderr.trim(), first);
        assert!(!stdout.contains("same command"), "{stdout}");
        let keep = format!("This keeps it open to every address: {RULE}");
        assert_eq!(stdout.contains(&keep), args.len() == 1, "{stdout}");
    }

    // sshd is enabled and does not run: nobody knows its port.
    let mut unknown = fake();
    (unknown.losses[0].id, unknown.losses[0].port) = ("ssh-unknown".into(), 0);
    let (_, out) = switch_on("in-loss-unknown", unknown, &["--yes"]).await;
    let (stdout, stderr) = texts(&out);
    assert!(stdout.contains("its port was not found"), "{stdout}");
    assert!(stdout.contains("sudo systemctl start sshd"), "{stdout}");
    assert!(stdout.contains("on 127.0.0.1 only, nothing closes"));
    assert!(!stdout.contains("port 0"), "{stdout}");
    assert!(stderr.contains("--accept-loss ssh-unknown"), "{stderr}");

    let args = &["--yes", "--no-default-keep", "--accept-loss", "ssh-22"];
    let (asked, out) = switch_on("in-loss-accepted", fake(), args).await;
    assert!(out.status.success(), "{:?}", texts(&out));
    assert_eq!(asked[0].accept_loss, ["ssh-22"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_that_failed_is_not_announced() {
    // The daemon refused, in its own words.
    let refused = FakeDaemon {
        switch_error: Some((
            tonic::Code::FailedPrecondition,
            "a program of the list is gone",
        )),
        ..with_inbound()
    };
    let (_, out) = switch_on("in-refused", refused, &["--yes"]).await;
    let (stdout, stderr) = texts(&out);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr.trim(), "cfc: a program of the list is gone");
    assert!(!stdout.contains("now blocked"), "{stdout}");

    // Nobody knows what it did.
    let lost = FakeDaemon {
        switch_error: Some((tonic::Code::Internal, "panicked")),
        ..with_inbound()
    };
    let (_, out) = switch_on("in-lost", lost, &["--yes"]).await;
    let (_, stderr) = texts(&out);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr.trim(),
        "cfc: the switch for incoming connections failed: panicked; cfc inbound says what is in \
         force now"
    );

    // No error, and the kernel says something else.
    for (args, state, says) in [
        (
            &["inbound", "on", "--yes"][..],
            pb::InboundState::Off,
            "NOT filtered",
        ),
        (&["inbound", "off"], pb::InboundState::On, "now: filtered"),
    ] {
        let fake = FakeDaemon {
            after_switch: Some(state),
            ..with_inbound()
        };
        let (out, _) = run_against("in-other", fake, args).await;
        let (stdout, stderr) = texts(&out);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(stderr.contains(says), "{stderr}");
        assert!(!stdout.contains("now blocked"), "{stdout}");
        assert!(!stdout.contains("no longer filtered"), "{stdout}");
    }

    // The list was not complete: who would be cut off is not known.
    let mut unread = with_inbound();
    unread.listening.as_mut().unwrap().incomplete = true;
    let (asked, out) = switch_on("in-unread", unread, &["--yes"]).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(asked.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn off_needs_no_question_and_reports_what_the_kernel_does() {
    let fake = with_inbound();
    let switches = fake.switches.clone();
    let (out, _) = run_against("in-off", fake, &["inbound", "off"]).await;
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "{stderr}");
    assert!(stdout.contains("no longer filtered"), "{stdout}");
    assert_eq!(
        *switches.lock().unwrap(),
        [pb::SetInboundRequest::default()]
    );

    let (out, _) = run_against("in-off-json", with_inbound(), &["inbound", "off", "--json"]).await;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["inbound"]["state"], "off");

    // Off, on a computer whose /etc cannot be written: not "the switch failed".
    let until_boot = || {
        let error = "nothing is filtered now, but incoming connections may be filtered again at \
                     the next boot: read-only";
        let mut fake = with_inbound();
        fake.inbound.as_mut().unwrap().on_at_boot = true;
        fake.switch_error = Some((tonic::Code::Internal, error));
        fake
    };
    let (out, _) = run_against("in-off-half", until_boot(), &["inbound", "off"]).await;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        texts(&out).1.trim(),
        "cfc: incoming connections are no longer filtered, but the next boot may filter them \
         again: read-only"
    );
    let args = &["inbound", "off", "--json"];
    let (out, _) = run_against("in-off-half-json", until_boot(), args).await;
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        (&v["changed"], &v["inbound"]["on_at_boot"]),
        (&true.into(), &true.into())
    );
}

/// Both ends of a new terminal: ours, and the one for `cfc`.
fn new_terminal() -> (std::fs::File, std::os::fd::OwnedFd) {
    use std::os::fd::{FromRawFd, OwnedFd};
    let (mut ours, mut theirs) = (-1, -1);
    // SAFETY: openpty fills in both descriptors; the name, the mode and the
    // size are optional.
    let opened = unsafe {
        libc::openpty(
            &mut ours,
            &mut theirs,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(opened, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: both were just opened and belong to nobody else.
    unsafe {
        (
            OwnedFd::from_raw_fd(ours).into(),
            OwnedFd::from_raw_fd(theirs),
        )
    }
}

/// Runs `cfc` on a terminal, for what it reads and what it prints, and types
/// the second text of each pair once the first is on the screen. The output
/// has the screen as its stdout.
fn on_a_terminal(args: &[&str], typed: &[(&str, &str)], ssh: bool) -> std::process::Output {
    use std::io::{Read, Write};
    let (mut terminal, theirs) = new_terminal();
    let mut cfc = std::process::Command::new(env!("CARGO_BIN_EXE_cfc"));
    if ssh {
        cfc.env("SSH_CONNECTION", "203.0.113.9 50000 192.0.2.1 22");
    }
    let mut child = cfc
        .args(args)
        .stdin(theirs.try_clone().unwrap())
        .stdout(theirs)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("running cfc");
    // The last copy of its end: reading fails once cfc is gone.
    drop(cfc);
    let killer = child.id() as i32;
    let (done, ended) = std::sync::mpsc::channel::<()>();
    let watchdog = std::thread::spawn(move || {
        if ended.recv_timeout(Duration::from_secs(20)).is_err() {
            // SAFETY: the child has not been waited for yet.
            unsafe { libc::kill(killer, libc::SIGKILL) };
        }
    });
    let (mut screen, mut read_up_to) = (Vec::new(), 0);
    let mut typed = typed.iter().peekable();
    let mut bytes = [0; 4096];
    while let Ok(n @ 1..) = terminal.read(&mut bytes) {
        screen.extend_from_slice(&bytes[..n]);
        let new = String::from_utf8_lossy(&screen[read_up_to..]).into_owned();
        if let Some((_, keys)) = typed.next_if(|(wait_for, _)| new.contains(wait_for)) {
            read_up_to = screen.len();
            terminal.write_all(keys.as_bytes()).unwrap();
        }
    }
    let _ = done.send(());
    watchdog.join().unwrap();
    let mut stderr = Vec::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();
    let status = child.wait().unwrap();
    screen.retain(|byte| *byte != b'\r');
    assert!(
        typed.next().is_none(),
        "{}",
        String::from_utf8_lossy(&screen)
    );
    std::process::Output {
        status,
        stdout: screen,
        stderr,
    }
}

/// `cfc prompts --count 1` on a terminal, against `fake`.
async fn answer_on_a_terminal(
    tag: &str,
    fake: FakeDaemon,
    typed: &'static [(&'static str, &'static str)],
) -> (Vec<Verdict>, std::process::Output) {
    let path = socket_path(tag);
    let verdicts = fake.verdicts.clone();
    let server = serve(path.clone(), fake).await;
    let sock = path.to_string_lossy().into_owned();
    let out = tokio::task::spawn_blocking(move || {
        let args = ["--socket", &sock, "prompts", "--count", "1"];
        on_a_terminal(&args, typed, false)
    });
    let out = out.await.unwrap();
    server.abort();
    let _ = std::fs::remove_file(&path);
    let got = verdicts.lock().unwrap().clone();
    (got, out)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_a_terminal_only_a_yes_switches_on() {
    async fn answered(
        typed: &'static [(&'static str, &'static str)],
        ssh: bool,
    ) -> (Vec<pb::SetInboundRequest>, std::process::Output) {
        answered_about(ssh_loss(), typed, ssh).await
    }
    async fn answered_about(
        loss: pb::InboundLoss,
        typed: &'static [(&'static str, &'static str)],
        ssh: bool,
    ) -> (Vec<pb::SetInboundRequest>, std::process::Output) {
        let fake = FakeDaemon {
            losses: vec![loss],
            ..with_inbound()
        };
        let switches = fake.switches.clone();
        let path = socket_path("in-tty");
        let server = serve(path.clone(), fake).await;
        let sock = path.to_string_lossy().into_owned();
        let out = tokio::task::spawn_blocking(move || {
            on_a_terminal(&["--socket", &sock, "inbound", "on"], typed, ssh)
        });
        let out = out.await.unwrap();
        server.abort();
        let _ = std::fs::remove_file(&path);
        let asked = switches.lock().unwrap().clone();
        (asked, out)
    }

    const LIST: &str = "Switch on? [y/N]";
    const LOSS: &str = "Switch on anyway? [y/N]";
    let no: [&[_]; 3] = [&[(LIST, "n\n")], &[(LIST, "\n")], &[(LIST, "yep\n")]];
    for no in no {
        let (asked, out) = answered(no, false).await;
        let (stdout, stderr) = texts(&out);
        assert_eq!(out.status.code(), Some(1), "{no:?}: {stderr}");
        assert!(asked.is_empty(), "{no:?}");
        assert!(stdout.contains("what is blocked until you allow it"));
        assert!(stdout.contains("/usr/bin/syncthing, uid 1000"), "{stdout}");
    }
    // Yes to the list, no to the loss.
    const NOT_THAT: &[(&str, &str)] = &[(LIST, "y\n"), (LOSS, "n\n")];
    let (asked, out) = answered(NOT_THAT, false).await;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(asked.len(), 1);
    assert!(!texts(&out).1.contains("again"), "{:?}", texts(&out));
    // Of a port that the list did not have: whoever is asked reads the next one.
    let (_, out) = answered_about(late_loss(), NOT_THAT, false).await;
    let again = "Run the same command again to have the port in the list. To switch on anyway, \
                 add --accept-loss ssh-2222";
    assert!(texts(&out).1.contains(again), "{:?}", texts(&out));
    // Yes to both.
    let (asked, out) = answered(&[(LIST, "y\n"), (LOSS, "yes\n")], true).await;
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[1].accept_loss, ["ssh-22"]);
    assert_eq!(kept(&asked[0]), kept(&asked[1]));
    assert!(stdout.contains("now blocked unless"), "{stdout}");
    assert!(stderr.contains("Open a second connection"), "{stderr}");
}

/// 192.168.1.20 on the local network, or an address of the internet, connects
/// to port 8000 of the program.
fn incoming(local: bool) -> pb::ConnectionInfo {
    pb::ConnectionInfo {
        direction: pb::Direction::Inbound as i32,
        protocol: pb::Protocol::Tcp as i32,
        src_ip: if local { "192.168.1.20" } else { "203.0.113.9" }.into(),
        src_port: 50_000,
        dst_ip: "192.168.1.2".into(),
        dst_port: 8000,
        peer_is_local: local,
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_question_about_an_incoming_connection_says_who_and_takes_who_may_connect() {
    use pb::{Action, Duration as Lasts, InboundFrom};
    let asked = |local| FakeDaemon {
        incoming: Some(incoming(local)),
        ..with_inbound()
    };
    const WHO: &str = "let in: [1]";
    const REFUSE: &str = "refuse: [1]";
    type Typed = &'static [(&'static str, &'static str)];
    let cases: [(Typed, _, _, _); 7] = [
        (
            &[(ANSWER, "a"), (WHO, "1")],
            Action::Allow,
            Lasts::Once,
            InboundFrom::Unspecified,
        ),
        (
            &[(ANSWER, "a"), (WHO, "2")],
            Action::Allow,
            Lasts::Always,
            InboundFrom::LocalNetwork,
        ),
        (
            &[(ANSWER, "a"), (WHO, "3")],
            Action::Allow,
            Lasts::Always,
            InboundFrom::Anywhere,
        ),
        (
            &[(ANSWER, "d"), (REFUSE, "1")],
            Action::Deny,
            Lasts::Once,
            InboundFrom::Unspecified,
        ),
        (
            &[(ANSWER, "d"), (REFUSE, "3")],
            Action::Deny,
            Lasts::Always,
            InboundFrom::Anywhere,
        ),
        (
            &[(ANSWER, "r"), (REFUSE, "3")],
            Action::Reject,
            Lasts::Always,
            InboundFrom::Anywhere,
        ),
        (
            &[(ANSWER, "b")],
            Action::Deny,
            Lasts::Once,
            InboundFrom::Unspecified,
        ),
    ];
    for (typed, action, lasts, from) in cases {
        let fake = asked(true);
        let subscriptions = fake.subscriptions.clone();
        let (got, out) = answer_on_a_terminal("in-prompt", fake, typed).await;
        let (stdout, stderr) = texts(&out);
        assert!(out.status.success(), "{typed:?}: {stderr}");
        assert!(subscriptions.lock().unwrap()[0].inbound);
        for line in [
            "prompt 42: curl is receiving a connection",
            "from     192.168.1.20 (on the local network)",
            "to port  8000 tcp",
        ] {
            assert!(stdout.contains(line), "{line:?} in:\n{stdout}");
        }
        assert_eq!(got.len(), 1, "{typed:?}: {got:?}");
        assert_eq!(got[0].action, action as i32, "{typed:?}");
        assert_eq!(got[0].duration, lasts as i32, "{typed:?}");
        assert_eq!(got[0].inbound_from, from, "{typed:?}");
        assert_eq!(got[0].keep_quiet, typed[0].1 == "b");
        // A scope from here would say nothing of the direction, and that means
        // outgoing.
        assert!(got[0].scope.is_none(), "{typed:?}");
    }

    let typed = &[(ANSWER, "a"), (WHO, "2")];
    let (_, out) = answer_on_a_terminal("in-outside", asked(false), typed).await;
    let (stdout, _) = texts(&out);
    assert!(stdout.contains("(not on the local network)"), "{stdout}");
    assert!(stdout.contains("so it stays refused"), "{stdout}");
}

/// The first question of `cfc prompts`.
const ANSWER: &str = "answer: [a]llow";

// "a", "3", "2" allowed a program to connect out, always. In a file or a pipe
// of such answers the first two let every address in, and the other machine
// chooses when its question comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_from_a_pipe_never_let_another_machine_in() {
    let stranger = pb::PromptEvent {
        prompt_id: "in".into(),
        connection: Some(incoming(false)),
        deadline_unix_ms: chrono::Utc::now().timestamp_millis() + 60_000,
        waiting_connections: 1,
        ..Default::default()
    };
    // One that is sent all the same, between two outgoing ones.
    let fake = FakeDaemon {
        after_first_prompt: vec![stranger],
        prompts: 2,
        ..with_inbound()
    };
    let subscriptions = fake.subscriptions.clone();
    let keys = Some("a\n3\n2\na\n3\n2\n");
    let (got, out) = run_prompts("in-pipe", fake, &["--count", "2"], keys).await;
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "{stderr}");
    assert!(!subscriptions.lock().unwrap()[0].inbound);
    let answered: Vec<_> = got.iter().map(|v| v.prompt_id.as_str()).collect();
    assert_eq!(answered, ["42", "43"], "{stdout}");
    for verdict in &got {
        assert_eq!(verdict.inbound_from, pb::InboundFrom::Unspecified);
        assert_eq!(verdict.scope.as_ref().unwrap().exe_path, "/usr/bin/curl");
    }
    assert!(stdout.contains("not asked about here"), "{stdout}");
}

// The daemon holds a connection open for whoever says they can answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watcher_is_not_somebody_to_ask_about_incoming_connections() {
    let fake = with_inbound();
    let subscriptions = fake.subscriptions.clone();
    let args = &["--json", "--count", "1"];
    let (_, out) = run_prompts("in-watch", fake, args, None).await;
    assert!(out.status.success());
    assert!(!subscriptions.lock().unwrap()[0].inbound);
}

// "allow -> 42" was printed whenever the answer reached the daemon, and here
// that lets nobody in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_allow_whose_rule_was_not_stored_is_not_called_an_allow() {
    let fake = FakeDaemon {
        incoming: Some(incoming(true)),
        rule_persist_fails: true,
        ..with_inbound()
    };
    let typed = &[(ANSWER, "a"), ("let in: [1]", "2")];
    let (_, out) = answer_on_a_terminal("in-unsaved", fake, typed).await;
    let (stdout, stderr) = texts(&out);
    assert!(stderr.contains("disk full"), "{stderr}");
    assert!(!stdout.contains("allow -> 42"), "{stdout}");
}

// The daemon keeps the prompt open when it refuses an answer with a reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prompt_whose_answer_was_refused_with_a_reason_is_asked_again() {
    let reason = "the rule \"smb\" lets some machines reach tcp/445";
    let fake = FakeDaemon {
        incoming: Some(incoming(true)),
        verdict_error: Some((None, tonic::Code::FailedPrecondition, reason)),
        ..with_inbound()
    };
    let typed = &[(ANSWER, "d"), ("refuse: [1]", "3"), (ANSWER, "s")];
    let (got, out) = answer_on_a_terminal("in-again", fake, typed).await;
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(got.len(), 1);
    assert!(stdout.contains(&format!("refused: {reason}")), "{stdout}");
    assert_eq!(stdout.matches("prompt 42").count(), 2, "{stdout}");
    assert!(stdout.contains("skipped"), "{stdout}");
}

// An unattended "allow" would open each program to whoever knocks first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_modes_never_ask_for_or_answer_an_incoming_connection() {
    for args in [
        &["--auto-allow", "--count", "1"][..],
        &["--auto-deny", "--count", "1"],
    ] {
        // One that is sent all the same, and then an outgoing one.
        let fake = FakeDaemon {
            after_first_prompt: vec![pb::PromptEvent {
                prompt_id: "in".into(),
                connection: Some(incoming(true)),
                deadline_unix_ms: chrono::Utc::now().timestamp_millis() + 60_000,
                last_joined_unix_ms: chrono::Utc::now().timestamp_millis() + 60_000,
                waiting_connections: 1,
                ..Default::default()
            }],
            prompts: 2,
            ..with_inbound()
        };
        let subscriptions = fake.subscriptions.clone();
        let args: &'static [&'static str] = Vec::from(args).leak();
        let args: &'static [&'static str] = [&args[..2], &["2"]].concat().leak();
        let (got, out) = run_prompts("in-auto", fake, args, None).await;
        assert!(out.status.success());
        assert!(!subscriptions.lock().unwrap()[0].inbound);
        let answered: Vec<_> = got.iter().map(|v| v.prompt_id.as_str()).collect();
        assert_eq!(answered, ["42", "43"], "{args:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowing_a_blocked_service_takes_who_may_connect() {
    let blocked = || {
        let mut samba = blocked_program("1f0a5c7e-1111", "/usr/bin/smbd");
        samba.direction = pb::Direction::Inbound as i32;
        samba.owner = pb::ListenerOwner::System as i32;
        samba.cannot_allow_program = true;
        samba.cannot_block_program = true;
        samba.reason = pb::BlockedReason::NeverAsked as i32;
        samba.targets[0].ip = "192.168.1.20".into();
        samba.targets[0].port = 445;
        let mut fake = with_inbound();
        fake.inbound.as_mut().unwrap().other_input_filters = vec!["ufw".into()];
        fake.blocked = vec![samba];
        fake
    };
    let (out, _) = run_against("in-blocked", blocked(), &["blocked"]).await;
    let (stdout, _) = texts(&out);
    assert!(stdout.contains("tcp :445 from 192.168.1.20"), "{stdout}");
    assert!(stdout.contains("/usr/bin/smbd (by port)"), "{stdout}");

    let fake = blocked();
    let decisions = fake.decisions.clone();
    let (out, _) = run_against("in-blocked-who", fake, &["blocked", "allow", "1f0a"]).await;
    assert_eq!(out.status.code(), Some(2));
    assert!(texts(&out).1.contains("--from local"));
    assert!(decisions.lock().unwrap().is_empty());

    let fake = blocked();
    let decisions = fake.decisions.clone();
    let args = &["blocked", "allow", "1f0a", "--from", "local"];
    let (out, _) = run_against("in-blocked-allow", fake, args).await;
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(
        decisions.lock().unwrap()[0].inbound_from(),
        pb::InboundFrom::LocalNetwork
    );
    assert!(
        stdout.contains("the local network can reach port 445 tcp"),
        "{stdout}"
    );
    assert!(stdout.contains("ufw also filters"), "{stdout}");
}

/// Samba, refused to 192.168.1.20 while the filtering was in this state.
fn refused_samba(state: pb::InboundState) -> FakeDaemon {
    let mut samba = blocked_program("1f0a5c7e-1111", "/usr/bin/smbd");
    samba.direction = pb::Direction::Inbound as i32;
    samba.owner = pb::ListenerOwner::System as i32;
    samba.cannot_allow_program = true;
    samba.cannot_block_program = true;
    samba.reason = pb::BlockedReason::NeverAsked as i32;
    samba.targets[0].port = 445;
    let mut fake = with_inbound();
    fake.inbound.as_mut().unwrap().state = state as i32;
    fake.blocked = vec![samba];
    fake
}

// "no other machine can reach port 445" with exit code 0, while the kernel let
// every machine in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_promises_nothing_while_nothing_is_filtered() {
    use pb::InboundState::{DropsAll, Off, On, Unknown};
    let block = &["blocked", "block", "1f0a"];
    for state in [On, DropsAll] {
        let (out, _) = run_against("in-shut", refused_samba(state), block).await;
        let (stdout, stderr) = texts(&out);
        assert!(out.status.success(), "{stderr}");
        assert!(
            stdout.contains("no other machine can reach port 445 tcp"),
            "{stdout}"
        );
        assert!(!stdout.contains("warning"), "{stdout}");
        let (out, _) = run_against("in-shut-list", refused_samba(state), &["blocked"]).await;
        assert!(!texts(&out).0.contains("were refused before"));
    }
    for (state, says) in [
        (Off, "NOT filtered, so every machine still gets in"),
        (Unknown, "is unknown, so every machine may still get in"),
    ] {
        let (out, _) = run_against("in-open", refused_samba(state), block).await;
        let (stdout, _) = texts(&out);
        assert!(!stdout.contains("no other machine"), "{stdout}");
        assert!(
            stdout.contains("stored a rule that refuses port 445 tcp"),
            "{stdout}"
        );
        assert!(stdout.contains(says), "{stdout}");
        let (out, _) = run_against("in-open-list", refused_samba(state), &["blocked"]).await;
        let (stdout, _) = texts(&out);
        assert!(stdout.contains("were refused before"), "{stdout}");
        assert!(stdout.contains(says), "{stdout}");
    }
    let json = &["blocked", "block", "1f0a", "--json"];
    let (out, _) = run_against("in-open-json", refused_samba(Off), json).await;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["inbound_state"], "off");
    assert_eq!(v["by_port"], true);
}

// Two programs of one person hold the socket: the daemon blocks the port.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_names_what_its_rule_is_about() {
    let samba = |by_port| {
        let mut fake = refused_samba(pb::InboundState::On);
        fake.blocked[0].owner = pb::ListenerOwner::Self_ as i32;
        fake.blocked[0].cannot_block_program = by_port;
        fake
    };
    let block = &["blocked", "block", "1f0a"];
    let (out, _) = run_against("in-shared-list", samba(true), &["blocked"]).await;
    assert!(texts(&out).0.contains("/usr/bin/smbd (by port)"));
    let (out, _) = run_against("in-shared", samba(true), block).await;
    let (stdout, _) = texts(&out);
    assert!(
        stdout.contains("can reach port 445 tcp, whatever program listens there"),
        "{stdout}"
    );
    let (out, _) = run_against("in-own", samba(false), block).await;
    let (stdout, _) = texts(&out);
    assert!(stdout.contains("can reach /usr/bin/smbd (rule"), "{stdout}");
}
