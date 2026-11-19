// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 SerenIT ApS and Prompted EV

//! The platform channel (D-082, 0.4 box slice 2), against a stand-in
//! platform and the Entra stand-in: a sign-in checks in, a new config is put
//! in force in place, cached, and recorded; one that would not load is
//! refused and the config in force stays; without a platform nothing calls.
//! Slice 4: the records go to it after a check-in, numbered without gaps,
//! from where it stopped.

use std::sync::{Arc, Mutex};

use axum::routing::post;
use axum::Router;
use serde_json::{json, Value};
use sluse_gate_core::app::Core;
use sluse_gate_core::audit::MemorySink;
use sluse_gate_core::entra::Entra;
use sluse_gate_core::platform::{check_in, Live};
use sluse_gate_core::{control, preflight, scope};
use sluse_proto::platform::{CheckinRequest, CheckinResponse, RecordsRequest, RecordsResponse, SequencedRecord};
use sluse_proto::{ContentHash, Op, Outcome};

#[path = "support/entra_mock.rs"]
mod entra_mock;

const SCOPE: &str = "api://5d2c4b1e-0000-4000-8000-000000000001/.default";

/// What the stand-in platform answers, and what it was asked.
#[derive(Default)]
struct Platform {
    answer: Mutex<Option<String>>,
    asked: Mutex<Vec<(String, CheckinRequest)>>,
    /// The records stored, in order.
    stored: Mutex<Vec<SequencedRecord>>,
    /// Store at most this many more, then answer what is stored.
    room: Mutex<Option<usize>>,
    /// Answer 500 to records.
    records_down: std::sync::atomic::AtomicBool,
    /// Answer a check-in with this status and no body.
    refuse: Mutex<Option<u16>>,
}

async fn platform(p: Arc<Platform>) -> String {
    let r = p.clone();
    let app = Router::new().route(
        sluse_proto::platform::route::RECORDS,
        post(move |axum::Json(req): axum::Json<RecordsRequest>| {
            let p = r.clone();
            async move {
                if p.records_down.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
                }
                assert_eq!(req.box_id.as_str(), "box-platform-test");
                let mut stored = p.stored.lock().unwrap();
                let mut room = p.room.lock().unwrap();
                for r in req.records {
                    let next = stored.last().map_or(1, |s| s.seq + 1);
                    if r.seq < next || room.is_some_and(|n| n == 0) {
                        continue;
                    }
                    assert_eq!(r.seq, next, "no gaps");
                    stored.push(r);
                    if let Some(n) = room.as_mut() {
                        *n -= 1;
                    }
                }
                Ok(axum::Json(RecordsResponse { stored: stored.last().map_or(0, |s| s.seq) }))
            }
        }),
    ).route(
        sluse_proto::platform::route::CHECKIN,
        post(move |headers: axum::http::HeaderMap, axum::Json(req): axum::Json<CheckinRequest>| {
            let p = p.clone();
            async move {
                if let Some(code) = *p.refuse.lock().unwrap() {
                    return Err(axum::http::StatusCode::from_u16(code).unwrap());
                }
                let bearer = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
                let answer = p.answer.lock().unwrap().clone();
                let unchanged = answer.as_ref().is_none_or(|c| ContentHash::of(c.as_bytes()) == req.config_version);
                p.asked.lock().unwrap().push((bearer, req));
                Ok(axum::Json(match answer {
                    Some(config) if !unchanged => CheckinResponse::Config { config },
                    _ => CheckinResponse::Unchanged,
                }))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

fn authored(scope: &str, platform: bool) -> String {
    let mut source = entra_mock::sharepoint_source();
    source["scope"] = json!([scope]);
    let mut v = json!({
        "schemaVersion": 4,
        "sources": [source],
        "volume": { "admissions": 25, "windowSeconds": 60 },
        "entra": entra_mock::entra_block(),
    });
    if platform {
        v["platform"] = json!({ "url": "https://sluse.contoso.example", "scope": SCOPE });
    }
    serde_json::to_string_pretty(&v).unwrap()
}

struct Fx {
    dir: tempfile::TempDir,
    live: Arc<Live>,
    sink: Arc<MemorySink>,
    stand_in: entra_mock::Running,
    platform: Arc<Platform>,
    /// The stand-in platform's address.
    at: String,
}

async fn fx(with_platform: bool) -> Fx {
    let stand_in = entra_mock::start().await;
    let p = Arc::new(Platform::default());
    let at = platform(p.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let device = json!({
        "boxId": "box-platform-test",
        "environment": "demo",
        "gate": {
            "listen": "127.0.0.1:7580", "url": "https://127.0.0.1:7580",
            "certPath": "certs/core.pem", "keyPath": "certs/core.key",
            "clientCaPath": "certs/client-ca.pem",
            "certPin": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        },
        "endpoint": { "clientCertPath": "c.pem", "clientKeyPath": "c.key" },
        "artifacts": "artifacts", "workspace": "workspace", "journalDir": "journal",
        "audit": { "sink": "jsonl", "path": "audit/core.jsonl" }
    });
    let path = dir.path().join("demo.json");
    std::fs::write(&path, authored("In-Scope", with_platform)).unwrap();
    std::fs::write(sluse_proto::config::device_path(&path), serde_json::to_vec(&device).unwrap()).unwrap();
    let loaded = sluse_proto::config::load(&path).unwrap();
    let compiled = scope::compile(&loaded).unwrap();
    let posture = preflight::run(&loaded, preflight::CertCheck::Ok { pin: ContentHash::of(b"x") });
    let base = stand_in.base.clone();
    let entra = Entra::new(loaded.config.entra.as_ref().unwrap(), &base, &format!("{base}/v1.0")).unwrap();
    let sink = Arc::new(MemorySink::new());
    let core = Arc::new(Core::new(loaded, compiled, sink.clone(), posture).with_entra(Some(entra)).with_spool());
    let live = Live::at(core, None, Some(at.clone()));
    Fx { dir, live, sink, stand_in, platform: p, at }
}

impl Fx {
    async fn sign_in(&self) {
        let line = serde_json::to_string(&self.stand_in.alice()).unwrap();
        control::run(self.live.clone(), format!("{line}\n").as_bytes()).await;
    }

    fn checkins(&self) -> Vec<sluse_proto::AuditRecord> {
        self.sink.records().into_iter().filter(|r| r.op == Op::Checkin).collect()
    }

    /// A list of the SharePoint source, as the box asks it: the status and
    /// the reason code.
    async fn list(&self) -> (u16, String) {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;
        let send = |req: Request<Body>| async {
            let res = self.live.router().oneshot(req).await.unwrap();
            let status = res.status().as_u16();
            let body = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
            (status, serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null))
        };
        let (_, health) = send(Request::get("/v1/health").body(Body::empty()).unwrap()).await;
        let session = health["sessionId"].as_str().unwrap().to_owned();
        let (status, body) = send(
            Request::post("/v1/list")
                .header("content-type", "application/json")
                .header(sluse_proto::wire::header::SESSION, session)
                .body(Body::from(json!({ "path": "spo/In-Scope", "audience": "agent" }).to_string()))
                .unwrap(),
        )
        .await;
        (status, body["code"].as_str().unwrap_or("").to_owned())
    }

    /// The config the platform issued earlier, kept for Alice.
    fn keep(&self, config: &str) {
        let dir = self.dir.path().join("platform");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{}.json", entra_mock::ALICE)), config).unwrap();
    }
}

#[tokio::test]
async fn a_sign_in_checks_in_and_puts_the_platforms_config_in_force_in_place() {
    let fx = fx(true).await;
    let issued = authored("Out", true);
    *fx.platform.answer.lock().unwrap() = Some(issued.clone());
    let before = fx.live.core();

    fx.sign_in().await;

    // Asked as the person, for the platform's scope, with the config running.
    let asked = fx.platform.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert!(asked[0].0.starts_with(&format!("Bearer for-{SCOPE}")), "{}", asked[0].0);
    assert_eq!(asked[0].1.config_version, before.config_version());
    assert_eq!(asked[0].1.box_id.as_str(), "box-platform-test");

    // In force, and the sign-in kept: the same person, no second sign-in.
    let now = fx.live.core();
    assert_eq!(now.config_version(), ContentHash::of(issued.as_bytes()));
    assert_eq!(now.compiled.sources[0].remote.as_ref().unwrap()[0].rel, "Out");
    assert_eq!(now.entra.as_ref().unwrap().user().unwrap().name, "alice@contoso.example");
    assert!(Arc::ptr_eq(&now.sessions, &before.sessions), "the sessions are the run's");
    assert_eq!(before.compiled.sources[0].remote.as_ref().unwrap()[0].rel, "In-Scope", "a request already running keeps its config");

    // Cached for this person, and recorded under the new version.
    let cached = std::fs::read_to_string(fx.dir.path().join("platform").join(format!("{}.json", entra_mock::ALICE))).unwrap();
    assert_eq!(cached, issued);
    let recs = fx.checkins();
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!((recs[0].outcome, recs[0].config_version.clone()), (Outcome::Admitted, now.config_version()));
    assert_eq!(recs[0].hash, Some(now.config_version()));

    // The next check-in is told nothing changed, and records nothing.
    check_in(&fx.live).await;
    assert_eq!(fx.platform.asked.lock().unwrap().len(), 2);
    assert_eq!(fx.checkins().len(), 1);
}

#[tokio::test]
async fn a_config_that_would_not_load_is_refused_and_the_one_in_force_stays() {
    let fx = fx(true).await;
    let old = authored("Out", true).replace("\"schemaVersion\": 4", "\"schemaVersion\": 3");
    *fx.platform.answer.lock().unwrap() = Some(old.clone());
    let before = fx.live.core().config_version();

    fx.sign_in().await;

    assert_eq!(fx.live.core().config_version(), before);
    let recs = fx.checkins();
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!((recs[0].outcome, recs[0].reason.as_deref()), (Outcome::Refused, Some("CONFIG_REFUSED")));
    assert_eq!(recs[0].hash, Some(ContentHash::of(old.as_bytes())));
    assert!(!fx.dir.path().join("platform").join(format!("{}.json", entra_mock::ALICE)).exists(), "nothing cached");
}

#[tokio::test]
async fn another_registration_is_refused() {
    let fx = fx(true).await;
    let other = authored("Out", true).replace(entra_mock::CLIENT, "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee");
    *fx.platform.answer.lock().unwrap() = Some(other);
    fx.sign_in().await;
    let recs = fx.checkins();
    assert_eq!(recs[0].reason.as_deref(), Some("CONFIG_REFUSED"));
    assert!(recs[0].detail.as_deref().unwrap_or("").contains("another Sluse registration"), "{recs:?}");
}

/// A config of the platform's must name it, or the box would stop checking
/// in.
#[tokio::test]
async fn a_config_that_names_no_platform_is_refused() {
    let fx = fx(true).await;
    *fx.platform.answer.lock().unwrap() = Some(authored("Out", false));
    let before = fx.live.core().config_version();
    fx.sign_in().await;
    let recs = fx.checkins();
    assert_eq!(recs[0].reason.as_deref(), Some("CONFIG_REFUSED"));
    assert!(recs[0].detail.as_deref().unwrap_or("").contains("names no Sluse Platform"), "{recs:?}");
    assert_eq!(fx.live.core().config_version(), before);
}

/// D-081 point 5: the box as it was. A sign-in, no platform named, no call.
#[tokio::test]
async fn without_a_platform_nothing_calls() {
    let fx = fx(false).await;
    *fx.platform.answer.lock().unwrap() = Some(authored("Out", true));
    let before = fx.live.core().config_version();
    fx.sign_in().await;
    check_in(&fx.live).await;
    assert!(fx.platform.asked.lock().unwrap().is_empty());
    assert!(fx.checkins().is_empty());
    assert_eq!(fx.live.core().config_version(), before);
    assert_eq!(fx.live.core().entra.as_ref().unwrap().user().unwrap().name, "alice@contoso.example");
    assert!(!fx.dir.path().join("platform").exists(), "no spool");
}

#[tokio::test]
async fn a_platform_that_cannot_be_asked_is_recorded_and_changes_nothing() {
    let fx = fx(true).await;
    // Nothing listens there any more.
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let live = Live::at(fx.live.core(), None, Some(format!("http://127.0.0.1:{port}")));
    let line = serde_json::to_string(&fx.stand_in.alice()).unwrap();
    control::run(live.clone(), format!("{line}\n").as_bytes()).await;
    let recs: Vec<_> = fx.sink.records().into_iter().filter(|r| r.op == Op::Checkin).collect();
    assert_eq!((recs.len(), recs[0].outcome, recs[0].reason.as_deref()), (1, Outcome::Error, Some("SOURCE_UNAVAILABLE")));
    assert_eq!(live.core().config_version(), fx.live.core().config_version());
}

/// D-081 point 7: with a platform named, nothing is served before a config
/// of the platform's is in force, and the refusal says why.
#[tokio::test]
async fn nothing_is_served_until_the_platforms_config_is_in_force() {
    let fx = fx(true).await;
    assert_eq!(fx.list().await, (503, "PLATFORM_PENDING".into()), "before the sign-in");
    let recs: Vec<_> = fx.sink.records().into_iter().filter(|r| r.op == Op::List).collect();
    assert_eq!((recs[0].outcome, recs[0].reason.as_deref()), (Outcome::Error, Some("PLATFORM_PENDING")));
    assert!(recs[0].detail.as_deref().unwrap().contains("no one is signed in"), "{recs:?}");

    // Signed in, the platform down, nothing kept: still nothing.
    let down = Live::at(fx.live.core(), None, Some("http://127.0.0.1:9".into()));
    let line = serde_json::to_string(&fx.stand_in.alice()).unwrap();
    control::run(down.clone(), format!("{line}\n").as_bytes()).await;
    assert!(down.core().platform_pending().unwrap().to_string().contains("has not answered"));

    // The platform answers: its config is in force, and the source serves.
    *fx.platform.answer.lock().unwrap() = Some(authored("In-Scope", true).replace("\"admissions\": 25", "\"admissions\": 30"));
    check_in(&fx.live).await;
    assert!(fx.live.core().platform_pending().is_none());
    assert_ne!(fx.list().await.1, "PLATFORM_PENDING");
}

/// The platform says the deployment's own config is the person's.
#[tokio::test]
async fn an_unchanged_answer_ends_the_wait_once() {
    let fx = fx(true).await;
    fx.sign_in().await;
    assert!(fx.live.core().platform_pending().is_none());
    check_in(&fx.live).await;
    let recs = fx.checkins();
    assert_eq!(recs.len(), 1, "recorded once: {recs:?}");
    assert!(recs[0].detail.as_deref().unwrap().contains("confirmed"), "{recs:?}");
}

/// D-081 point 7: the platform down at sign-in, the last config it issued for
/// this person is put in force from the computer.
#[tokio::test]
async fn the_platform_down_puts_the_last_config_it_issued_in_force() {
    let fx = fx(true).await;
    let kept = authored("Out", true);
    fx.keep(&kept);
    let down = Live::at(fx.live.core(), None, Some("http://127.0.0.1:9".into()));
    let line = serde_json::to_string(&fx.stand_in.alice()).unwrap();
    control::run(down.clone(), format!("{line}\n").as_bytes()).await;

    let now = down.core();
    assert_eq!(now.config_version(), ContentHash::of(kept.as_bytes()));
    assert!(now.platform_pending().is_none());
    let recs: Vec<_> = fx.sink.records().into_iter().filter(|r| r.op == Op::Checkin).collect();
    assert_eq!(recs.iter().map(|r| r.outcome).collect::<Vec<_>>(), [Outcome::Error, Outcome::Admitted], "{recs:?}");
    assert!(recs[1].detail.as_deref().unwrap().contains("last config"), "{recs:?}");
}

/// A kept config that no longer loads is refused, and nothing is served.
#[tokio::test]
async fn a_kept_config_that_no_longer_loads_is_refused() {
    let fx = fx(true).await;
    fx.keep("{ not json");
    let down = Live::at(fx.live.core(), None, Some("http://127.0.0.1:9".into()));
    let line = serde_json::to_string(&fx.stand_in.alice()).unwrap();
    control::run(down.clone(), format!("{line}\n").as_bytes()).await;
    assert!(down.core().platform_pending().is_some());
    let recs: Vec<_> = fx.sink.records().into_iter().filter(|r| r.op == Op::Checkin).collect();
    assert_eq!(recs.last().unwrap().reason.as_deref(), Some("CONFIG_REFUSED"));
    assert!(recs.last().unwrap().detail.as_deref().unwrap().contains("kept on this computer"), "{recs:?}");
}

impl Fx {
    fn sent(&self) -> Vec<SequencedRecord> {
        self.platform.stored.lock().unwrap().clone()
    }

    fn spooled(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("platform").join("records.jsonl")).unwrap_or_default()
    }
}

/// Slice 4: every record, those from before the sign-in too, reaches the
/// platform after the check-in, numbered from 1, and leaves the spool.
#[tokio::test]
async fn the_records_go_to_the_platform_after_a_check_in() {
    let fx = fx(true).await;
    fx.list().await;
    assert!(!fx.spooled().is_empty(), "kept while no one is signed in");
    fx.sign_in().await;

    let sent = fx.sent();
    assert_eq!(sent.iter().map(|r| r.seq).collect::<Vec<_>>(), (1..=sent.len() as u64).collect::<Vec<_>>());
    assert_eq!(sent.iter().map(|r| r.record.clone()).collect::<Vec<_>>(), fx.sink.records(), "each record, once, in order");
    assert_eq!(fx.spooled(), "", "what it stored leaves the spool");
}

/// Slice 4: a platform that stores part of a batch, then fails, gets the
/// rest from where it stopped, and nothing twice.
#[tokio::test]
async fn a_platform_that_stops_midway_gets_the_rest_from_where_it_stopped() {
    let fx = fx(true).await;
    fx.list().await;
    fx.list().await;
    *fx.platform.room.lock().unwrap() = Some(1);
    fx.sign_in().await;
    assert_eq!(fx.sent().len(), 1);

    // Down: the failure is recorded, and waits with the rest.
    *fx.platform.room.lock().unwrap() = None;
    fx.platform.records_down.store(true, std::sync::atomic::Ordering::Relaxed);
    check_in(&fx.live).await;
    assert_eq!(fx.sent().len(), 1);
    let failed = fx.sink.records().last().cloned().unwrap();
    assert_eq!((failed.op, failed.reason.as_deref()), (Op::Checkin, Some("SOURCE_UNAVAILABLE")));

    fx.platform.records_down.store(false, std::sync::atomic::Ordering::Relaxed);
    check_in(&fx.live).await;
    let sent = fx.sent();
    assert_eq!(sent.iter().map(|r| r.record.clone()).collect::<Vec<_>>(), fx.sink.records());
    assert_eq!(sent.last().unwrap().record, failed);
    assert_eq!(fx.spooled(), "");
}

/// Slice 4: the numbering carries on across a restart of Gate Core.
#[test]
fn the_spool_numbers_on_after_a_restart() {
    use sluse_gate_core::audit::AuditSink;
    use sluse_gate_core::platform::Spool;
    let dir = tempfile::tempdir().unwrap();
    let rec = || {
        sluse_proto::AuditRecord::new(
            sluse_proto::Writer::Core,
            sluse_proto::BoxId::new_unchecked("b"),
            sluse_proto::UserRef::os_process("me"),
            ContentHash::of(b"c"),
            sluse_proto::SessionId::new_unchecked("s"),
            Op::List,
            "p",
        )
    };
    let spool = Spool::open(dir.path(), Arc::new(MemorySink::new()));
    spool.write(&rec()).unwrap();
    spool.write(&rec()).unwrap();
    spool.stored(2);
    assert!(spool.batch(10).is_empty());

    let spool = Spool::open(dir.path(), Arc::new(MemorySink::new()));
    spool.write(&rec()).unwrap();
    assert_eq!(spool.batch(10).iter().map(|r| r.seq).collect::<Vec<_>>(), [3]);
}

/// Slice 5: the platform changes the person's config, and changes it back;
/// each is put in force in place, cached and recorded.
#[tokio::test]
async fn the_platform_changes_it_and_changes_it_back() {
    let fx = fx(true).await;
    let a = authored("Out", true);
    let b = authored("In-Scope", true).replace("\"admissions\": 25", "\"admissions\": 30");
    let mut versions = Vec::new();
    for (i, config) in [&a, &b, &a].into_iter().enumerate() {
        *fx.platform.answer.lock().unwrap() = Some(config.clone());
        if i == 0 { fx.sign_in().await } else { check_in(&fx.live).await }
        versions.push(fx.live.core().config_version());
        let kept = std::fs::read_to_string(fx.dir.path().join("platform").join(format!("{}.json", entra_mock::ALICE))).unwrap();
        assert_eq!(&kept, config);
    }
    assert_eq!(versions, [ContentHash::of(a.as_bytes()), ContentHash::of(b.as_bytes()), ContentHash::of(a.as_bytes())]);
    let recs = fx.checkins();
    assert_eq!(recs.iter().map(|r| r.outcome).collect::<Vec<_>>(), [Outcome::Admitted; 3], "{recs:?}");
    assert_eq!(recs.iter().map(|r| r.config_version.clone()).collect::<Vec<_>>(), versions);
    assert_eq!(fx.live.core().entra.as_ref().unwrap().user().unwrap().name, "alice@contoso.example", "no second sign-in");
}

/// Slice 5: a platform that refuses the check-in is recorded with what it
/// answered, and nothing changes; nothing is sent to it.
#[tokio::test]
async fn a_platform_that_refuses_is_recorded_and_changes_nothing() {
    let fx = fx(true).await;
    *fx.platform.answer.lock().unwrap() = Some(authored("Out", true));
    *fx.platform.refuse.lock().unwrap() = Some(403);
    let before = fx.live.core().config_version();
    fx.sign_in().await;
    let recs = fx.checkins();
    assert_eq!((recs.len(), recs[0].outcome, recs[0].reason.as_deref()), (1, Outcome::Error, Some("SOURCE_UNAVAILABLE")));
    assert!(recs[0].detail.as_deref().unwrap().contains("403"), "{recs:?}");
    assert_eq!(fx.live.core().config_version(), before);
    assert!(fx.live.core().platform_pending().is_some());
    assert!(fx.sent().is_empty(), "records wait for an answer");
}

/// The proxy Front is started with, as `main` builds it for an open.
fn front_start(proxy: bool) -> Arc<std::sync::RwLock<sluse_proto::gate::FrontStart>> {
    let proxy = proxy.then(|| sluse_proto::gate::FrontProxy {
        listen: "127.0.0.1:0".into(),
        allow: serde_json::from_value(json!({ "allow": ["old.example.com"] })).unwrap(),
        about: json!({ "boxId": "box-platform-test", "configVersion": "old" }),
        log_connections: false,
        public_only: true,
    });
    Arc::new(std::sync::RwLock::new(sluse_proto::gate::FrontStart { gate: None, proxy }))
}

/// Slice 5: a config of the platform's gives Front its egress, and Front is
/// told to start again; without a proxy it is not. The restart itself is
/// `main`'s, proved on L1 (`prototype/next-run.md`).
#[tokio::test]
async fn a_new_config_starts_front_again_with_its_egress() {
    let fx = fx(true).await;
    let mut issued: Value = serde_json::from_str(&authored("Out", true)).unwrap();
    issued["egress"] = json!({ "allow": ["api.example.com"] });
    let issued = serde_json::to_string_pretty(&issued).unwrap();
    *fx.platform.answer.lock().unwrap() = Some(issued.clone());
    let at = fx.at.clone();

    for proxy in [true, false] {
        let start = front_start(proxy);
        let live = Live::at(fx.live.core(), Some(start.clone()), Some(at.clone()));
        let line = serde_json::to_string(&fx.stand_in.alice()).unwrap();
        control::run(live.clone(), format!("{line}\n").as_bytes()).await;
        assert_eq!(live.core().config_version(), ContentHash::of(issued.as_bytes()));
        let told = tokio::time::timeout(std::time::Duration::from_millis(100), live.restart_front.notified()).await.is_ok();
        assert_eq!(told, proxy);
        let start = start.read().unwrap();
        if let Some(p) = &start.proxy {
            assert_eq!(p.allow.allow, ["api.example.com"]);
            assert_eq!(p.about["configVersion"], json!(ContentHash::of(issued.as_bytes())));
        }
    }
}
