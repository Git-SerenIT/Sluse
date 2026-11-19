// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 SerenIT ApS and Prompted EV

//! The platform channel: Gate Core checks in with the Sluse Platform
//! (D-081 point 5, D-082). **Only when the config names a platform**; without
//! one nothing here runs and the box is as it always was.
//!
//! At sign-in and then hourly, as the bound person, with a token for the
//! platform API's scope redeemed from their sign-in (no secret). The answer
//! is "unchanged" or this person's config. A new config is loaded and
//! checked like any other (invariant 6), compiled as the user, cached on the
//! host, and put in force **in place**: a fresh [`Core`] that shares the
//! tokens, sessions and sign-in window with the one it replaces, so the
//! person is not asked to sign in again. Requests already running finish on
//! the config they started with. Front is restarted, so the box's egress and
//! the proxy's records follow the new config; the endpoint reconnects.
//!
//! A config Gate Core will not run is refused and recorded, and the one in
//! force stays. A platform that cannot be asked is recorded; nothing changes.
//!
//! **Fail closed, last known good** (D-081 point 7, slice 3). Until a config
//! of the platform's is in force, the deployment's own only signs the person
//! in: no source is served ([`Core::platform_pending`], `PLATFORM_PENDING`).
//! A check-in that fails then puts the last config the platform issued for
//! this person in force, kept on the computer; with none kept, the box waits
//! and asks again every five minutes. Before a sign-in there is no one to ask
//! for, so nothing is served.
//!
//! **The records** (slice 4). With a platform named, every record Gate Core
//! writes also goes to a [`Spool`] on the host, numbered without gaps, and
//! after each check-in the platform answered they are sent oldest first,
//! from after the highest number it has stored. The Event Log stays the
//! anchor: the spool is a copy for the platform, kept while no one is signed
//! in or the platform cannot be reached.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use axum::Router;
use sluse_proto::gate::FrontStart;
use sluse_proto::platform::{route, CheckinRequest, CheckinResponse, RecordsRequest, RecordsResponse, SequencedRecord};
use sluse_proto::{AuditRecord, ContentHash, Loaded, Op, Outcome, PlatformConfig, SessionId, SluseError};
use tokio::sync::Notify;
use tower::ServiceExt;

use crate::app::Core;
use crate::audit::AuditSink;
use crate::entra::Entra;

/// How often a bound box checks in after its sign-in. The platform's token
/// is renewed when it has expired, so this is also "at each refresh".
pub const EVERY: std::time::Duration = std::time::Duration::from_secs(3600);

/// How often while no config of the platform's is in force: the box serves
/// no source until one is, so a platform back up is noticed soon.
pub const PENDING: std::time::Duration = std::time::Duration::from_secs(300);

/// Check in for as long as Gate Core runs: every [`PENDING`] while
/// waiting, else every [`EVERY`]. Nothing without a platform or a sign-in.
pub async fn keep_checking(live: Arc<Live>) {
    let mut since = std::time::Duration::ZERO;
    loop {
        tokio::time::sleep(PENDING).await;
        since += PENDING;
        if since >= EVERY || live.core().platform_pending().is_some() {
            since = std::time::Duration::ZERO;
            check_in(&live).await;
        }
    }
}

/// The source name a platform failure is recorded under.
const PLATFORM: &str = "platform";

/// At most this many records in one `POST /v1/records`: about 200 KB.
const BATCH: usize = 500;

/// Where the platform's files are kept on this computer: each person's last
/// issued config and the records' spool. The service names a directory under
/// its own (SYSTEM and Administrators); LOCAL keeps it beside the config.
pub fn dir(loaded: &Loaded) -> PathBuf {
    std::env::var_os("SLUSE_PLATFORM_CACHE").map(PathBuf::from).unwrap_or_else(|| loaded.base.join("platform"))
}

/// The [`Core`] in force, and what changes with it.
pub struct Live {
    current: RwLock<(Arc<Core>, Router)>,
    /// What Front is started with; its proxy follows the config. `None`
    /// without a Front (tests).
    start: Option<Arc<RwLock<FrontStart>>>,
    /// Told when Front should be started again with [`Live::start`].
    pub restart_front: Arc<Notify>,
    /// Where each person's last issued config is kept: `<oid>.json`.
    cache: PathBuf,
    /// One check-in at a time: a sign-in and the hourly one must not both
    /// swap.
    checking: tokio::sync::Mutex<()>,
    /// The platform's address in place of the config's: a test's stand-in.
    at: Option<String>,
}

impl Live {
    pub fn new(core: Arc<Core>, start: Option<Arc<RwLock<FrontStart>>>) -> Arc<Self> {
        Self::at(core, start, None)
    }

    /// With the platform at `at`, whatever the config says. Tests point it at
    /// a stand-in; nothing else should.
    pub fn at(core: Arc<Core>, start: Option<Arc<RwLock<FrontStart>>>, at: Option<String>) -> Arc<Self> {
        let cache = dir(&core.loaded);
        let router = crate::http::router(core.clone());
        Arc::new(Self {
            current: RwLock::new((core, router)),
            start,
            restart_front: Arc::new(Notify::new()),
            cache,
            checking: Default::default(),
            at,
        })
    }

    pub fn core(&self) -> Arc<Core> {
        self.current.read().unwrap_or_else(|p| p.into_inner()).0.clone()
    }

    /// Core's routes, each request served by the core in force when it
    /// arrived.
    pub fn router(self: &Arc<Self>) -> Router {
        let live = self.clone();
        Router::new().fallback_service(tower::service_fn(move |req: axum::extract::Request| {
            let router = live.current.read().unwrap_or_else(|p| p.into_inner()).1.clone();
            router.oneshot(req)
        }))
    }

    fn swap(&self, core: Arc<Core>) {
        let router = crate::http::router(core.clone());
        *self.current.write().unwrap_or_else(|p| p.into_inner()) = (core, router);
    }

    /// The cached config for the person with this `oid`.
    pub fn cached(&self, oid: &str) -> PathBuf {
        self.cache.join(format!("{oid}.json"))
    }
}

/// Check in, if the config names a platform and the box is bound.
///
/// While no config of the platform's is in force ([`Core::pending`]), a
/// failure falls back to the last one it issued for this person, kept on the
/// computer (D-081 point 7). With none kept, no source is served.
///
/// After a check-in the platform answered, the records spooled since its
/// last answer are sent.
pub async fn check_in(live: &Live) {
    let _one = live.checking.lock().await;
    let core = live.core();
    let (Some(platform), Some(entra)) = (core.loaded.config.platform.clone(), core.entra.clone()) else { return };
    let Some(bound) = entra.binding() else { return };
    if take_config(live, core, &platform, &entra, &bound.identity.oid).await {
        send_records(&live.core(), &platform, &entra, live.at.as_deref()).await;
    }
}

/// The check-in proper. Whether the platform answered.
async fn take_config(live: &Live, core: Arc<Core>, platform: &PlatformConfig, entra: &Entra, oid: &str) -> bool {
    let session = SessionId::new_unchecked(crate::control::HOST_SESSION);
    let rec = || core.record(&session, Op::Checkin, platform.url.clone());
    let answer = async {
        let acted = entra.acting_for_scope(PLATFORM, &platform.scope).await?;
        let req = CheckinRequest {
            box_id: core.box_id(),
            device: device(),
            config_version: core.config_version(),
            gate_version: sluse_proto::VERSION.to_owned(),
            posture: core.posture.clone(),
        };
        let base = live.at.as_deref().unwrap_or(&platform.url);
        let url = format!("{}{}", base.trim_end_matches('/'), route::CHECKIN);
        let unavailable = |detail: String| crate::entra::unavailable(PLATFORM, detail);
        let resp = entra.http.post(&url).bearer_auth(&acted.access).json(&req).send().await.map_err(|e| unavailable(crate::entra::cause(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(unavailable(format!("the platform answered {status}")));
        }
        resp.json::<CheckinResponse>().await.map_err(|e| unavailable(format!("the platform's answer: {}", crate::entra::cause(&e))))
    };
    let (answered, failed) = match answer.await {
        Ok(CheckinResponse::Unchanged) => {
            confirmed(&core, &session, &platform.url);
            return true;
        }
        Ok(CheckinResponse::Config { config }) => match apply(live, &core, oid, config.as_bytes()) {
            Ok(Some(next)) => {
                in_force(&next, &session, &platform.url, format!("the platform's config is in force; it replaced {}", core.config_version())).await;
                return true;
            }
            Ok(None) => {
                confirmed(&core, &session, &platform.url);
                return true;
            }
            Err(e) => {
                let mut r = rec();
                r.hash = Some(ContentHash::of(config.as_bytes()));
                (true, core.refuse(r, e))
            }
        },
        Err(e) => (false, core.refuse(rec(), e)),
    };
    // Last known good, while nothing of the platform's is in force.
    if core.platform_pending().is_none() {
        return answered;
    }
    let Ok(kept) = std::fs::read(live.cached(oid)) else { return answered };
    match apply(live, &core, oid, &kept) {
        Ok(Some(next)) => {
            let why = format!("the last config the platform issued for this person is in force ({failed}); it replaced {}", core.config_version());
            in_force(&next, &session, &platform.url, why).await;
        }
        Ok(None) => confirmed(&core, &session, &platform.url),
        Err(e) => {
            let mut r = rec();
            r.hash = Some(ContentHash::of(&kept));
            core.refuse(r, SluseError::ConfigRefused { detail: format!("the one kept on this computer: {e}") });
        }
    }
    answered
}

/// Send what the spool holds, oldest first, in batches. A failure is
/// recorded, and the records wait for the next check-in. A platform that
/// stores less than a batch ends the round: it is asked again next time.
async fn send_records(core: &Core, platform: &PlatformConfig, entra: &Entra, at: Option<&str>) {
    let Some(spool) = core.spool.clone() else { return };
    let base = at.unwrap_or(&platform.url);
    let url = format!("{}{}", base.trim_end_matches('/'), route::RECORDS);
    let unavailable = |detail: String| crate::entra::unavailable(PLATFORM, detail);
    loop {
        let records = spool.batch(BATCH);
        let Some(last) = records.last().map(|r| r.seq) else { return };
        let sent = async {
            let acted = entra.acting_for_scope(PLATFORM, &platform.scope).await?;
            let req = RecordsRequest { box_id: core.box_id(), records };
            let resp = entra.http.post(&url).bearer_auth(&acted.access).json(&req).send().await.map_err(|e| unavailable(crate::entra::cause(&e)))?;
            let status = resp.status();
            if !status.is_success() {
                return Err(unavailable(format!("the platform answered {status}")));
            }
            resp.json::<RecordsResponse>().await.map_err(|e| unavailable(format!("the platform's answer: {}", crate::entra::cause(&e))))
        };
        match sent.await {
            Ok(answer) => {
                spool.stored(answer.stored);
                if answer.stored < last {
                    return;
                }
            }
            Err(e) => {
                let session = SessionId::new_unchecked(crate::control::HOST_SESSION);
                core.refuse(core.record(&session, Op::Checkin, url.clone()), e);
                return;
            }
        }
    }
}

/// Every record also kept for the platform, numbered from 1 without gaps, in
/// `records.jsonl` in the platform's [`dir`]; `records.stored` holds the
/// highest number the platform said it stored. What it stored is dropped from
/// the file. Wraps the sink in force, which is written first: the Event Log
/// is the anchor, this a copy.
///
/// ponytail: each batch reads the whole file. It holds only what the platform
/// has not stored, so it is small unless the platform is away for long; an
/// offset index when that matters.
pub struct Spool {
    inner: Arc<dyn AuditSink>,
    file: PathBuf,
    stored_file: PathBuf,
    /// The next number, and the highest the platform stored.
    state: Mutex<(u64, u64)>,
}

impl Spool {
    pub fn open(dir: &Path, inner: Arc<dyn AuditSink>) -> Self {
        let file = dir.join("records.jsonl");
        let stored_file = dir.join("records.stored");
        let stored = std::fs::read_to_string(&stored_file).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        let last = lines(&file).last().map_or(0, |r| r.seq);
        Self { inner, file, stored_file, state: Mutex::new((last.max(stored) + 1, stored)) }
    }

    /// Up to `max` records the platform has not stored, oldest first.
    pub fn batch(&self, max: usize) -> Vec<SequencedRecord> {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        lines(&self.file).into_iter().filter(|r| r.seq > st.1).take(max).collect()
    }

    /// The platform stored everything up to `n`.
    pub fn stored(&self, n: u64) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.1 = n;
        // A platform that holds more than this spool numbered (a reinstalled
        // box with the same id): number after it, or it would skip ours.
        st.0 = st.0.max(n + 1);
        let keep: String = lines(&self.file)
            .into_iter()
            .filter(|r| r.seq > n)
            .filter_map(|r| serde_json::to_string(&r).ok())
            .map(|l| l + "\n")
            .collect();
        if let Err(e) = std::fs::write(&self.stored_file, n.to_string()).and_then(|()| std::fs::write(&self.file, keep)) {
            eprintln!("platform: the records' spool could not be updated: {e}");
        }
    }

    fn append(&self, record: &AuditRecord) -> std::io::Result<()> {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let line = serde_json::to_string(&SequencedRecord { seq: st.0, record: record.clone() })
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if let Some(parent) = self.file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&self.file)?;
        writeln!(f, "{line}")?;
        st.0 += 1;
        Ok(())
    }
}

impl AuditSink for Spool {
    fn write(&self, record: &AuditRecord) -> std::io::Result<()> {
        let anchor = self.inner.write(record);
        anchor.and(self.append(record))
    }

    fn posture(&self, snapshot: &sluse_proto::PostureSnapshot) -> std::io::Result<()> {
        self.inner.posture(snapshot)
    }
}

/// The spool's records; a torn line is skipped.
fn lines(file: &Path) -> Vec<SequencedRecord> {
    std::fs::read_to_string(file)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// A config of the platform's was put in force: its record, and the scope
/// roots checked as the person.
async fn in_force(next: &Core, session: &SessionId, url: &str, detail: String) {
    let mut done = next.record(session, Op::Checkin, url);
    done.outcome = Outcome::Admitted;
    done.hash = Some(next.config_version());
    done.detail = Some(detail);
    next.sink.record(&done);
    crate::control::scope_roots(next, session).await;
}

/// The config in force is the person's. Recorded only when that ends a
/// wait: the deployment's own config, confirmed by the platform.
fn confirmed(core: &Core, session: &SessionId, url: &str) {
    if core.pending.swap(false, std::sync::atomic::Ordering::Relaxed) {
        let mut done = core.record(session, Op::Checkin, url);
        done.outcome = Outcome::Admitted;
        done.hash = Some(core.config_version());
        done.detail = Some("the platform confirmed the config in force as this person's".into());
        core.sink.record(&done);
    }
}

/// Put `bytes` in force for the person `oid`, or say why not. `None` when it
/// is already the config in force.
fn apply(live: &Live, core: &Arc<Core>, oid: &str, bytes: &[u8]) -> Result<Option<Arc<Core>>, SluseError> {
    let refused = |detail: String| SluseError::ConfigRefused { detail };
    if ContentHash::of(bytes) == core.config_version() {
        return Ok(None);
    }
    // The device's half is this device's, whoever's config this is.
    let file = &core.loaded.file;
    let device = std::fs::read(sluse_proto::config::device_path(file)).map_err(|e| refused(format!("the device's half: {e}")))?;
    let mut loaded = sluse_proto::config::load_from_bytes(bytes, &device, file).map_err(|e| refused(e.to_string()))?;
    // The person signed in with the registration in force; another would
    // need a sign-in this box cannot ask for.
    let same = |a: &sluse_proto::EntraConfig, b: &sluse_proto::EntraConfig| {
        a.tenant_id.eq_ignore_ascii_case(&b.tenant_id) && a.client_id.eq_ignore_ascii_case(&b.client_id)
    };
    match (&core.loaded.config.entra, &loaded.config.entra) {
        (Some(a), Some(b)) if same(a, b) => {}
        _ => return Err(refused("it names another Sluse registration than the one this box signed in with".into())),
    }
    // Without the platform named, the box would stop checking in.
    if loaded.config.platform.is_none() {
        return Err(refused("it names no Sluse Platform, so this box could not check in again".into()));
    }
    // Sluse Artifacts is the user's own folder (D-031), found at start.
    loaded.config.artifacts = core.loaded.config.artifacts.clone();
    let compiled = {
        let _as_user = crate::as_user::enter().map_err(|e| refused(e.to_string()))?;
        crate::scope::compile(&loaded).map_err(|e| refused(e.to_string()))?
    };
    // ponytail: written before it is in force, and a failure here leaves it
    // in force uncached; the next check-in writes it again.
    let cached = live.cached(oid);
    if let Err(e) = std::fs::create_dir_all(&live.cache).and_then(|()| std::fs::write(&cached, bytes)) {
        eprintln!("platform: {} could not be written: {e}", cached.display());
    }
    let next = Arc::new(core.reissue(loaded, compiled));
    next.report_unavailable();
    live.swap(next.clone());
    if let Some(start) = &live.start {
        let mut start = start.write().unwrap_or_else(|p| p.into_inner());
        if let Some(proxy) = start.proxy.as_mut() {
            proxy.allow = next.loaded.config.egress.clone().unwrap_or_default();
            proxy.about["configVersion"] = serde_json::json!(next.config_version());
            live.restart_front.notify_one();
        }
    }
    Ok(Some(next))
}

/// This computer's name, for the fleet view.
fn device() -> String {
    std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_default()
}
