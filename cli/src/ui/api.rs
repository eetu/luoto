//! JSON API for the UI. Handlers call the same core functions as the CLI; anything that
//! shells out to the runtime runs on the blocking pool.

use std::collections::BTreeMap;
use std::convert::Infallible;

use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, TimeDelta, Utc};
use futures_util::Stream;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use shared::api::{AccessRequest, Narrowing, OpenEgress, RequestStatus};
use shared::ctl::{GateStatus, VaultStatus};
use shared::identity::PROJECT_FILE;
use shared::policy::{CompiledRule, Rule};
use shared::{presets, profiles};

use super::Ui;
use crate::config;
use crate::env::{self, Ctx, Env, UpOptions};
use crate::{
    ctl, detect, disk, egress, events, init, names, ports, project, rules, setup, sync, workspace,
};

pub struct ApiError(StatusCode, Value);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(self.1)).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        match e.downcast::<rules::Risks>() {
            Ok(rules::Risks(risks)) => ApiError(
                StatusCode::CONFLICT,
                json!({ "error": "confirm risks", "risks": risks }),
            ),
            Err(e) => ApiError(
                StatusCode::BAD_REQUEST,
                json!({ "error": format!("{e:#}") }),
            ),
        }
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> Result<T, ApiError> {
    match tokio::task::spawn_blocking(f).await {
        Ok(r) => r.map_err(ApiError::from),
        Err(e) => Err(ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": e.to_string() }),
        )),
    }
}

pub fn routes() -> Router<Ui> {
    Router::new()
        .route("/overview", get(overview))
        .route("/meta", get(meta))
        .route("/setup", get(setup_info))
        .route("/envs", post(create_env))
        .route("/detect", post(detect))
        .route("/disk", get(vm_disk))
        .route("/resolve", get(resolve))
        .route("/disk/envs", get(envs_disk))
        .route("/envs/{name}", get(env_detail))
        .route("/envs/{name}/egress", get(egress))
        .route("/envs/{name}/events", get(env_events))
        .route("/envs/{name}/requests", get(requests))
        .route("/envs/{name}/requests/{id}/approve", post(approve))
        .route("/envs/{name}/requests/{id}/risks", post(approval_risks))
        .route("/envs/{name}/requests/{id}/reject", post(reject))
        .route("/envs/{name}/requests/{id}/push", post(push_review))
        .route("/envs/{name}/installs", get(installs))
        .route("/envs/{name}/installs/log", get(install_log))
        .route("/envs/{name}/rules", post(add_rule))
        .route(
            "/envs/{name}/rules/{id}",
            delete(delete_rule).put(replace_rule),
        )
        .route(
            "/envs/{name}/project",
            get(project_status).post(project_action),
        )
        .route("/envs/{name}/pull", get(pull_plan).post(pull_apply))
        .route(
            "/envs/{name}/terminals",
            get(terminal_list).post(terminal_create),
        )
        .route(
            "/envs/{name}/terminals/{id}",
            get(terminal_attach).delete(terminal_end),
        )
        .route("/envs/{name}/down", post(env_down))
        .route("/envs/{name}/{action}", post(env_action))
        .route("/vault", get(vault_view))
        .route("/vault/{action}", post(vault_action))
        .route("/stream", get(stream))
        .fallback(no_route)
}

/// A path under `/api` that names no route: JSON like every other answer here, never the page.
async fn no_route() -> ApiError {
    ApiError(
        StatusCode::NOT_FOUND,
        json!({ "error": "no such API route" }),
    )
}

#[derive(Serialize)]
struct EnvRow {
    name: String,
    dev: String,
    gate: String,
    dir: Option<String>,
    /// `dir` is mounted at `/workspace`: how that mount is doing, as `status` says it.
    mount: Option<String>,
    /// The remote the workspace is cloned from, in the env, when the env has no folder.
    remote: Option<String>,
    /// The branch that clone checks out.
    branch: Option<String>,
    /// Repositories beside the folder (`repos.rs`).
    repos: Vec<crate::repos::Listed>,
    pending: usize,
    denied_recent: usize,
    /// Its egress is open (`umpio egress open`).
    open: Option<OpenEgress>,
    /// What its agents last reported, while it runs.
    agents: Vec<crate::history::AgentNow>,
    error: Option<String>,
}

#[derive(Serialize)]
struct Overview {
    instance: &'static str,
    /// The watcher shows desktop notifications, so the UI shows none of its own.
    desktop_notifications: bool,
    runtime: String,
    envs: Vec<EnvRow>,
    vault: Option<VaultStatus>,
    /// The vault as the CLI says it: locked only while an env's config needs a secret from it.
    vault_state: Option<crate::credentials::VaultState>,
    /// The runtime didn't say what runs: each env's containers are `unknown`.
    error: Option<String>,
}

/// What the UI says when the runtime didn't say what runs.
fn runtime_error(e: &anyhow::Error) -> String {
    format!("the runtime didn't answer (`umpio doctor` checks it): {e:#}")
}

/// An env's dev and gate states, `unknown` when the runtime didn't say.
fn env_states(states: Option<&crate::runtime::States>, name: &str) -> (String, String) {
    states.map_or_else(|| ("unknown".into(), "unknown".into()), |s| s.env(name))
}

async fn overview(State(ui): State<Ui>) -> ApiResult<Overview> {
    blocking(move || overview_of(&Ctx::load()?, &ui.cache, &ui.store))
        .await
        .map(Json)
}

fn overview_of(
    ctx: &Ctx,
    cache: &super::cache::Cache,
    store: &crate::history::Store,
) -> anyhow::Result<Overview> {
    let (states, runtime) = match cache.states(ctx) {
        Ok(s) => (Some(s), None),
        Err(e) => (None, Some(runtime_error(&e))),
    };
    let since = Utc::now() - TimeDelta::minutes(15);
    // Open egress the organization baseline leaves out is not open.
    let may_open = crate::baseline::load().is_ok_and(|b| b.refuses_open().is_none());
    let vault = states.as_ref().and_then(|s| cache.vault(ctx, s));
    // Whether an env needs a secret: asked only while the vault holds none.
    let empty = vault.as_ref().is_some_and(|v| v.locked);
    let mut needed = false;
    let mut envs = Vec::new();
    for name in config::list_envs(&ctx.paths)? {
        let (dev, gate) = env_states(states.as_ref(), &name);
        let (pending, requests_error) = match states
            .as_ref()
            .map(|s| cache.requests(ctx, &name, s))
            .transpose()
        {
            Ok(r) => (
                r.unwrap_or_default()
                    .iter()
                    .filter(|r| r.status == RequestStatus::Pending)
                    .count(),
                None,
            ),
            Err(e) => (0, Some(format!("its requests didn't read: {e:#}"))),
        };
        let e = Env::new(ctx, &name);
        let (ws, mutes, open, error) = match e.file() {
            Ok(f) => (
                f.workspace.clone(),
                ctx.global.mutes_for(f),
                f.egress
                    .open_at(Utc::now())
                    .ok()
                    .flatten()
                    .filter(|_| may_open),
                None,
            ),
            Err(e) => (
                config::Workspace::default(),
                ctx.global.mute.clone(),
                None,
                Some(format!("{e:#}")),
            ),
        };
        let denied_recent = store.denied_since(&name, since, &events::Mutes::new(&mutes));
        let (repos, error) = match crate::repos::listed(&e) {
            Ok(r) => (r, error.or(requests_error)),
            Err(e) => (Vec::new(), error.or(Some(format!("{e:#}")))),
        };
        let agents = if dev == "running" {
            store.agents(&name, Utc::now() - TimeDelta::days(1))
        } else {
            Vec::new()
        };
        if empty && !needed {
            needed = e.plan().map_or(true, |p| !p.compiled.bindings.is_empty());
        }
        drop(e);
        let mount = ws
            .mount
            .then(|| crate::shares::workspace_state(&ctx.paths, &name, dev == "running"));
        envs.push(EnvRow {
            name,
            dev,
            gate,
            dir: ws.dir,
            mount,
            remote: ws.url,
            branch: ws.branch,
            repos,
            pending,
            denied_recent,
            open: open.map(|until| OpenEgress { until }),
            agents,
            error,
        });
    }
    let vault_state = vault
        .as_ref()
        .map(|v| crate::credentials::vault_state(v, || needed));
    Ok(Overview {
        instance: names::instance(),
        desktop_notifications: crate::notify::desktop(ctx.global.notifications),
        runtime: setup::runtime_line(&ctx.rt),
        envs,
        vault,
        vault_state,
        error: runtime,
    })
}

/// The disk holding envs: how full it is, and what `umpio prune` frees. Kept off the
/// overview, which the UI polls.
async fn vm_disk() -> ApiResult<disk::VmDisk> {
    blocking(|| disk::vm(&Ctx::load()?)).await.map(Json)
}

/// Every env's disk use, from one walk of the runtime's storage, which takes seconds.
async fn envs_disk() -> ApiResult<BTreeMap<String, disk::EnvDisk>> {
    blocking(|| disk::by_env(&Ctx::load()?)).await.map(Json)
}

/// A preset or agent a new env can start with.
#[derive(Serialize)]
struct Choice {
    name: String,
    description: String,
}

/// A preset, with what it opens: a line per rule, as an approval shows them.
#[derive(Serialize)]
struct PresetChoice {
    name: String,
    description: String,
    hosts: Vec<String>,
}

#[derive(Serialize)]
struct Meta {
    presets: Vec<PresetChoice>,
    agents: Vec<Choice>,
}

async fn meta() -> Json<Meta> {
    let presets = presets::all()
        .into_iter()
        .map(|p| PresetChoice {
            hosts: rules::preset_hosts(&p.name).unwrap_or_default(),
            name: p.name,
            description: p.description,
        })
        .collect();
    let agents = profiles::agent_names()
        .filter_map(profiles::agent)
        .map(|a| Choice {
            name: a.name,
            description: a.description,
        })
        .collect();
    Json(Meta { presets, agents })
}

#[derive(Serialize)]
struct SetupInfo {
    detection: setup::Detection,
    /// The runtimes supported here, as found, in the order setup prefers them.
    runtimes: Vec<setup::RuntimeOption>,
    /// The gate, vault and tools images are there.
    images_ok: bool,
}

async fn setup_info() -> ApiResult<SetupInfo> {
    blocking(|| {
        let d = setup::detect();
        let paths = crate::paths::Paths::get()?;
        let current = setup::configured(&config::load_global(&paths)?);
        let apple = setup::probe_apple();
        let runtimes = setup::runtime_options(&d, apple.as_ref().map(Option::as_ref), current);
        let images_ok = Ctx::load()
            .map(|ctx| {
                ["gate", "vault", "tools"]
                    .iter()
                    .all(|c| ctx.rt.image_exists(&ctx.image(c)))
            })
            .unwrap_or(false);
        Ok(SetupInfo {
            detection: d,
            runtimes,
            images_ok,
        })
    })
    .await
    .map(Json)
}

#[derive(Deserialize)]
struct NewEnv {
    name: Option<String>,
    dir: Option<String>,
    #[serde(default)]
    presets: Vec<String>,
    #[serde(default)]
    agents: Vec<String>,
    #[serde(default)]
    ports: Vec<u16>,
    /// `project_sha` from `detect`: the umpio.toml the user saw, which creating accepts.
    project_sha: Option<String>,
}

/// The umpio.toml `text` is the one the user reviewed (`reviewed` is the sha they were shown).
fn check_reviewed(text: &str, reviewed: Option<&str>) -> anyhow::Result<()> {
    match reviewed {
        Some(s) if s == project::sha(text) => Ok(()),
        Some(_) => anyhow::bail!("{PROJECT_FILE} changed since you reviewed it; review it again"),
        None => anyhow::bail!("there is a {PROJECT_FILE} you haven't reviewed; review it first"),
    }
}

fn non_empty(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn new_opts(n: NewEnv) -> init::InitOpts {
    init::InitOpts {
        dir: non_empty(n.dir),
        name: non_empty(n.name),
        presets: n.presets,
        agents: n.agents,
        ports: n.ports,
        yes: true,
        ..Default::default()
    }
}

/// What creating an env from these choices would produce.
#[derive(Serialize)]
struct Proposal {
    name: String,
    /// The folder is missing (created with the env) or empty: nothing to detect.
    new_folder: bool,
    /// The choice names a remote, not a folder: such an env is made in a terminal (`umpio
    /// init <remote>`), where its first `up` shows the clone's umpio.toml and installs.
    remote: Option<String>,
    presets: Vec<ProposedPreset>,
    tools: Vec<detect::ToolPin>,
    /// The folder's umpio.toml as `[label, value]` lines; creating the env accepts it.
    project: Option<Vec<(String, String)>>,
    /// sha256 of that umpio.toml: creating the env names it, so only this text is accepted.
    project_sha: Option<String>,
    project_error: Option<String>,
}

#[derive(Serialize)]
struct ProposedPreset {
    name: String,
    /// The file that suggested it; `None` for a preset every env starts with.
    reason: Option<String>,
}

/// What `create` would make of these choices: name, presets (each with the file that
/// suggested it) and the toolchains the folder pins. Touches nothing.
async fn detect(Json(n): Json<NewEnv>) -> ApiResult<Proposal> {
    blocking(move || {
        let ctx = Ctx::load()?;
        let p = init::propose(&ctx.paths, &new_opts(n))?;
        let presets = p
            .cfg
            .presets
            .iter()
            .map(|name| ProposedPreset {
                name: name.clone(),
                reason: p
                    .found
                    .presets
                    .iter()
                    .find(|(f, _)| f == name)
                    .map(|(_, r)| r.clone()),
            })
            .collect();
        Ok(Proposal {
            presets,
            project: p
                .project
                .as_ref()
                .map(|(_, pc)| project::summary_under(pc, &p.baseline)),
            project_sha: p.project.as_ref().map(|(text, _)| project::sha(text)),
            project_error: p.project_error.as_deref().map(crate::text::display),
            new_folder: p.new_folder,
            remote: p.cfg.workspace.url.clone(),
            tools: p.found.tools,
            name: p.name,
        })
    })
    .await
    .map(Json)
}

#[derive(Serialize)]
struct CreatedEnv {
    ok: bool,
    name: String,
}

async fn create_env(State(ui): State<Ui>, Json(n): Json<NewEnv>) -> ApiResult<CreatedEnv> {
    blocking(move || {
        let ctx = Ctx::load()?;
        let _changed = Changed(&ui, "");
        if non_empty(n.dir.clone()).is_none() {
            anyhow::bail!("choose the project's folder (a new one is created)");
        }
        let reviewed = n.project_sha.clone();
        let mut p = init::propose(&ctx.paths, &new_opts(n))?;
        // Its first `up` asks about the clone's umpio.toml and installs, which needs a terminal.
        if let Some(url) = &p.cfg.workspace.url {
            anyhow::bail!(
                "an env from a remote is made in a terminal: `umpio init {}`",
                crate::text::display(url)
            );
        }
        if let Some((text, _)) = &p.project {
            check_reviewed(text, reviewed.as_deref())?;
        }
        init::create(&ctx, &mut p, true, true)?;
        crate::agents::login_inside_unless_set(&ctx, &p.name)?;
        init::start(&ctx, &p.name, true, false)?;
        Ok(CreatedEnv {
            ok: true,
            name: p.name,
        })
    })
    .await
    .map(Json)
}

async fn project_status(
    State(ui): State<Ui>,
    Path(name): Path<String>,
) -> ApiResult<project::Status> {
    blocking(move || project_status_of(&Ctx::load()?, &ui.cache, &name))
        .await
        .map(Json)
}

/// The env's project status, whether its dev container runs as the overview says it (the
/// UI's cache).
fn project_status_of(
    ctx: &Ctx,
    cache: &super::cache::Cache,
    name: &str,
) -> anyhow::Result<project::Status> {
    let running = cache
        .states(ctx)
        .is_ok_and(|s| s.running(&names::dev(name)));
    project::status_of(&Env::new(ctx, name), running)
}

#[derive(Deserialize)]
struct ProjectAction {
    /// `accept` the current umpio.toml, or `forget` it.
    action: String,
    /// The status's `sha`: accept applies only the text the user reviewed.
    sha: Option<String>,
}

async fn project_action(
    State(ui): State<Ui>,
    Path(name): Path<String>,
    Json(a): Json<ProjectAction>,
) -> ApiResult<project::Status> {
    blocking(move || {
        let ctx = Ctx::load()?;
        match a.action.as_str() {
            "accept" => {
                let st = project_status_of(&ctx, &ui.cache, &name)?;
                let pending = st.pending();
                let text = st
                    .text
                    .filter(|_| pending)
                    .ok_or_else(|| anyhow::anyhow!("nothing to accept"))?;
                check_reviewed(&text, a.sha.as_deref())?;
                project::apply(&ctx, &name, &text)?;
            }
            "forget" => project::ignore(&ctx, &name)?,
            other => anyhow::bail!("unknown action `{other}`"),
        }
        project_status_of(&ctx, &ui.cache, &name)
    })
    .await
    .map(Json)
}

async fn pull_plan(Path(name): Path<String>) -> ApiResult<workspace::PullPlans> {
    blocking(move || workspace::pull_plans(&Ctx::load()?, &name))
        .await
        .map(Json)
}

#[derive(Deserialize)]
struct PullApply {
    digest: String,
    #[serde(default)]
    include_risky: bool,
}

async fn pull_apply(
    Path(name): Path<String>,
    Json(a): Json<PullApply>,
) -> ApiResult<workspace::Pulled> {
    blocking(move || workspace::apply_pulls(&Ctx::load()?, &name, &a.digest, a.include_risky))
        .await
        .map(Json)
}

#[derive(Serialize)]
struct EnvDetail {
    name: String,
    path: String,
    rules: Vec<CompiledRule>,
    denies: usize,
    warnings: Vec<String>,
    dev: String,
    gate: String,
    gate_status: Option<GateStatus>,
    /// Its vault bindings, with where each is kept and where it goes.
    credentials: Vec<crate::credentials::Credential>,
    /// The env's own variables (`[env]`, `[sandbox_secrets]`).
    variables: Vec<crate::vars::EnvVar>,
    /// What the CLI sets in the env's shells besides them (credentials' placeholders, agents'
    /// settings), by name.
    umpio_variables: Vec<String>,
    ports: ports::EnvPorts,
    /// How the dev container is separated, as `umpio status` says it.
    isolation: String,
    /// Whether its user may become root, as its config says (`umpio sudo`).
    sudo: bool,
    /// Its dev container was made the other way and takes `sudo` when made anew.
    sudo_needs_recreate: bool,
    /// Its own file says every stop first pulls its files into its folders, unreviewed.
    pull_on_stop: bool,
    /// Its last unattended pull.
    last_pull: Option<crate::autopull::Summary>,
    /// The shares it receives, one line each as `umpio status` says it.
    shares: Vec<String>,
    /// Where its folders are shared, as `<share> to <env>`.
    shares_to: Vec<String>,
    /// The runtime didn't say what runs: its containers are `unknown`.
    error: Option<String>,
}

async fn env_detail(State(ui): State<Ui>, Path(name): Path<String>) -> ApiResult<EnvDetail> {
    blocking(move || env_detail_of(&Ctx::load()?, &ui.cache, name))
        .await
        .map(Json)
}

fn env_detail_of(
    ctx: &Ctx,
    cache: &super::cache::Cache,
    name: String,
) -> anyhow::Result<EnvDetail> {
    let e = Env::new(ctx, &name);
    let p = e.plan()?;
    let (states, error) = match cache.states(ctx) {
        Ok(s) => (Some(s), None),
        Err(e) => (None, Some(runtime_error(&e))),
    };
    let (dev, gate) = env_states(states.as_ref(), &name);
    let gate_status = (gate == "running")
        .then(|| ctl::gate_status(&ctx.rt, &name).ok())
        .flatten();
    let vault = states.as_ref().and_then(|s| cache.vault(ctx, s));
    let ports = if dev == "running" {
        ports::of_env(&ctx.paths, &name, &p.cfg.ports, gate == "running")
    } else {
        ports::EnvPorts::default()
    };
    let isolation = init::isolation_text(
        ctx.rt.flavor,
        p.cfg.isolation,
        ctx.global.gvisor.is_some(),
        &p.cfg.baseline,
    );
    let sudo = p.cfg.sudo(&ctx.global);
    let sudo_needs_recreate =
        dev != "absent" && env::made_without_sudo(&ctx.rt, &name) == Some(sudo);
    let shares = crate::shares::lines(&ctx.paths, &name, &p.cfg, dev == "running");
    let shares_to = crate::shares::sent_from(&ctx.paths, &name)
        .into_iter()
        .map(|(env, share)| format!("{share} to {env}"))
        .collect();
    Ok(EnvDetail {
        shares,
        shares_to,
        ports,
        isolation,
        sudo,
        sudo_needs_recreate,
        pull_on_stop: e.file().is_ok_and(crate::autopull::sets),
        last_pull: crate::autopull::last(&ctx.paths, &name),
        path: p.path.display().to_string(),
        rules: p.compiled.policy.rules.clone(),
        denies: p.compiled.policy.denies.len(),
        warnings: p.compiled.notes(),
        credentials: crate::credentials::of(&name, &p.cfg, &p.compiled, vault.as_ref()),
        variables: crate::vars::listed(&p.cfg),
        umpio_variables: crate::vars::umpio_names(&p.compiled, &p.cfg)
            .into_iter()
            .collect(),
        name,
        dev,
        gate,
        gate_status,
        error,
    })
}

#[derive(Deserialize)]
struct HostQuery {
    host: String,
}

/// What a host a rule is being made for resolves to here: its private addresses.
async fn resolve(Query(q): Query<HostQuery>) -> ApiResult<rules::Resolved> {
    blocking(move || Ok(rules::resolve(&q.host)))
        .await
        .map(Json)
}

#[derive(Deserialize)]
struct Since {
    /// Minutes back (default one day).
    minutes: Option<i64>,
    host: Option<String>,
}

/// The env's egress per host, without what its mutes hide (`umpio egress --all` shows it).
async fn egress(
    State(ui): State<Ui>,
    Path(name): Path<String>,
    Query(q): Query<Since>,
) -> ApiResult<Vec<events::HostSummary>> {
    let since = Utc::now() - TimeDelta::minutes(q.minutes.unwrap_or(1440));
    blocking(move || egress_of(&Ctx::load()?, &ui.store, &name, since))
        .await
        .map(Json)
}

fn egress_of(
    ctx: &Ctx,
    store: &crate::history::Store,
    name: &str,
    since: DateTime<Utc>,
) -> anyhow::Result<Vec<events::HostSummary>> {
    let e = Env::new(ctx, name);
    let mutes = e.mutes()?;
    let mut evs = store.query(name, since, None, 50_000);
    mutes.hide(&mut evs);
    let mut hosts = events::summarize(&evs, &mutes);
    // A config that doesn't compile leaves each denial as it was.
    events::judge(&mut hosts, e.plan().ok().map(|p| &p.compiled.policy));
    Ok(hosts)
}

async fn env_events(
    State(ui): State<Ui>,
    Path(name): Path<String>,
    Query(q): Query<Since>,
) -> ApiResult<Vec<shared::events::Event>> {
    let since = Utc::now() - TimeDelta::minutes(q.minutes.unwrap_or(1440));
    blocking(move || {
        let mutes = env::mutes(&Ctx::load()?, &name)?;
        let mut evs = ui.store.query(&name, since, q.host.as_deref(), 200);
        mutes.hide(&mut evs);
        Ok(evs)
    })
    .await
    .map(Json)
}

/// The env's terminals that live, which a reload shows again.
async fn terminal_list(
    State(ui): State<Ui>,
    Path(name): Path<String>,
) -> ApiResult<Vec<crate::terminal::TerminalInfo>> {
    blocking(move || ui.terminals.list(&Ctx::load()?, &name))
        .await
        .map(Json)
}

/// Open a terminal in the env, for a WebSocket to attach to.
async fn terminal_create(
    State(ui): State<Ui>,
    Path(name): Path<String>,
    Json(t): Json<crate::terminal::NewTerminal>,
) -> ApiResult<crate::terminal::TerminalCreated> {
    blocking(move || ui.terminals.create(&Ctx::load()?, &name, t))
        .await
        .map(Json)
}

/// A terminal's session on a WebSocket at the browser's size: the first starts it, and any
/// later one attaches again.
async fn terminal_attach(
    State(ui): State<Ui>,
    Path((name, id)): Path<(String, String)>,
    Query(size): Query<crate::terminal::Size>,
    ws: WebSocketUpgrade,
) -> Response {
    if !ui.terminals.known(&name, &id) {
        return ApiError(
            StatusCode::NOT_FOUND,
            json!({ "error": "no such terminal: open another" }),
        )
        .into_response();
    }
    let max = crate::terminal::MAX_MESSAGE;
    ws.protocols([shared::identity::NAME])
        .max_message_size(max)
        .max_frame_size(max)
        .on_upgrade(move |socket| ui.terminals.clone().run(socket, name, id, size))
}

/// End a terminal: its shell is hung up in the env.
async fn terminal_end(
    State(ui): State<Ui>,
    Path((name, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let closed = blocking(move || ui.terminals.close(&Ctx::load()?, &name, &id)).await?;
    Ok(if closed {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    })
}

async fn requests(State(ui): State<Ui>, Path(name): Path<String>) -> ApiResult<Vec<AccessRequest>> {
    blocking(move || {
        let ctx = Ctx::load()?;
        let states = ui
            .cache
            .states(&ctx)
            .map_err(|e| anyhow::anyhow!(runtime_error(&e)))?;
        ui.cache.requests(&ctx, &name, &states)
    })
    .await
    .map(Json)
}

#[derive(Deserialize)]
struct Decision {
    /// When the request shown was filed: the gate numbers requests anew when it restarts, so
    /// an id alone could name another request than the one reviewed.
    created: DateTime<Utc>,
    ttl: Option<String>,
    /// Less than the request asked for.
    #[serde(default)]
    narrow: Narrowing,
    /// The rule reaches the host on the user's network or VPN: the UI's switch, which starts as
    /// the request asked.
    #[serde(default)]
    private: bool,
    #[serde(default)]
    force: bool,
    /// A variable request's answer: its plain value.
    #[serde(default)]
    var: Option<String>,
    /// An install request: hosts its install may reach too, saved to the env's `[install] hosts`
    /// (those the gate denied it, as the user allowed them).
    #[serde(default)]
    install_hosts: Vec<String>,
    /// An install request the gate denied hosts: end it without them, uninstalled.
    #[serde(default)]
    stop: bool,
}

/// Dropped as an action that may start or stop an env's containers ends, however it ends:
/// what the cache read of them, and of its requests, goes.
struct Changed<'a>(&'a Ui, &'a str);

impl Drop for Changed<'_> {
    fn drop(&mut self) {
        self.0.cache.changed_states();
        self.0.cache.changed_env(self.1);
    }
}

/// [`Changed`] for the vault: unlocking may start it.
struct ChangedVault<'a>(&'a Ui);

impl Drop for ChangedVault<'_> {
    fn drop(&mut self) {
        self.0.cache.changed_vault();
    }
}

/// The request with `id`, if it is the one filed at `created`.
fn shown(ctx: &Ctx, name: &str, id: u64, created: DateTime<Utc>) -> anyhow::Result<AccessRequest> {
    let req = rules::request(ctx, name, id)?;
    filed_at(&req, created)?;
    Ok(req)
}

/// `req` was filed at `created`, so it is the request the user was shown.
fn filed_at(req: &AccessRequest, created: DateTime<Utc>) -> anyhow::Result<()> {
    if req.created != created {
        anyhow::bail!(
            "request #{} is not the one shown; reload the requests",
            req.id
        );
    }
    Ok(())
}

async fn approve(
    State(ui): State<Ui>,
    Path((name, id)): Path<(String, u64)>,
    Json(d): Json<Decision>,
) -> ApiResult<rules::Approved> {
    blocking(move || {
        let done = approve_shown(&Ctx::load()?, &name, id, d);
        // Answered, or tried: the UI reads the requests again after.
        ui.cache.changed_env(&name);
        done
    })
    .await
    .map(Json)
}

fn approve_shown(ctx: &Ctx, name: &str, id: u64, d: Decision) -> anyhow::Result<rules::Approved> {
    let req = shown(ctx, name, id, d.created)?;
    if let Some(value) = d.var {
        let installed = crate::vars::approve_with(ctx, name, &req, value)?;
        return Ok(rules::Approved::Installed { installed });
    }
    if req.install.is_some() && (d.stop || !d.install_hosts.is_empty()) {
        rules::no_access_to_install(&req, &d.narrow, d.private)?;
        // Hosts denied again are the panel's to ask about: the request stays pending.
        let mut later = |_: &[String]| crate::deps::Answer::Later;
        return rules::approve_install(
            &mut Env::new(ctx, name),
            &req,
            rules::Installing {
                allow: d.install_hosts,
                stop: d.stop,
                on_denied: &mut later,
            },
        );
    }
    rules::approve(
        &mut Env::new(ctx, name),
        &req,
        d.ttl.as_deref(),
        &d.narrow,
        d.private,
        d.force,
    )
}

/// What approving push request `id` pushes, brought to this machine and read here: a fetch from
/// GitHub and the env's commits, so only when the panel asks (its `created` alone plays a part).
async fn push_review(
    Path((name, id)): Path<(String, u64)>,
    Json(d): Json<Decision>,
) -> ApiResult<crate::push::Review> {
    blocking(move || {
        let ctx = Ctx::load()?;
        let req = shown(&ctx, &name, id, d.created)?;
        crate::push::prepare(&ctx, &name, &req)
    })
    .await
    .map(Json)
}

/// What the env installs, whether it holds each (read from it, so only when the panel asks)
/// and how its last installs ended: what `umpio installs` shows.
async fn installs(Path(name): Path<String>) -> ApiResult<crate::installs::Installs> {
    blocking(move || crate::installs::status(&Ctx::load()?, &name))
        .await
        .map(Json)
}

/// The last lines the env's installs printed, as they come: the panel's output.
async fn install_log(Path(name): Path<String>) -> ApiResult<Vec<String>> {
    blocking(move || {
        // The name makes a path.
        config::validate_name(&name)?;
        let paths = crate::paths::Paths::get()?;
        Ok(crate::logs::install_tail(&paths, &name, OUTPUT_LINES))
    })
    .await
    .map(Json)
}

/// The lines of install output the panel shows.
const OUTPUT_LINES: usize = 1000;

/// What approving a request as `d` would ask to confirm (its `ttl`, `force`, `var`,
/// `install_hosts` and `stop` play no part); an error says why it would be refused.
async fn approval_risks(
    State(ui): State<Ui>,
    Path((name, id)): Path<(String, u64)>,
    Json(d): Json<Decision>,
) -> ApiResult<Vec<String>> {
    blocking(move || {
        let ctx = Ctx::load()?;
        // Asked as each choice changes: the request as the UI read it, not the gate again.
        let req = ui.cache.request(&ctx, &name, id, d.created)?;
        filed_at(&req, d.created)?;
        rules::approval_risks(&Env::new(&ctx, &name), &req, &d.narrow, d.private)
    })
    .await
    .map(Json)
}

#[derive(Deserialize)]
struct Rejection {
    /// When the request shown was filed (see [`Decision`]).
    created: DateTime<Utc>,
    /// Why, for the sandbox to read.
    #[serde(default)]
    note: Option<String>,
}

async fn reject(
    State(ui): State<Ui>,
    Path((name, id)): Path<(String, u64)>,
    Json(r): Json<Rejection>,
) -> ApiResult<AccessRequest> {
    blocking(move || {
        let ctx = Ctx::load()?;
        shown(&ctx, &name, id, r.created)?;
        let note = r
            .note
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty());
        let done = rules::reject(&ctx, &name, id, note);
        ui.cache.changed_env(&name);
        done
    })
    .await
    .map(Json)
}

#[derive(Deserialize)]
struct NewRule {
    rule: Rule,
    #[serde(default)]
    force: bool,
}

async fn add_rule(Path(name): Path<String>, Json(n): Json<NewRule>) -> ApiResult<Rule> {
    blocking(move || {
        let ctx = Ctx::load()?;
        rules::add_rule_checked(&mut Env::new(&ctx, &name), n.rule, n.force)
    })
    .await
    .map(Json)
}

async fn replace_rule(
    Path((name, id)): Path<(String, String)>,
    Json(n): Json<NewRule>,
) -> ApiResult<Rule> {
    blocking(move || {
        let ctx = Ctx::load()?;
        rules::replace(&mut Env::new(&ctx, &name), &id, n.rule, n.force)
    })
    .await
    .map(Json)
}

async fn delete_rule(Path((name, id)): Path<(String, String)>) -> ApiResult<usize> {
    blocking(move || rules::remove(&mut Env::new(&Ctx::load()?, &name), &id))
        .await
        .map(Json)
}

async fn env_action(
    State(ui): State<Ui>,
    Path((name, action)): Path<(String, String)>,
) -> ApiResult<Value> {
    blocking(move || {
        let ctx = Ctx::load()?;
        // Whatever came of it, its containers may have started or stopped.
        let _changed = Changed(&ui, &name);
        match action.as_str() {
            "up" => env::up(
                &ctx,
                &name,
                &UpOptions {
                    quiet: true,
                    ..Default::default()
                },
            )?,
            "rebuild" => {
                env::remove_dev(&ctx, &name)?;
                env::up(
                    &ctx,
                    &name,
                    &UpOptions {
                        quiet: true,
                        ..Default::default()
                    },
                )?;
            }
            "selftest" => {
                let r = env::selftest(&ctx, &name, None)?;
                return Ok(serde_json::to_value(r)?);
            }
            "open" => {
                let until = egress::until(egress::parse_window(egress::WINDOW)?);
                egress::open(&ctx, &name, until)?;
            }
            "close" => {
                egress::close(&ctx, &name)?;
            }
            other => anyhow::bail!("unknown action `{other}`"),
        }
        Ok(json!({ "ok": true }))
    })
    .await
    .map(Json)
}

/// What stopping an env did.
#[derive(Serialize)]
struct Downed {
    /// The unattended pull before it, for an env whose own file says to pull at every stop.
    pull: Option<crate::autopull::Summary>,
}

async fn env_down(State(ui): State<Ui>, Path(name): Path<String>) -> ApiResult<Downed> {
    blocking(move || {
        let ctx = Ctx::load()?;
        let _changed = Changed(&ui, &name);
        let stopped = crate::autopull::stop(&ctx, &name, crate::autopull::Why::Ui, false)?;
        Ok(Downed {
            pull: stopped.report.map(|r| r.summary()),
        })
    })
    .await
    .map(Json)
}

/// The vault across envs: its state, every env's credentials, and what it holds that none
/// uses.
#[derive(Serialize)]
struct VaultView {
    /// None: the vault isn't running.
    status: Option<VaultStatus>,
    credentials: Vec<crate::credentials::Credential>,
    unused: Vec<String>,
    /// Envs whose config doesn't compile, and why.
    errors: Vec<String>,
}

async fn vault_view(State(ui): State<Ui>) -> ApiResult<VaultView> {
    blocking(move || {
        let ctx = Ctx::load()?;
        let mut credentials = Vec::new();
        let mut errors = Vec::new();
        let status = match ui.cache.states(&ctx) {
            Ok(states) => ui.cache.vault(&ctx, &states),
            Err(e) => {
                errors.push(runtime_error(&e));
                None
            }
        };
        for name in crate::config::list_envs(&ctx.paths)? {
            match env::plan(&ctx, &name) {
                Ok(p) => credentials.extend(crate::credentials::of(
                    &name,
                    &p.cfg,
                    &p.compiled,
                    status.as_ref(),
                )),
                Err(e) => errors.push(format!("{name}: {e:#}")),
            }
        }
        let unused = status
            .as_ref()
            .map(|v| crate::credentials::unused(v, &credentials))
            .unwrap_or_default();
        Ok(VaultView {
            status,
            credentials,
            unused,
            errors,
        })
    })
    .await
    .map(Json)
}

async fn vault_action(State(ui): State<Ui>, Path(action): Path<String>) -> ApiResult<Value> {
    blocking(move || {
        let ctx = Ctx::load()?;
        let _changed = ChangedVault(&ui);
        match action.as_str() {
            "unlock" => {
                let n = sync::unlock_all(&ctx)?;
                Ok(json!({ "envs": n }))
            }
            "reload" => {
                let refs = ctl::vault_status(&ctx.rt)?
                    .loaded_refs
                    .into_iter()
                    .collect();
                Ok(serde_json::to_value(sync::reload(&ctx, &refs, true)?)?)
            }
            "lock" => {
                let failed = sync::lock_all(&ctx)?;
                if !failed.is_empty() {
                    anyhow::bail!("lock incomplete: {}", failed.join("; "));
                }
                Ok(json!({ "ok": true }))
            }
            other => anyhow::bail!("unknown action `{other}`"),
        }
    })
    .await
    .map(Json)
}

async fn stream(State(ui): State<Ui>) -> Sse<impl Stream<Item = Result<SseEvent, Infallible>>> {
    let rx = ui.events.subscribe();
    let s = futures_util::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let data = serde_json::to_string(&ev).unwrap_or_default();
                    return Some((Ok(SseEvent::default().data(data)), rx));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(s).keep_alive(KeepAlive::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_the_reviewed_umpio_toml() {
        let text = "presets = [\"npm\"]\n";
        assert!(check_reviewed(text, Some(&project::sha(text))).is_ok());
        let swapped = check_reviewed("presets = [\"pypi\"]\n", Some(&project::sha(text)));
        assert!(format!("{:#}", swapped.unwrap_err()).contains("changed since you reviewed"));
        assert!(check_reviewed(text, None).is_err());
    }

    #[test]
    fn a_decision_applies_only_to_the_request_filed_when_the_one_shown_was() {
        let req: AccessRequest = serde_json::from_value(json!({
            "id": 3,
            "host": "api.example.com",
            "access": "read",
            "reason": "r",
            "status": "pending",
            "created": "2026-11-29T10:00:00.123456789Z",
        }))
        .unwrap();
        // As the UI sends it back: the `created` it was given, through JSON.
        let d: Decision = serde_json::from_value(json!({ "created": req.created })).unwrap();
        filed_at(&req, d.created).unwrap();
        let r: Rejection = serde_json::from_value(json!({ "created": req.created })).unwrap();
        filed_at(&req, r.created).unwrap();
        // The gate restarted and numbered another request 3.
        let other = filed_at(&req, req.created + TimeDelta::seconds(1)).unwrap_err();
        assert!(
            other.to_string().contains("#3 is not the one shown"),
            "{other}"
        );
        assert!(filed_at(&req, req.created - TimeDelta::nanoseconds(1)).is_err());
    }

    /// What the UI polls: each env read once, and the runtime asked once in the cache's moment.
    #[cfg(unix)]
    #[test]
    fn the_overview_reads_an_env_once_and_a_refresh_asks_the_runtime_nothing() {
        use crate::reads::{self, Reads};
        use crate::sync::tests::{asked, running_env};
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let (gate, dev, vault) = (names::gate("e"), names::dev("e"), names::vault());
        let ctx = running_env(
            d,
            &format!(
                "\"ps \"*) printf '{dev} running\\n{gate} running\\n{vault} running\\n' ;;\n\
                 *'\"op\":\"requests\"'*) echo '{{\"ok\":true,\"data\":[]}}' ;;"
            ),
        );
        let cache = super::super::cache::Cache::default();
        let store = crate::history::Store::open(&d.join("events.db")).unwrap();
        reads::take();
        let o = overview_of(&ctx, &cache, &store).unwrap();
        assert_eq!((o.envs[0].dev.as_str(), o.error), ("running", None));
        let ps = "ps -a --filter label=umpio.role --format {{.Names}} {{.State}} <";
        assert_eq!(asked(d), [ps, "status", "requests", "--version <"]);
        let once = Reads {
            file: 1,
            accepted: 1,
            state: 1,
            compile: 0,
        };
        assert_eq!(reads::take(), once);
        overview_of(&ctx, &cache, &store).unwrap();
        assert!(asked(d).is_empty());
        assert_eq!(reads::take(), once);
    }

    /// The env page's routes after the overview: whether the dev container runs is the
    /// cache's, and each reads the env's file once.
    #[cfg(unix)]
    #[test]
    fn the_env_page_takes_what_runs_from_the_overviews_look() {
        use crate::reads::{self, Reads};
        use crate::sync::tests::{asked, running_env};
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let (gate, dev, vault) = (names::gate("e"), names::dev("e"), names::vault());
        let ctx = running_env(
            d,
            &format!(
                "\"ps \"*) printf '{dev} running\\n{gate} running\\n{vault} running\\n' ;;\n\
                 *'\"op\":\"requests\"'*) echo '{{\"ok\":true,\"data\":[]}}' ;;"
            ),
        );
        // A folder, so the project's umpio.toml is read in the running env.
        let folder = d.join("web");
        std::fs::create_dir_all(&folder).unwrap();
        let path = ctx.paths.env_config("e");
        let text = std::fs::read_to_string(&path).unwrap();
        let ws = format!("{text}[workspace]\ndir = '{}'\n", folder.display());
        std::fs::write(&path, ws).unwrap();
        let cache = super::super::cache::Cache::default();
        let store = crate::history::Store::open(&d.join("events.db")).unwrap();
        overview_of(&ctx, &cache, &store).unwrap();
        asked(d);
        reads::take();

        let st = project_status_of(&ctx, &cache, "e").unwrap();
        assert_eq!(st.state, project::State::None);
        // Only the read of its umpio.toml in the env (a script of many lines).
        let calls = asked(d);
        let execs = calls.iter().filter(|c| c.starts_with("exec ")).count();
        assert!(
            execs == 1 && !calls.contains(&"inspect".into()),
            "{calls:?}"
        );
        // The file once, and the state only where the env is compiled.
        let file = |compiled| Reads {
            file: 1,
            accepted: 1,
            state: compiled,
            compile: compiled,
        };
        assert_eq!(reads::take(), file(0));

        let detail = env_detail_of(&ctx, &cache, "e".into()).unwrap();
        assert_eq!((detail.dev.as_str(), detail.error), ("running", None));
        // The gate's status, and the label its dev container was made with (`sudo`).
        let calls = crate::runtime::calls(d);
        let looks: Vec<&String> = calls
            .iter()
            .filter(|c| c.contains("container inspect"))
            .collect();
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert!(calls[0].contains(r#"{"op":"status""#), "{calls:?}");
        assert!(
            looks.len() == 1 && looks[0].contains(names::LABEL_SUDO),
            "{calls:?}"
        );
        assert_eq!(reads::take(), file(1));

        let since = Utc::now() - TimeDelta::days(1);
        egress_of(&ctx, &store, "e", since).unwrap();
        assert!(asked(d).is_empty());
        assert_eq!(reads::take(), file(1));
    }
}
