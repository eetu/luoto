//! Env lifecycle: create/start/stop/remove the networks, volumes and containers of an env,
//! and verify isolation from inside before declaring the env ready. `sync` keeps a running
//! env's gate and vault in line with its config; `state` is what the host keeps of it.

use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shared::ctl::{GateCtl, VaultStatus};
use shared::identity::{GATE_STATE_DIR, NAME, OPT_DIR, PROJECT_FILE, RUN_DIR, vars};
use shared::provision::Step;

use crate::ca::EnvCa;
use crate::compile::{Compiled, compile};
use crate::config::{self, EnvConfig, EnvFile, GlobalConfig, Isolation};
use crate::events::Mutes;
use crate::paths::Paths;
use crate::provision::{Ahead, Batch};
use crate::runtime::{Flavor, RunSpec, Runtime, exec};
use crate::state::{self, EnvState};
use crate::{
    azure, ca, ctl, deps, machine, names, personal, project, repos, secrets, ssh, sync, workspace,
};

pub const UID: &str = "1000";

pub struct Ctx {
    pub paths: Paths,
    pub global: GlobalConfig,
    pub rt: Runtime,
}

impl Ctx {
    pub fn new(paths: Paths, global: GlobalConfig, rt: Runtime) -> Self {
        Ctx { paths, global, rt }
    }

    pub fn load() -> Result<Self> {
        let paths = Paths::get()?;
        let global = config::load_global(&paths)?;
        let rt = Runtime::from_config(&global)?;
        Ok(Ctx::new(paths, global, rt))
    }

    pub fn image(&self, component: &str) -> String {
        crate::release::image(self.global.images.as_deref(), component)
    }
}

pub(crate) fn labels(env: &str, role: &str) -> Vec<(String, String)> {
    vec![
        (names::LABEL_ENV.into(), env.into()),
        (names::LABEL_ROLE.into(), role.into()),
        (shared::label!("version").into(), shared::VERSION.into()),
    ]
}

/// Hash of the run arguments plus the image ID, so a rebuilt image under the same tag also
/// counts as a changed spec.
pub(crate) fn spec_hash(rt: &Runtime, spec: &RunSpec, image_id: &str) -> String {
    let args = [
        rt.run_args(spec, false),
        spec.oci_runtime.iter().cloned().collect(),
    ]
    .concat()
    .join("\u{1f}");
    hex::encode(&Sha256::digest(format!("{args}\u{1f}{image_id}").as_bytes())[..8])
}

/// The IDs of `images` from one `image inspect`; `None` unless every one is there.
fn image_ids<const N: usize>(rt: &Runtime, images: &[String; N]) -> Option<[String; N]> {
    rt.image_ids(images)?.try_into().ok()
}

pub fn env_image(ctx: &Ctx, cfg: &EnvConfig) -> String {
    cfg.image.clone().unwrap_or_else(|| ctx.image("base"))
}

/// IDs of the images `up` runs, and whether it pulled any.
struct ImageIds {
    gate: String,
    vault: String,
    tools: String,
    dev: String,
    pulled: bool,
}

/// The gate, vault and tools images and the env's own `dev` image, each pulled (with
/// progress) when missing, as after an upgrade. A local image (`localhost/…`, a source build's)
/// can't be pulled.
fn ensure_images(ctx: &Ctx, dev: &str) -> Result<ImageIds> {
    let all = [
        ctx.image("gate"),
        ctx.image("vault"),
        ctx.image("tools"),
        dev.to_string(),
    ];
    // One call when everything is there, the common case.
    let (ids, pulled) = match image_ids(&ctx.rt, &all) {
        Some(ids) => (ids, false),
        None => {
            for img in &all {
                ensure_image(ctx, img)?;
            }
            let ids = image_ids(&ctx.rt, &all).context("inspect the env's images")?;
            (ids, true)
        }
    };
    let [gate, vault, tools, dev] = ids;
    Ok(ImageIds {
        gate,
        vault,
        tools,
        dev,
        pulled,
    })
}

/// `image`, pulled (with progress) when missing. A local image (`localhost/…`, a source
/// build's) can't be pulled.
pub fn ensure_image(ctx: &Ctx, image: &str) -> Result<()> {
    if ctx.rt.image_exists(image) {
        return Ok(());
    }
    if image.starts_with("localhost/") {
        bail!("missing image {image}: a local image (`umpio setup` builds umpio's own)");
    }
    ctx.rt.pull(image)
}

/// Create the env's volume `what` (`work`, `home`, …) unless it exists; true when it was
/// created.
pub fn create_volume(ctx: &Ctx, env: &str, what: &str) -> Result<bool> {
    ctx.rt
        .create_volume(&names::volume(env, what), &labels(env, what))
}

/// Where the user namespace of env `octet`'s dev container starts. In umpio's VM each env's
/// dev container has its own ID range, and its root is not the VM user that owns podman (so
/// not the vault's or other envs' owner either).
pub fn dev_id_map(rt: &Runtime, octet: u8) -> Option<u32> {
    machine::is_umpio(rt.connection.as_deref()).then(|| machine::dev_id_start(octet))
}

/// The vault, running, and what it holds.
pub fn ensure_vault(ctx: &Ctx) -> Result<VaultStatus> {
    crate::progress::wait("starting the vault", || {
        let id = image_ids(&ctx.rt, &[ctx.image("vault")]).map_or_else(String::new, |[id]| id);
        start_vault(ctx, &id)
    })
}

/// Where the vault serves gates: its socket volume on podman and Docker, a folder of its
/// image (owned by its user) on Apple, where it publishes one socket from there.
const VAULT_SOCKETS: &str = shared::identity::VAULT_SOCKETS_DIR;
const APPLE_VAULT_SOCKET: &str = shared::dir!(vault_sockets, "vault.sock");

/// The vault from its image `image_id`, its egress network and its socket volume, and what it
/// holds once it answers.
fn start_vault(ctx: &Ctx, image_id: &str) -> Result<VaultStatus> {
    let rt = &ctx.rt;
    let apple = rt.flavor == Flavor::Apple;
    let net = names::vault_out_net();
    let subnet = names::vault_out_subnet();
    let up = format!("{} up", names::instance());
    nat_network(
        ctx,
        &net,
        &subnet,
        &labels("", "vault"),
        &names::vault(),
        &up,
    )?;
    let mut spec = RunSpec {
        name: names::vault(),
        image: ctx.image("vault"),
        hostname: Some(names::vault()),
        networks: vec![(net, None)],
        env: vec![
            (vars::CTL_SOCKET.into(), shared::ctl::CTL_SOCKET.into()),
            (vars::VAULT_SOCKETS.into(), VAULT_SOCKETS.into()),
        ],
        mounts: vec![(names::vault_sockets(), VAULT_SOCKETS.into(), false)],
        cap_drop_all: true,
        read_only: true,
        tmpfs: vec![concat!(shared::dir!(run), ":rw,mode=1777,size=1m").into()],
        ulimits: vec!["core=0".into()],
        memory: Some(SMALL_MEMORY.into()),
        no_swap: true,
        restart: Some("on-failure".into()),
        labels: labels("", "vault"),
        log_mb: Some(VAULT_LOG_MB),
        ..Default::default()
    };
    if apple {
        // A volume there is attached to one running container, and a socket on a tmpfs or a
        // read-only root is not published: the vault's own folder holds the one socket.
        let host = vault_socket(ctx);
        #[cfg(unix)]
        if let Some(dir) = host.parent() {
            own_dir(dir)?;
        }
        spec.env = vec![
            (vars::CTL_SOCKET.into(), shared::ctl::CTL_SOCKET.into()),
            (vars::VAULT_SOCKET.into(), APPLE_VAULT_SOCKET.into()),
        ];
        spec.mounts.clear();
        spec.read_only = false;
        spec.published_sockets = vec![(host.display().to_string(), APPLE_VAULT_SOCKET.into())];
    } else {
        rt.create_volume(&names::vault_sockets(), &labels("", "vault"))?;
    }
    start_or_create(ctx, &spec, image_id, None)?;
    wait_until(Duration::from_secs(20), || ctl::vault_status(rt).ok())
        .context("vault did not come up")
}

/// The NAT network `net`. On Apple, one on another subnet, or one whose subnet can't be read,
/// goes first, with container `on`, the one on it, so both are made anew; `up` is the command
/// that tries again.
fn nat_network(
    ctx: &Ctx,
    net: &str,
    subnet: &str,
    labels: &[(String, String)],
    on: &str,
    up: &str,
) -> Result<()> {
    let rt = &ctx.rt;
    if rt.flavor == Flavor::Apple
        && let Some(old) = rt.network_subnet(net)
    {
        if old.as_deref() == Some(subnet) {
            return Ok(());
        }
        rt.remove_container(on)?;
        rt.run(["network", "rm", net]).with_context(|| {
            format!("network `{net}` didn't move to {subnet}: `{up}` tries again")
        })?;
    }
    rt.create_bridge_network(net, subnet, labels)
}

/// Memory of the gate and vault: their VMs on Apple (its default is 1 GB a container), their
/// limit elsewhere, which also keeps them out of swap.
const SMALL_MEMORY: &str = "512M";
/// The dev VM's memory on Apple when the env sets none.
const APPLE_DEV_MEMORY: &str = "8G";

/// What `start_or_create` did.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Launch {
    AlreadyRunning,
    Started,
    Created,
}

/// Start a stopped container, (re)create one whose spec (or image, `image_id`) changed, unless
/// it is env `keep`'s dev container, which `umpio up --recreate` recreates.
fn start_or_create(
    ctx: &Ctx,
    spec: &RunSpec,
    image_id: &str,
    keep: Option<&str>,
) -> Result<Launch> {
    let rt = &ctx.rt;
    let hash = spec_hash(rt, spec, image_id);
    let mut spec = spec.clone();
    spec.labels.push((names::LABEL_SPEC.into(), hash.clone()));
    match rt.container_state_label(&spec.name, names::LABEL_SPEC) {
        None => {
            rt.create_and_start(&spec)?;
            Ok(Launch::Created)
        }
        Some((state, label)) => {
            let same = label == hash;
            if !same && keep.is_none() {
                rt.remove_container(&spec.name)?;
                rt.create_and_start(&spec)?;
                return Ok(Launch::Created);
            }
            if let Some(env) = keep.filter(|_| !same) {
                crate::progress::note(&format!(
                    "{} was created from an older config or umpio version; \
                     `umpio up -e {env} --recreate` applies it (volumes are kept)",
                    spec.name
                ));
            }
            if state == "running" {
                return Ok(Launch::AlreadyRunning);
            }
            rt.run(["start", &spec.name])?;
            Ok(Launch::Started)
        }
    }
}

/// Poll until `ready` gives a value, and return it.
fn wait_until<T>(timeout: Duration, mut ready: impl FnMut() -> Option<T>) -> Result<T> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Some(v) = ready() {
            return Ok(v);
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    bail!("timed out after {}s", timeout.as_secs())
}

fn static_dev_env(env: &str, gate_ip: Ipv4Addr) -> Vec<(String, String)> {
    let proxy = format!("http://{}:{}", shared::GATE_HOST, shared::PROXY_PORT);
    let no_proxy = format!("localhost,127.0.0.1,::1,{},{gate_ip}", shared::GATE_HOST);
    let bundle = shared::CA_BUNDLE.to_string();
    let mut v: Vec<(String, String)> = vec![
        (vars::ENV.into(), env.into()),
        (vars::GATE_IP.into(), gate_ip.to_string()),
        (vars::UID.into(), UID.into()),
    ];
    for k in shared::PROXY_VARS {
        v.push((k.into(), proxy.clone()));
    }
    for k in shared::NO_PROXY_VARS {
        v.push((k.into(), no_proxy.clone()));
    }
    for k in shared::CA_VARS {
        v.push((k.into(), bundle.clone()));
    }
    v.push(("NODE_USE_ENV_PROXY".into(), "1".into()));
    v
}

pub struct Plan {
    /// The env's file.
    pub path: PathBuf,
    /// Its config with the accepted umpio.toml layered in.
    pub cfg: EnvConfig,
    /// `None` until the env's first `up`.
    pub state: Option<EnvState>,
    pub compiled: Compiled,
    pub image: String,
}

/// The env's own file with the credentials of the libraries it `uses` (`library::lend`): what
/// it has, as a check for a credential reads it. A change is written to its file alone.
pub fn own(ctx: &Ctx, env: &str) -> Result<EnvConfig> {
    Env::new(ctx, env).into_own()
}

/// The env's config as `up` applies it: the user's file with the credentials it `uses` and the
/// accepted umpio.toml layered in, config.toml's options for its agents, denies, mutes and
/// `[install]`, what the user's file drops (`-name`) left out, and the organization baseline over
/// all of them.
pub fn layered(ctx: &Ctx, env: &str) -> Result<EnvConfig> {
    Env::new(ctx, env).into_layered()
}

/// The env's workspace as `up` applies it: its file's, with the accepted umpio.toml's repos.
/// Read without the libraries it `uses` or the organization baseline, which bind what it starts
/// and reaches, never bringing its work back.
pub fn workspace(ctx: &Ctx, env: &str) -> Result<crate::config::Workspace> {
    Env::new(ctx, env).workspace()
}

/// What the env's egress views leave out.
pub fn mutes(ctx: &Ctx, env: &str) -> Result<Mutes> {
    Env::new(ctx, env).mutes()
}

/// What the env's config compiles to, changing nothing: expired grants are left out here (`up`
/// drops them from the file), and an env that was never up has no gate address in its policy.
pub fn plan(ctx: &Ctx, env: &str) -> Result<Plan> {
    Env::new(ctx, env).into_plan()
}

/// One env as a command reads it: its file, [`own`], its accepted umpio.toml, [`layered`], its
/// state, [`plan`] and its containers' states, each read (or compiled) once, from what it read
/// before. A write through it ([`Env::edit`]) clears what depends on what it wrote, and the
/// borrow checker keeps a value read before from being used after; a write elsewhere, by a
/// helper given the env's name, is followed by the `changed_*` that matches it, and a
/// container started or stopped by [`Env::changed`]. Others may write while the user
/// answers a question, so a handle never lives across one. A read that fails is not kept:
/// asked again, it fails again, as it did.
pub struct Env<'a> {
    pub ctx: &'a Ctx,
    pub name: &'a str,
    file: OnceCell<EnvConfig>,
    own: OnceCell<EnvConfig>,
    accepted: OnceCell<Option<(String, project::ProjectConfig)>>,
    layered: OnceCell<EnvConfig>,
    state: OnceCell<Option<EnvState>>,
    plan: OnceCell<Plan>,
    containers: OnceCell<HashMap<String, (String, String)>>,
}

/// The value `cell` holds, or `make`'s, kept there when it succeeds.
fn memo<T>(cell: &OnceCell<T>, make: impl FnOnce() -> Result<T>) -> Result<&T> {
    if let Some(v) = cell.get() {
        return Ok(v);
    }
    let v = make()?;
    Ok(cell.get_or_init(|| v))
}

impl<'a> Env<'a> {
    pub fn new(ctx: &'a Ctx, name: &'a str) -> Self {
        Env {
            ctx,
            name,
            file: OnceCell::new(),
            own: OnceCell::new(),
            accepted: OnceCell::new(),
            layered: OnceCell::new(),
            state: OnceCell::new(),
            plan: OnceCell::new(),
            containers: OnceCell::new(),
        }
    }

    /// The env's file as the user wrote it (`EnvConfig::load`).
    pub fn file(&self) -> Result<&EnvConfig> {
        memo(&self.file, || EnvConfig::load(&self.ctx.paths, self.name))
    }

    /// Where its file is.
    pub fn path(&self) -> PathBuf {
        self.ctx.paths.env_config(self.name)
    }

    /// [`own`]: its file with its libraries' credentials.
    pub fn own(&self) -> Result<&EnvConfig> {
        memo(&self.own, || self.lent(self.file()?.clone()))
    }

    /// The accepted umpio.toml's text and settings (`project::accepted`).
    pub fn accepted(&self) -> Option<&(String, project::ProjectConfig)> {
        self.accepted
            .get_or_init(|| project::accepted(self.ctx, self.name))
            .as_ref()
    }

    /// [`layered`]: its config as `up` applies it.
    pub fn layered(&self) -> Result<&EnvConfig> {
        memo(&self.layered, || self.layer(self.own()?.clone()))
    }

    /// [`workspace`].
    pub fn workspace(&self) -> Result<crate::config::Workspace> {
        let mut cfg = self.file()?.clone();
        if let Some((_, p)) = self.accepted() {
            project::layer(&mut cfg, p);
        }
        Ok(cfg.workspace)
    }

    /// [`mutes`].
    pub fn mutes(&self) -> Result<Mutes> {
        Ok(Mutes::new(&self.ctx.global.mutes_for(self.file()?)))
    }

    /// Its state; `None` until its first `up`.
    pub fn state(&self) -> Result<Option<&EnvState>> {
        Ok(memo(&self.state, || EnvState::load(&self.ctx.paths, self.name))?.as_ref())
    }

    /// [`plan`]: what its config compiles to.
    pub fn plan(&self) -> Result<&Plan> {
        memo(&self.plan, || self.compile_plan())
    }

    /// Its dev container, its gate and the vault, each that is there: its state and when it
    /// last started (`Runtime::starts`), from one call; none when the runtime didn't answer.
    pub fn containers(&self) -> &HashMap<String, (String, String)> {
        self.containers.get_or_init(|| {
            let name = self.name;
            self.ctx
                .rt
                .starts(&[names::vault(), names::gate(name), names::dev(name)])
        })
    }

    /// Whether `container`, one of [`Env::containers`], runs.
    pub fn runs(&self, container: &str) -> bool {
        self.containers()
            .get(container)
            .is_some_and(|(state, _)| state == "running")
    }

    fn compile_plan(&self) -> Result<Plan> {
        let cfg = self.layered()?.clone();
        let state = self.state()?.cloned();
        self.compiled(cfg, state)
    }

    /// [`Env::own`], taken: what it holds is not cloned.
    pub fn into_own(mut self) -> Result<EnvConfig> {
        match self.own.take() {
            Some(cfg) => Ok(cfg),
            None => {
                let file = self.take_file()?;
                self.lent(file)
            }
        }
    }

    /// [`Env::layered`], taken.
    pub fn into_layered(mut self) -> Result<EnvConfig> {
        self.take_layered()
    }

    /// [`Env::plan`], taken.
    pub fn into_plan(mut self) -> Result<Plan> {
        if let Some(p) = self.plan.take() {
            return Ok(p);
        }
        let cfg = self.take_layered()?;
        let state = match self.state.take() {
            Some(s) => s,
            None => EnvState::load(&self.ctx.paths, self.name)?,
        };
        self.compiled(cfg, state)
    }

    /// [`Env::plan`], taken out of the handle, which keeps what it was compiled from: asked
    /// again, it is compiled again.
    pub fn take_plan(&mut self) -> Result<Plan> {
        match self.plan.take() {
            Some(p) => Ok(p),
            None => self.compile_plan(),
        }
    }

    fn take_file(&mut self) -> Result<EnvConfig> {
        match self.file.take() {
            Some(cfg) => Ok(cfg),
            None => EnvConfig::load(&self.ctx.paths, self.name),
        }
    }

    fn take_layered(&mut self) -> Result<EnvConfig> {
        if let Some(cfg) = self.layered.take() {
            return Ok(cfg);
        }
        let own = match self.own.take() {
            Some(cfg) => cfg,
            None => {
                let file = self.take_file()?;
                self.lent(file)?
            }
        };
        self.layer(own)
    }

    /// `cfg`, its file, with its libraries' credentials.
    fn lent(&self, mut cfg: EnvConfig) -> Result<EnvConfig> {
        crate::library::lend(&self.ctx.global, self.name, &mut cfg)?;
        Ok(cfg)
    }

    /// `cfg`, its own, as `up` applies it.
    fn layer(&self, mut cfg: EnvConfig) -> Result<EnvConfig> {
        let ctx = self.ctx;
        if let Some((_, p)) = self.accepted() {
            project::layer(&mut cfg, p);
        }
        cfg.agents.fill_options(&ctx.global.agents);
        ctx.global.layer_under(&mut cfg);
        cfg.drops.clone().apply(&mut cfg);
        cfg.baseline = crate::baseline::load()?;
        Ok(cfg)
    }

    /// `cfg`, layered, compiled for an env in `state`.
    fn compiled(&self, cfg: EnvConfig, state: Option<EnvState>) -> Result<Plan> {
        let gate = state.as_ref().map(|s| names::addrs(s.octet).gate);
        let compiled = compile(self.name, &cfg, gate, &azure::aliases(&cfg.workspace))?;
        for r in compiled.vault_refs() {
            secrets::check_vault_ref(&r)?;
        }
        for r in compiled.sandbox_refs.values() {
            secrets::check_ref(r)?;
        }
        Ok(Plan {
            path: self.path(),
            image: env_image(self.ctx, &cfg),
            cfg,
            state,
            compiled,
        })
    }

    /// Change the env's file with `f` (`EnvFile` saves what it changes). What was read of it
    /// is cleared; once `f` succeeds its file is what `f` left, as written.
    pub fn edit<T>(&mut self, f: impl FnOnce(&mut EnvFile) -> Result<T>) -> Result<T> {
        let mut file = EnvFile::load(&self.ctx.paths, self.name)?;
        let done = f(&mut file);
        self.changed_file();
        if done.is_ok() {
            let _ = self.file.set(file.cfg);
        }
        done
    }

    /// Its file was written elsewhere.
    pub fn changed_file(&mut self) {
        self.file.take();
        self.own.take();
        self.layered.take();
        self.plan.take();
    }

    /// Its state was written elsewhere.
    pub fn changed_state(&mut self) {
        self.state.take();
        self.plan.take();
    }

    /// Any part of it may have been written elsewhere (by code that takes no handle).
    pub fn changed(&mut self) {
        *self = Env::new(self.ctx, self.name);
    }
}

/// Fill the tools volume from the tools image (`tools_id`), with `ca_pem`, unless it holds them
/// already: the env's CA (`env/ca.crt`), then the CAs the env trusts, one file each
/// (`env/cas/`), which init.sh installs. True when the volume was created.
fn populate_tools(
    ctx: &Ctx,
    env: &str,
    state: &EnvState,
    tools_id: &str,
    ca_pem: &str,
) -> Result<bool> {
    let vol = names::volume(env, "tools");
    let created = ctx.rt.create_volume(&vol, &labels(env, "tools"))?;
    let stamp = hex::encode(Sha256::digest(format!("{tools_id}\u{1f}{ca_pem}")));
    if !created && state.tools.as_deref() == Some(stamp.as_str()) {
        return Ok(false);
    }
    let mount = if ctx.rt.flavor == Flavor::Apple {
        // A volume is attached to one running container at a time there: the dev container
        // stops while the volume fills, and `up` starts it again.
        ctx.rt.stop(&names::dev(env))?;
        [
            "--mount".to_string(),
            format!("type=volume,source={vol},target={OPT_DIR}"),
        ]
    } else {
        ["-v".to_string(), format!("{vol}:{OPT_DIR}")]
    };
    ctx.rt.run_stdin(
        [
            "run",
            "--rm",
            "-i",
            "--network",
            "none",
            &mount[0],
            &mount[1],
            &ctx.image("tools"),
            "sh",
            "-c",
            concat!(
                "rm -rf ",
                shared::dir!(opt),
                "/* && cp -a /dist/. ",
                shared::dir!(opt),
                "/ && mkdir -p ",
                shared::dir!(opt, "env/cas"),
                " && cd ",
                shared::dir!(opt, "env"),
                " && awk '/BEGIN CERTIFICATE/{n++} n==1{print > \"ca.crt\"} \
                 n>1{print > (\"cas/\" n \".crt\")}'"
            ),
        ],
        ca_pem.as_bytes(),
    )?;
    EnvState::update(&ctx.paths, env, |s| s.tools = Some(stamp))?;
    Ok(created)
}

/// Each volume mounted under `/v`: discarding set in its filesystem (on the block device under
/// the mount), which every later mount takes, then a trim of what went before.
const DISCARD: &str = "set -e; for m in /v/*; do \
     tune2fs -o discard \"$(awk -v m=\"$m\" '$2 == m { print $1 }' /proc/mounts)\" >/dev/null; \
     fstrim \"$m\"; done";

/// On Apple a volume is a sparse disk image that keeps every block a file ever used, unless
/// its filesystem discards what files free: set once per volume. That needs `SYS_ADMIN` and
/// the volume attached to no other container, so a container of its own does it while the env
/// is stopped. `volumes` are the env's, each with whether this `up` created it; one not done
/// waits for the next `up`.
fn discard_volumes(ctx: &Ctx, env: &str, state: &EnvState, volumes: &[(&str, bool)]) -> Result<()> {
    if ctx.rt.flavor != Flavor::Apple {
        return Ok(());
    }
    let todo = to_discard(volumes, &state.discard);
    if todo.is_empty() {
        return Ok(());
    }
    let stopped = ![names::dev(env), names::gate(env)]
        .iter()
        .any(|c| ctx.rt.is_running(c));
    let done = stopped
        && crate::progress::wait("trimming the env's volumes", || {
            let mut args: Vec<String> = [
                "run",
                "--rm",
                "--network",
                "none",
                "--cap-drop",
                "ALL",
                "--cap-add",
                "SYS_ADMIN",
            ]
            .map(String::from)
            .to_vec();
            for v in &todo {
                args.push("--mount".into());
                args.push(format!(
                    "type=volume,source={},target=/v/{v}",
                    names::volume(env, v)
                ));
            }
            args.extend([ctx.image("tools"), "sh".into(), "-c".into(), DISCARD.into()]);
            ctx.rt.run(args)
        })
        .inspect_err(|e| {
            crate::progress::warn(&format!(
                "the env's volumes keep deleted files' space on this Mac ({e:#}); the next \
                 `{} up -e {env}` of the stopped env tries again",
                names::instance()
            ))
        })
        .is_ok();
    if done || todo.iter().any(|v| state.discard.contains(*v)) {
        EnvState::update(&ctx.paths, env, |s| {
            for v in &todo {
                if done {
                    s.discard.insert(v.to_string());
                } else {
                    s.discard.remove(*v);
                }
            }
        })?;
    }
    Ok(())
}

/// What of `volumes` (each with whether this `up` created it) isn't set to discard: one created
/// now is not, whatever `done` says of the volume of that name before it.
fn to_discard<'a>(volumes: &[(&'a str, bool)], done: &BTreeSet<String>) -> Vec<&'a str> {
    volumes
        .iter()
        .filter(|(v, created)| *created || !done.contains(*v))
        .map(|(v, _)| *v)
        .collect()
}

#[derive(Default)]
pub struct UpOptions {
    /// Skip the isolation self-test after a start.
    pub no_selftest: bool,
    pub quiet: bool,
    /// Leave out the closing block (`env … is up` and the commands for it): the env was
    /// running, and the command is about something in it.
    pub brief: bool,
    /// Install what a remote cloned into the workspace pins without asking (`init --yes`).
    pub accept_installs: bool,
}

/// Remove the dev container so the next `up` makes a new one; workspace and home volumes stay.
pub fn remove_dev(ctx: &Ctx, env: &str) -> Result<()> {
    // The VM first: with it stopped there is no container to see, so none would go.
    ensure_vm(ctx)?;
    ctx.rt.remove_container(&names::dev(env))
}

/// Discard the env's home volume, and the dev container that mounts it (a volume in use can't
/// go); the next `up` makes both anew. Whether there was a home to discard.
pub fn reset_home(ctx: &Ctx, env: &str) -> Result<bool> {
    ensure_vm(ctx)?;
    let _waiting = crate::progress::waiting("discarding the home");
    let vol = names::volume(env, "home");
    if !ctx.rt.volume_exists(&vol) {
        return Ok(false);
    }
    ctx.rt.remove_container(&names::dev(env))?;
    ctx.rt.run(["volume", "rm", &vol])?;
    Ok(true)
}

/// On macOS and Windows, podman envs run only in umpio's own VM, started here if needed.
pub fn ensure_vm(ctx: &Ctx) -> Result<()> {
    if ctx.rt.flavor == Flavor::Apple {
        return machine::ensure_apple_service(&ctx.rt);
    }
    if ctx.rt.flavor != Flavor::Podman || !machine::supported() {
        return Ok(());
    }
    if !machine::is_umpio(ctx.rt.connection.as_deref()) {
        bail!(
            "umpio runs envs in its own VM, which mounts none of your folders: run `umpio setup`"
        );
    }
    machine::start(&ctx.rt.bin, false)
}

/// What the env's agents, repos and project need and its config doesn't say: asked on a
/// terminal, before the gate starts, so it has the answers (`agents::ask_missing`,
/// `repos::ask_missing`, `needs::ask`).
fn ask_credentials(ctx: &Ctx, env: &str) -> Result<()> {
    let cfg = layered(ctx, env)?;
    crate::agents::ask_missing(ctx, env, &cfg)?;
    repos::ask_missing(ctx, env, &cfg)?;
    crate::needs::ask(ctx, env, crate::wizard::Mode::Missing)?;
    Ok(())
}

pub fn up(ctx: &Ctx, env: &str, opts: &UpOptions) -> Result<()> {
    crate::from_luoto::moved(&ctx.paths, env)?;
    let (image, ids) = preflight(ctx, env, opts)?;
    // A pull of the stopped env reads its volume, and `umpio prune --envs` removes it: the
    // env starts once that has ended, if it is still there.
    let pulling = crate::autopull::lock(&ctx.paths, env)?;
    if !ctx.paths.env_config(env).exists() {
        return Err(config::no_env(env));
    }
    let state = state::ensure(ctx, env, &image)?;
    crate::used::started(&ctx.paths, env);
    // Its warnings are about choices the user made: `edit` and `status` show them.
    let mut p = plan(ctx, env)?;
    fill_agrees(env, &state, &p.cfg.workspace)?;
    let rt = &ctx.rt;
    let a = names::addrs(state.octet);
    let (env_ca, made) = ca::ensure(&ctx.paths.env_state(env), env)?;
    if let ca::Made::Renewed(old) = made {
        err_text!("{}", ca::renewal_note(old, &env_ca));
    }
    // What the dev container trusts besides the public roots: the env's CA, then the CAs its
    // config trusts (`trust.rs`).
    let trust = format!("{}{}", env_ca.cert_pem, p.compiled.trusted_cas.concat());
    let ca_sha = hex::encode(Sha256::digest(trust.as_bytes()));
    // A renewal counts on its own: `dev_ca` is unset until a start records it.
    let stale_ca = matches!(made, ca::Made::Renewed(_))
        || state.dev_ca.as_deref().is_some_and(|h| h != ca_sha);

    // Quick when the env runs, so it says nothing then.
    let starting = crate::progress::waiting(&format!("starting `{env}`"));
    let held = crate::progress::wait("starting the vault", || start_vault(ctx, &ids.vault))?;
    sync::rebind_running(ctx, Some(env), &held);

    // On Apple the dev container's only link is the tun device to its gate: no env network.
    let apple = rt.flavor == Flavor::Apple;
    networks(ctx, env, &a, apple)?;
    let fresh_work = ensure_volumes(ctx, env, &p, &state, &ids, &trust)?;

    let gate = start_gate(ctx, env, &p, &state, &env_ca, &ids.gate)?;
    // On Apple the dev container keeps its tun device when the gate restarts: the host link
    // joins it to the new gate.
    let restart = if gate != Launch::AlreadyRunning && !apple {
        Restart::Gate
    } else if stale_ca {
        Restart::Ca
    } else {
        Restart::No
    };
    let dev = start_dev(ctx, env, &p, &state, &ids, restart)?;
    crate::autopull::started(&ctx.paths, env);
    drop(pulling);
    if state.dev_ca.as_deref() != Some(ca_sha.as_str()) {
        EnvState::update(&ctx.paths, env, |s| s.dev_ca = Some(ca_sha))?;
    }
    // Containers that were already running passed the self-test when they started.
    let restarted = gate != Launch::AlreadyRunning || dev != Launch::AlreadyRunning;
    after_start(
        ctx,
        env,
        &p,
        &state,
        restarted && !opts.no_selftest,
        opts.quiet,
    )?;
    drop(starting);

    let (cloned_workspace, copy_folders, seeded_repos) =
        fill_workspace(ctx, env, &p, &state, fresh_work)?;
    let installs_pending = cloned_workspace || state.installs_pending;
    if project::review(ctx, env)? {
        restart_reviewed(ctx, env, &mut p, &state, &env_ca, &ids, opts)?;
    }
    let (seeded, cloned) = seed_repos(ctx, env, &p, &state, copy_folders, &seeded_repos)?;
    let install = offer_suggestions(ctx, env, &mut p, cloned, installs_pending, opts)?;
    let (user, ahead) = run_installs(ctx, env, &p, &state, install, opts)?;

    crate::watch::spawn(ctx);

    if !opts.quiet {
        for l in &p.compiled.left_out {
            crate::progress::warn(l);
        }
    }
    let open = egress_open(env, &p, opts);
    if opts.quiet || opts.brief {
        seeded.warn();
    } else {
        say_up(env, &p, dev, &seeded);
        say_next(ctx, env, ahead, &user, open);
        // Now that the gate and vault run on the new images, the old ones are unused.
        if ids.pulled {
            crate::disk::note_superseded(ctx);
        }
        crate::disk::hint_growth(ctx, env);
    }
    Ok(())
}

/// What `up` checks and asks before it takes the env's lock: the dev image and the IDs of
/// the gate, vault and tools images.
fn preflight(ctx: &Ctx, env: &str, opts: &UpOptions) -> Result<(String, ImageIds)> {
    crate::azure_identity::forget_login_needed();
    ensure_vm(ctx)?;
    if !opts.quiet {
        crate::disk::warn_if_low(ctx);
    }
    EnvFile::load(&ctx.paths, env)?.prune_expired()?;
    ask_credentials(ctx, env)?;
    let cfg = layered(ctx, env)?;
    sudo_enforceable(ctx, env, &cfg)?;
    if let Some(why) = cfg
        .baseline
        .refuses_start(ctx.rt.flavor, ctx.global.gvisor.is_some())
    {
        bail!("env `{env}` can't start: {why}");
    }
    let image = env_image(ctx, &cfg);
    let ids = ensure_images(ctx, &image)?;
    Ok((image, ids))
}

/// Until when the env's egress is open, if it is: said here on a quiet or brief `up`, in
/// its last lines otherwise.
fn egress_open(
    env: &str,
    p: &Plan,
    opts: &UpOptions,
) -> Option<Option<chrono::DateTime<chrono::Utc>>> {
    let open = p
        .compiled
        .policy
        .open_at(chrono::Utc::now())
        .map(|o| o.until);
    if let Some(until) = open
        && (opts.quiet || opts.brief)
    {
        let width = crate::text::columns().saturating_sub(10);
        err!(
            "egress of `{env}` is {}",
            crate::egress::state_line(env, until, width)
        );
    }
    open
}

/// The env's networks: its internal one, made when missing (not on Apple, where the dev
/// container's only link is its tun device), and the gate's NAT network.
fn networks(ctx: &Ctx, env: &str, a: &names::Addrs, apple: bool) -> Result<()> {
    let rt = &ctx.rt;
    let new_net = !apple && !rt.network_exists(&names::internal_net(env));
    if new_net
        && let Some((holder, _)) = rt
            .subnets()
            .unwrap_or_default()
            .into_iter()
            .find(|(_, s)| *s == a.subnet)
    {
        let me = names::instance();
        bail!(
            "network `{holder}` already uses this env's subnet {}: `{me} export -e {env}`, \
             `{me} rm -e {env}` and `{me} import {env}.umpio.tar` move the env to a free one",
            a.subnet
        );
    }
    if new_net {
        rt.create_internal_network(
            &names::internal_net(env),
            &a.subnet,
            &a.gateway.to_string(),
            Some(&a.gate.to_string()),
            &labels(env, "net"),
        )?;
    }
    nat_network(
        ctx,
        &names::egress_net(env),
        &a.egress_subnet,
        &labels(env, "net"),
        &names::gate(env),
        &format!("{} up -e {env}", names::instance()),
    )?;
    Ok(())
}

/// The env's volumes, made where missing, the sandbox tools copied in, discarding set once:
/// whether the workspace volume was made now.
fn ensure_volumes(
    ctx: &Ctx,
    env: &str,
    p: &Plan,
    state: &EnvState,
    ids: &ImageIds,
    trust: &str,
) -> Result<bool> {
    // The workspace is filled once per volume: the host remembers that it did, but a volume
    // created now (a new VM, a removed volume) starts empty whatever the host remembers.
    let fresh_work = create_volume(ctx, env, "work")?;
    let mut volumes = vec![("work", fresh_work)];
    for v in ["home", "gate"] {
        volumes.push((v, create_volume(ctx, env, v)?));
    }
    // Only an env that receives a share has one: an env without keeps its spec.
    if !p.cfg.shares.is_empty() {
        volumes.push(("shares", create_volume(ctx, env, "shares")?));
    }
    // Where a helper mounts the env's folder for its `/workspace` (`mounts.rs`).
    if crate::mounts::served(&ctx.rt, &p.cfg) {
        volumes.push(("served", create_volume(ctx, env, "served")?));
    }
    let fresh_tools = crate::progress::wait("copying umpio's tools into the env", || {
        populate_tools(ctx, env, state, &ids.tools, trust)
    })?;
    volumes.push(("tools", fresh_tools));
    discard_volumes(ctx, env, state, &volumes)?;
    Ok(fresh_work)
}

/// The env's folder or remote into `/workspace`, when it goes in: whether the env's own
/// remote was cloned now, whether folders of this machine may be copied in, and the repos
/// the volume holds already.
fn fill_workspace(
    ctx: &Ctx,
    env: &str,
    p: &Plan,
    state: &EnvState,
    fresh_work: bool,
) -> Result<(bool, bool, BTreeSet<String>)> {
    // Nothing the clone of the env's own remote brings runs, installs or is granted until the
    // user has seen its umpio.toml (`project::review`) and what it would install (below).
    let mut cloned_workspace = false;
    let ws = &p.cfg.workspace;
    // A remote whose access was left for later: its clone would only fail.
    let waits = |ws: &crate::config::Workspace| {
        ws.dir.is_none() && ws.url.as_deref().is_some_and(|u| repos::waits(env, u))
    };
    let Fill {
        refill,
        needs_yes,
        seeded: seeded_repos,
    } = fill(state, fresh_work, ws);
    let copy_folders = !needs_yes || copy_imported(ctx, env, ws)?;
    if refill && !waits(ws) && (ws.dir.is_none() || copy_folders) {
        match (&ws.dir, &ws.url) {
            // Mounted, not copied: the env's umpio.toml is the folder's.
            (Some(dir), _) if ws.mount => {
                let dir = workspace::canonical(dir)?;
                if let Ok(Some(text)) = crate::project::read_host(&dir) {
                    crate::project::set_taken(ctx, env, &text)?;
                }
            }
            (Some(dir), _) => {
                let dir = workspace::canonical(dir)?;
                let pushed = crate::progress::step(
                    &format!("copying {} into the env", crate::ssh::tilde(&dir)),
                    || workspace::push(ctx, env, &dir, None),
                )?;
                workspace::keep_base(ctx, env, None, &dir, pushed.files);
                out!(
                    "copied {} file(s); bring changes back with `umpio pull -e {env}`",
                    pushed.count
                );
                // The env's umpio.toml is the folder's, until the env changes it. One that
                // can't be read here (a link, too large) is refused where it is reviewed.
                if let Ok(Some(text)) = crate::project::read_host(&dir) {
                    crate::project::set_taken(ctx, env, &text)?;
                }
            }
            (None, Some(url)) => {
                let locked = repos::creds_locked(ctx, env);
                if let Err(e) =
                    repos::clone_workspace(ctx, env, url, ws.branch.as_deref(), locked, &p.cfg)
                {
                    if repos::undecline(ctx, env, url)? {
                        crate::progress::note(&format!(
                            "it was answered as public; `umpio up -e {env}` asks for its access \
                             again"
                        ));
                    }
                    return Err(e);
                }
                cloned_workspace = true;
            }
            // A virtual workspace: /workspace holds its repos, if any, and nothing of its own.
            (None, None) => {}
        }
        // The install question outlives this `up`: one cut short, or unable to ask, leaves it
        // for the next.
        let mounted = ws.mount && ws.dir.is_some();
        EnvState::update(&ctx.paths, env, |s| filled(s, cloned_workspace, mounted))?;
    }
    Ok((cloned_workspace, copy_folders, seeded_repos))
}

/// After the user accepted the env's umpio.toml: its credentials asked, and the gate and
/// dev container started with its settings.
fn restart_reviewed(
    ctx: &Ctx,
    env: &str,
    p: &mut Plan,
    state: &EnvState,
    env_ca: &EnvCa,
    ids: &ImageIds,
    opts: &UpOptions,
) -> Result<()> {
    let apple = ctx.rt.flavor == Flavor::Apple;
    // Its agents and repos may need credentials too.
    ask_credentials(ctx, env)?;
    // The accepted settings reach the gate (policy, credentials, ports) and the runtime env.
    let (image, sudo_before) = (p.image.clone(), p.cfg.sudo(&ctx.global));
    *p = plan(ctx, env)?;
    sudo_enforceable(ctx, env, &p.cfg)?;
    let _restarting = crate::progress::waiting(&format!("starting `{env}` with them"));
    if start_gate(ctx, env, p, state, env_ca, &ids.gate)? != Launch::AlreadyRunning {
        let restart = if apple { Restart::No } else { Restart::Gate };
        start_dev(ctx, env, p, state, ids, restart)?;
        after_start(ctx, env, p, state, !opts.no_selftest, opts.quiet)?;
    } else {
        sync::write_runtime_env(ctx, env, &p.compiled)?;
    }
    drop(_restarting);
    // What only a dev container made anew takes. A difference the review didn't make is
    // `start_or_create`'s to say.
    let sudo = p.cfg.sudo(&ctx.global);
    let mut anew = Vec::new();
    if p.image != image {
        anew.push("names another image");
    }
    if sudo != sudo_before && made_without_sudo(&ctx.rt, env) == Some(sudo) {
        anew.push(if sudo {
            "turns sudo on"
        } else {
            "turns sudo off"
        });
    }
    if !anew.is_empty() {
        crate::progress::note(&format!(
            "{PROJECT_FILE} {}; `umpio up -e {env} --recreate` applies {} (volumes are kept)",
            anew.join(" and "),
            if anew.len() > 1 { "them" } else { "it" }
        ));
    }
    Ok(())
}

/// The env's repos into `/workspace/<name>`: what was seeded, and whether a remote was
/// cloned now.
fn seed_repos(
    ctx: &Ctx,
    env: &str,
    p: &Plan,
    state: &EnvState,
    copy_folders: bool,
    seeded_repos: &BTreeSet<String>,
) -> Result<(repos::Seeded, bool)> {
    let seeded = if copy_folders {
        repos::seed(ctx, env, &p.cfg, seeded_repos)
    } else {
        let mut held = p.cfg.clone();
        held.workspace.repos.retain(|_, r| r.dir.is_none());
        repos::seed(ctx, env, &held, seeded_repos)
    };
    let repos = seeded.done.clone();
    let cloned = repos.iter().any(|n| {
        !seeded_repos.contains(n)
            && p.cfg
                .workspace
                .repos
                .get(n)
                .is_some_and(|r| r.url.is_some())
    });
    if repos != state.repos {
        EnvState::update(&ctx.paths, env, |s| s.repos = repos)?;
    }
    Ok((seeded, cloned))
}

/// What new clones suggest, offered, and the question about installing what the env's
/// own remote pins: whether to install on this `up`.
fn offer_suggestions(
    ctx: &Ctx,
    env: &str,
    p: &mut Plan,
    cloned: bool,
    installs_pending: bool,
    opts: &UpOptions,
) -> Result<bool> {
    // New clones bring files of their own: the presets and toolchains they suggest, offered
    // as `umpio init` offers a folder's.
    let mut install = true;
    if cloned || installs_pending {
        match deps::detect_in_env(ctx, env) {
            Ok(found) => {
                let heading = if installs_pending {
                    format!("the repository cloned into `{env}` suggests:")
                } else {
                    format!("the repos cloned into `{env}` suggest:")
                };
                if crate::init::offer(ctx, env, &found, &heading, false, true)? {
                    *p = match sync::reapply(ctx, env)? {
                        Some(applied) => applied,
                        None => plan(ctx, env)?,
                    };
                }
                if installs_pending {
                    install = ask_installs(ctx, env, &p.cfg, &found, opts.accept_installs);
                    if install {
                        EnvState::update(&ctx.paths, env, |s| s.installs_pending = false)?;
                    }
                }
            }
            Err(e) => {
                crate::progress::warn(&format!("the cloned repos weren't read ({e:#})"));
                // What the clone pins is unknown: nothing installs without a look at it.
                if installs_pending {
                    install = false;
                    out!("nothing installed yet: `umpio up -e {env}` asks again");
                }
            }
        }
    }
    Ok(install)
}

/// The env's toolchains, packages, setup commands and agents installed, when `install`: the
/// login user, and what was read ahead for the lines that end `up`.
fn run_installs(
    ctx: &Ctx,
    env: &str,
    p: &Plan,
    state: &EnvState,
    install: bool,
    opts: &UpOptions,
) -> Result<(String, Ahead)> {
    // What the rest of `up` reads in the env, in one exec: what the installs decide on, and
    // the facts its last lines offer editors by.
    let user =
        EnvState::load(&ctx.paths, env)?.map_or_else(|| "dev".into(), |s| s.login().to_string());
    let agents: Vec<String> = p.cfg.agents.names().cloned().collect();
    let brief = opts.quiet || opts.brief;
    let mut b = Batch::default();
    let mut reads = Vec::new();
    if install {
        let deps = deps::reads(ctx, env, &p.cfg, state.home(), deps::Scope::All);
        reads.extend(deps.into_iter().map(|s| b.add(s)));
    }
    let deps_reads = reads.len();
    if install && let Some(s) = crate::agents::missing_step(&agents) {
        reads.push(b.add(s));
    }
    if !brief {
        reads.push(b.add(crate::connect::Facts::step(&user)));
    }
    let mut ran = b.run(ctx, env);
    let mut ahead = ran.ahead(&reads[deps_reads..]);
    if install {
        let installed = deps::ensure_with(
            ctx,
            env,
            &p.cfg,
            state.home(),
            deps::Scope::All,
            &mut deps::ask_terminal(env, deps::Answer::Stop),
            ran.ahead(&reads[..deps_reads]),
        )
        .unwrap_or_else(|e| {
            crate::progress::warn(&format!(
                "deps not installed ({e:#}); {}; `umpio up -e {env}` retries",
                crate::logs::InstallLog::hint(env)
            ));
            true
        });
        // What an install ran may have changed what was read after it.
        if installed {
            ahead.clear();
        }
        if let Err(e) = crate::agents::ensure(ctx, env, &agents, opts.quiet, &mut ahead) {
            crate::progress::warn(&format!(
                "agents not installed ({e:#}); `umpio up -e {env}` retries"
            ));
        }
    }
    // After installs: the image or `[install]` may be what brings `az`, which then runs in the
    // workspace (a mise shim reads its files), so not before the installs were wanted.
    if install && let Some(c) = &p.cfg.credentials.azure {
        crate::azure_identity::login_in_env(ctx, env, c);
    }
    Ok((user, ahead))
}

/// That the env is up, the repos that aren't there and its ports.
fn say_up(env: &str, p: &Plan, dev: Launch, seeded: &repos::Seeded) {
    let style = crate::style::out();
    head!(
        "env `{env}` is up{}{}",
        if dev == Launch::Created {
            " (new dev container)"
        } else {
            ""
        },
        match seeded.failed.len() {
            0 => String::new(),
            1 => ", but a repo isn't there:".to_string(),
            n => format!(", but {n} repos aren't there:"),
        }
    );
    // Last, where they are read: a repo that failed mid-output is easy to miss.
    let width = crate::text::columns();
    for f in &seeded.failed {
        for (i, l) in f.lines().enumerate() {
            // Under its first line, hanging: the repo's name stands out.
            let text = crate::text::wrap(l.trim_start(), "    ", width);
            println!("{}", if i == 0 { &text[2..] } else { &text });
        }
    }
    if !p.cfg.ports.is_empty() {
        let ports: Vec<String> = p
            .cfg
            .ports
            .iter()
            .map(|p| format!("http://127.0.0.1:{p}"))
            .collect();
        println!("{}{}", style.dim("  ports:   "), ports.join("  "));
    }
}

/// The commands for what to do next.
fn say_next(
    ctx: &Ctx,
    env: &str,
    mut ahead: Ahead,
    user: &str,
    open: Option<Option<chrono::DateTime<chrono::Utc>>>,
) {
    let style = crate::style::out();
    // A command for each thing to do next, its alternative after it.
    let next = |key: &str, command: String, also: String| {
        println!(
            "{}{}{also}",
            style.dim(&format!("  {key:<9}")),
            style.head(&command)
        );
    };
    next("shell:", format!("umpio shell -e {env}"), String::new());
    // Only what this env can open: a launchpad's /workspace is no git repository.
    let facts =
        crate::connect::Facts::from(ahead.run(ctx, env, &crate::connect::Facts::step(user)));
    for (key, command, also) in crate::connect::offers(env, facts) {
        next(key, command, also);
    }
    next("egress:", format!("umpio egress -e {env}"), String::new());
    if let Some(until) = open {
        let width = crate::text::columns().saturating_sub(11);
        out_text!(
            "           {}",
            crate::egress::state_line(env, until, width)
        );
    }
    next("web UI:", "umpio ui".into(), String::new());
}

/// After the env's own remote is cloned in: what installing would act on (the toolchains the
/// clone pins, which mise installs reading its files, the presets those installs open for a
/// while, the env's agents and `[install]`), then one question. `accept` is `init --yes`'s answer.
/// Whether to install on this `up`; without one, the next `up` installs.
fn ask_installs(
    ctx: &Ctx,
    env: &str,
    cfg: &EnvConfig,
    found: &crate::detect::Detected,
    accept: bool,
) -> bool {
    let defaults = deps::tools_for(ctx, cfg);
    let pins: Vec<String> = found
        .tools
        .iter()
        .map(|t| crate::text::display(&format!("{} {} ({})", t.tool, t.version, t.source)))
        .chain(
            defaults
                .iter()
                .filter(|(k, _)| !found.tools.iter().any(|t| &t.tool == *k))
                .map(|(k, v)| {
                    let v = deps::version_text(v);
                    crate::text::display(&format!("{k} {v} (default)"))
                }),
        )
        .collect();
    let tools = found
        .tools
        .iter()
        .map(|t| t.tool.as_str())
        .chain(defaults.keys().map(String::as_str));
    let presets = deps::install_presets(tools, &cfg.presets);
    println!(
        "\nInstalling reads the clone: mise installs what its files pin, and a mise.toml can run \
         commands in the env."
    );
    println!(
        "  toolchains {}",
        if pins.is_empty() {
            "none pinned".to_string()
        } else {
            pins.join(", ")
        }
    );
    if !presets.is_empty() {
        println!(
            "  presets    {}, opened only while they install",
            presets.join(", ")
        );
    }
    let agents: Vec<&str> = cfg.agents.names().map(String::as_str).collect();
    if !agents.is_empty() {
        println!("  agents     {}", agents.join(", "));
    }
    let d = &cfg.install;
    if !d.packages.is_empty() || !d.run.is_empty() {
        println!("  install    system packages and setup commands, as the env's config says");
    }
    if accept {
        return true;
    }
    if !crate::prompt::interactive() {
        out!(
            "nothing installed: installing waits for a yes, which `umpio up -e {env}` asks for \
             on a terminal"
        );
        return false;
    }
    if crate::prompt::ask("Install them now? [Y/n]", 'y') == 'n' {
        out!("nothing installed yet: `umpio up -e {env}` asks again");
        return false;
    }
    true
}

/// The state once the workspace is filled: a clone of the env's own remote also opens the
/// install question, which only a yes closes.
/// Whether an imported env gets the folders its archive named copied in from this machine (its
/// volume gone, or a folder repo not there): asked once, and a yes makes them the user's.
/// Without one, none is copied and the next `up` asks again.
fn copy_imported(ctx: &Ctx, env: &str, ws: &crate::config::Workspace) -> Result<bool> {
    let dirs: Vec<String> = ws
        .dir
        .iter()
        .chain(ws.repos.values().filter_map(|r| r.dir.as_ref()))
        .map(|d| crate::text::display(&crate::ssh::tilde(std::path::Path::new(d))))
        .collect();
    if dirs.is_empty() {
        return Ok(true);
    }
    let missing: Vec<String> = ws
        .dir
        .iter()
        .chain(ws.repos.values().filter_map(|r| r.dir.as_ref()))
        .filter(|d| workspace::canonical(d).is_err())
        .map(|d| crate::text::display(d))
        .collect();
    if !missing.is_empty() {
        bail!(
            "`{env}` came from an archive naming {}, which this machine doesn't have: `umpio \
             edit -e {env}` points its `dir` at a folder here, or removes it",
            missing.join(", ")
        );
    }
    let yes = crate::prompt::confirm(&format!(
        "`{env}` came from an archive, which names {} of this machine. Copy them into it?",
        dirs.join(", ")
    ));
    if yes {
        EnvState::update(&ctx.paths, env, |s| s.imported = false)?;
    } else {
        // Its folder is still to copy: the next `up` asks for it again.
        if ws.copied().is_some() {
            EnvState::update(&ctx.paths, env, |s| s.seeded = false)?;
        }
        crate::progress::warn(&format!(
            "copied nothing of this machine's into `{env}`, as its archive named the folders; \
             `umpio up -e {env}` on a terminal asks again"
        ));
    }
    Ok(yes)
}

/// What `up` puts in the env's workspace volume.
#[derive(Debug, PartialEq)]
struct Fill {
    /// The env's folder or remote goes in: the volume was made now, or never filled.
    refill: bool,
    /// That would copy folders of this machine into an imported env, whose folders came in
    /// its archive: only the user's yes does (`copy_imported`).
    needs_yes: bool,
    /// The repos the volume holds already.
    seeded: BTreeSet<String>,
}

fn fill(state: &EnvState, fresh_work: bool, ws: &crate::config::Workspace) -> Fill {
    let refill = fresh_work || !state.seeded;
    // A new volume holds none of the repos, whatever the host remembers.
    let seeded = if fresh_work {
        BTreeSet::new()
    } else {
        state.repos.clone()
    };
    let from_folders = (refill && ws.copied().is_some())
        || ws
            .repos
            .iter()
            .any(|(n, r)| r.dir.is_some() && !seeded.contains(n));
    Fill {
        refill,
        needs_yes: state.imported && from_folders,
        seeded,
    }
}

fn filled(s: &mut EnvState, cloned: bool, mounted: bool) {
    s.seeded = true;
    s.installs_pending |= cloned;
    s.workspace_mounted = mounted;
}

/// Whether env `env`'s file still says its folder is copied in or mounted, as its workspace
/// was filled: only a new env changes that, as the volume holds the copy's changes or nothing.
pub fn fill_agrees(env: &str, state: &EnvState, ws: &crate::config::Workspace) -> Result<()> {
    if !state.seeded || ws.dir.is_none() || state.workspace_mounted == ws.mount {
        return Ok(());
    }
    if ws.mount {
        bail!(
            "env `{env}` copies its folder in, and its file now says `[workspace] mount`: take \
             that out (`umpio edit -e {env}`), then `umpio pull -e {env}`; to mount the folder, \
             `umpio rm -e {env}`, then `umpio init --mount`"
        );
    }
    bail!(
        "env `{env}` mounts its folder, and its file no longer says `[workspace] mount`: put \
         it back (`umpio edit -e {env}`); to copy the folder in, `umpio rm -e {env}` (the \
         folder stays), then `umpio init`"
    )
}

/// The gate's log is the env's event history: over 100 000 events, and a flood of them can't
/// fill the disk. On Apple it caps the event file and the one before it.
const GATE_LOG_MB: u32 = 50;
/// The vault logs only an error that stops it: 1 MB holds thousands, and bounds a crash loop.
const VAULT_LOG_MB: u32 = 1;
/// The dev container logs init.sh's few lines a start, and whatever the sandbox (root in its
/// container) writes to the main process's output, which this bounds.
const DEV_LOG_MB: u32 = 10;

/// On Apple every env's link has the same two ends: the gate and the dev container meet only
/// over their tun device.
pub const APPLE_GATE_IP: &str = "169.254.1.1";
pub const APPLE_DEV_IP: &str = "169.254.1.2";
/// Where the gate listens for its end of the tun link, published to the host.
const APPLE_GATE_SOCKET: &str = shared::dir!(gate_net, "net.sock");
/// Where the gate takes the links to the vault the watcher opens, published to the host.
const APPLE_GATE_UPLINK: &str = shared::dir!(gate_net, "vault.sock");
/// Where the gate takes the links the watcher opens to dial private addresses from the host.
const APPLE_GATE_DIAL: &str = shared::dir!(gate_net, "dial.sock");
/// The gate's event file on Apple, in its state volume.
const APPLE_GATE_EVENTS: &str = shared::dir!(gate_state, "events.jsonl");
/// Where the dev container's `sandbox` listens for its end.
const APPLE_DEV_SOCKET: &str = shared::dir!(dev_net, "net.sock");
/// The longest path a unix socket address holds on macOS.
const SUN_PATH_MAX: usize = 104;

/// `dir`, or when a socket in it is too long an address, a short folder of its own in the temp
/// dir.
fn socket_dir(dir: PathBuf) -> PathBuf {
    if dir.join("vault.sock").as_os_str().len() < SUN_PATH_MAX {
        return dir;
    }
    let tag = hex::encode(&Sha256::digest(dir.as_os_str().as_encoded_bytes())[..6]);
    std::env::temp_dir().join(format!("{NAME}-{tag}"))
}

/// The host ends of an env's links on Apple, in its state folder (`socket_dir`).
pub struct LinkSockets {
    /// The dev container's end of the tun link.
    pub dev: PathBuf,
    /// The gate's end of the tun link.
    pub gate: PathBuf,
    /// Where the watcher opens the gate's links to the vault (`gate/src/uplink.rs`).
    pub uplink: PathBuf,
    /// Where the watcher opens the gate's links to dial private addresses (`hostdial.rs`).
    pub dial: PathBuf,
}

pub fn link_sockets(ctx: &Ctx, env: &str) -> LinkSockets {
    let dir = socket_dir(ctx.paths.env_state(env));
    LinkSockets {
        dev: dir.join("dev.sock"),
        gate: dir.join("gate.sock"),
        uplink: dir.join("vault.sock"),
        dial: dir.join("dial.sock"),
    }
}

/// The vault's socket on Apple, published to the host: a connection names its env in its
/// first line, then speaks for that env. The instance's, as the vault is, whichever config dir
/// (`UMPIO_HOME`) started it.
pub fn vault_socket(ctx: &Ctx) -> PathBuf {
    let data = Paths::of(names::instance()).map_or_else(|_| ctx.paths.data.clone(), |p| p.data);
    socket_dir(data.join("vault")).join("vault.sock")
}

/// Create `dir` for an env's link sockets, only this user's: a folder someone else made or can
/// enter (a shared temp dir) is refused, so nobody else's socket stands in for the gate.
#[cfg(unix)]
fn own_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let made = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir);
    made.with_context(|| format!("create {}", dir.display()))?;
    let m = std::fs::symlink_metadata(dir).with_context(|| format!("read {}", dir.display()))?;
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    if !m.is_dir() || m.uid() != uid {
        bail!(
            "{} isn't a folder of yours; remove it and run `umpio up` again",
            dir.display()
        );
    }
    if m.permissions().mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restrict {}", dir.display()))?;
    }
    Ok(())
}

fn set_env(env: &mut Vec<(String, String)>, key: &str, value: &str) {
    env.retain(|(k, _)| k != key);
    env.push((key.into(), value.into()));
}

fn gate_spec(ctx: &Ctx, env: &str, p: &Plan, a: &names::Addrs) -> RunSpec {
    let cfg = &p.cfg;
    let mut spec = RunSpec {
        name: names::gate(env),
        image: ctx.image("gate"),
        hostname: Some(format!("{env}-gate")),
        networks: vec![
            (names::internal_net(env), Some(a.gate)),
            (names::egress_net(env), None),
        ],
        env: vec![
            (vars::ENV.into(), env.into()),
            (vars::GATE_IP.into(), a.gate.to_string()),
            (vars::INTERNAL_SUBNET.into(), a.subnet.clone()),
            (vars::DEV_IP.into(), a.dev.to_string()),
            (
                vars::TRANSPARENT.into(),
                if cfg.transparent.unwrap_or(true) {
                    "1"
                } else {
                    "0"
                }
                .into(),
            ),
            (vars::DNS.into(), "1".into()),
            (
                vars::FORWARDS.into(),
                cfg.ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            ),
        ],
        mounts: vec![(names::volume(env, "gate"), GATE_STATE_DIR.into(), false)],
        ports: cfg.ports.iter().map(|p| (*p, *p)).collect(),
        cap_drop_all: true,
        cap_add: ["NET_ADMIN", "NET_BIND_SERVICE", "SETUID", "SETGID", "CHOWN"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        ulimits: vec!["core=0".into()],
        memory: Some(SMALL_MEMORY.into()),
        no_swap: true,
        sysctls: vec!["net.ipv4.ip_forward=0".into()],
        restart: Some("on-failure".into()),
        labels: labels(env, "gate"),
        log_mb: Some(GATE_LOG_MB),
        ..Default::default()
    };
    let vault_dir = Path::new(shared::VAULT_SOCKET)
        .parent()
        .map_or_else(String::new, |d| d.display().to_string());
    if ctx.rt.flavor == Flavor::Apple {
        let socks = link_sockets(ctx, env);
        spec.networks = vec![(names::egress_net(env), None)];
        set_env(&mut spec.env, vars::GATE_IP, APPLE_GATE_IP);
        set_env(
            &mut spec.env,
            vars::INTERNAL_SUBNET,
            &format!("{APPLE_DEV_IP}/32"),
        );
        set_env(&mut spec.env, vars::DEV_IP, APPLE_DEV_IP);
        set_env(&mut spec.env, vars::TUN_SOCKET, APPLE_GATE_SOCKET);
        // Apple keeps a container's output uncapped and only until it starts again: events go
        // to a capped file in the gate's volume, read by `umpio-gate events`.
        set_env(&mut spec.env, vars::EVENTS_FILE, APPLE_GATE_EVENTS);
        set_env(&mut spec.env, vars::EVENTS_MB, &GATE_LOG_MB.to_string());
        set_env(&mut spec.env, vars::VAULT_UPLINK, APPLE_GATE_UPLINK);
        // Its VM leaves through macOS's NAT, which translates only out of the primary
        // interface, never onto a VPN: private addresses are dialed from the Mac (`hostdial.rs`).
        set_env(&mut spec.env, vars::HOST_DIAL, APPLE_GATE_DIAL);
        // Nothing names this machine in Apple's VMs: the gate dials its gateway for it, never
        // DNS, which on a LAN may answer with another machine.
        set_env(&mut spec.env, vars::HOST_GATEWAY, "route");
        spec.published_sockets = vec![
            (socks.gate.display().to_string(), APPLE_GATE_SOCKET.into()),
            (socks.uplink.display().to_string(), APPLE_GATE_UPLINK.into()),
            (socks.dial.display().to_string(), APPLE_GATE_DIAL.into()),
        ];
    } else if ctx.rt.mounts_folders() {
        // Only the env's own folder of the vault's sockets.
        spec.folder_mounts = vec![(names::vault_sockets(), env.into(), vault_dir)];
    } else {
        // Docker before 26 mounts whole volumes: the gate sees every env's socket, and the
        // vault's check that a token is its socket's env is all that keeps them apart.
        spec.mounts.push((
            names::vault_sockets(),
            shared::dir!(run, "vaults").into(),
            true,
        ));
        spec.env.push((
            vars::VAULT_SOCKET.into(),
            format!("{RUN_DIR}/vaults/{env}/vault.sock"),
        ));
    }
    // A model server on this machine is `host.docker.internal`, which Docker Engine on Linux
    // knows only when told (podman's hosts file and Docker Desktop have it).
    if ctx.rt.flavor == Flavor::Docker {
        spec.add_hosts
            .push((crate::servers::HOST.into(), "host-gateway".into()));
    }
    spec
}

/// Start the gate from its image `image_id` (recreated when its spec changed), give it the
/// env's CA and the vault, then the env's bindings, policy and secrets.
fn start_gate(
    ctx: &Ctx,
    env: &str,
    p: &Plan,
    state: &EnvState,
    env_ca: &EnvCa,
    image_id: &str,
) -> Result<Launch> {
    let _waiting = crate::progress::waiting("starting the gate");
    let rt = &ctx.rt;
    let a = names::addrs(state.octet);
    #[cfg(unix)]
    if rt.flavor == Flavor::Apple
        && let Some(dir) = link_sockets(ctx, env).gate.parent()
    {
        own_dir(dir)?;
    }
    // The vault makes the env's folder of sockets, which the gate mounts, as it binds the env.
    // With a running gate this comes before `apply_policy` (`sync::bind_vault`).
    sync::bind_vault(ctx, env, state, &p.compiled)?;
    let launch = start_or_create(ctx, &gate_spec(ctx, env, p, &a), image_id, None)?;
    let gs = wait_until(Duration::from_secs(20), || ctl::gate_status(rt, env).ok())
        .with_context(|| format!("gate for `{env}` did not come up (see `umpio logs -e {env}`)"))?;
    if gs.ca_pem_sha256 != Some(env_ca.pem_sha256()) {
        ctl::gate::<bool>(
            rt,
            env,
            &GateCtl::InstallCa {
                cert_pem: env_ca.cert_pem.clone(),
                key_pem: env_ca.key_pem.clone(),
            },
        )?;
    }
    if !gs.vault_configured {
        ctl::gate::<bool>(
            rt,
            env,
            &GateCtl::SetVault {
                token: state.vault_token.clone(),
            },
        )?;
    }
    sync::apply_policy(ctx, env, &p.compiled)?;
    // Credentials failing to unlock must not block the env: credentialed hosts fail closed
    // ("credentials locked") until `umpio vault unlock` succeeds.
    if let Err(e) = sync::load_secrets(ctx, &p.compiled.vault_refs(), &format!("`{env}`"), true) {
        crate::progress::warn(&format!(
            "{e:#}; their hosts return 403 until then, and once it is fixed `umpio up -e {env}` \
             loads them"
        ));
    }
    Ok(launch)
}

/// How a dev container starts: init.sh in root's environment, as every root exec
/// (`runtime::Exec::root`).
const INIT: [&str; 5] = [
    shared::SANDBOX,
    "root",
    "--",
    "/bin/sh",
    shared::dir!(opt, "init.sh"),
];

fn dev_spec(ctx: &Ctx, env: &str, p: &Plan, state: &EnvState, tools_id: &str) -> Result<RunSpec> {
    let rt = &ctx.rt;
    let cfg = &p.cfg;
    // What every runtime's dev container has: its volumes (the shares one once it has a
    // share) and init.sh as root.
    let base = RunSpec {
        name: names::dev(env),
        image: p.image.clone(),
        mounts: [
            (names::volume(env, "work"), "/workspace".into(), false),
            (names::volume(env, "home"), state.home().into(), false),
            (names::volume(env, "tools"), OPT_DIR.into(), true),
        ]
        .into_iter()
        .chain((!cfg.shares.is_empty()).then(|| {
            (
                names::volume(env, "shares"),
                crate::shares::IN_ENV.into(),
                false,
            )
        }))
        .collect(),
        binds: Vec::new(),
        tmpfs: vec![concat!(shared::dir!(run), ":rw,mode=755,size=4m").into()],
        entrypoint: Some(INIT[0].into()),
        cmd: INIT[1..].iter().map(|s| s.to_string()).collect(),
        user: Some("0:0".into()),
        // init.sh comes from the tools image and runs only at container start, so a new
        // tools image makes the container's spec stale.
        labels: [
            labels(env, "dev"),
            vec![(shared::label!("tools").into(), tools_id.into())],
        ]
        .concat(),
        ..Default::default()
    };
    let takes_mounts = crate::mounts::takes(rt, cfg);
    let mut base = base;
    if takes_mounts {
        base.labels.push((names::LABEL_MOUNTS.into(), "on".into()));
    }
    // init.sh has git judge a file there by its size and time, as under /shares.
    let workspace_mounted = |spec: &mut RunSpec| {
        if crate::mounts::workspace(cfg) {
            spec.env.push((vars::WORKSPACE.into(), "mount".into()));
        }
    };
    if rt.flavor == Flavor::Apple {
        let mut spec = apple_dev_spec(ctx, env, cfg, base);
        workspace_mounted(&mut spec);
        // Its mounts' client runs in its own VM (`mounts.rs`).
        if takes_mounts {
            spec.cap_add.push("SYS_ADMIN".into());
        }
        return Ok(spec);
    }
    // Mounts the helper makes later in the shares volume pass in (`mounts.rs`), and its mount
    // of the workspace on the served volume, which is `/workspace` in place of the workspace
    // volume; on Docker only through a bind of each one's folder. Under Sysbox the dev
    // container makes them itself.
    let in_dev = crate::mounts::in_dev(rt, cfg);
    if takes_mounts && !in_dev {
        let mut passing = Vec::new();
        if !cfg.shares.is_empty() {
            passing.push((names::volume(env, "shares"), crate::shares::IN_ENV));
        }
        if crate::mounts::served(rt, cfg) {
            let work = names::volume(env, "work");
            base.mounts.retain(|(v, _, _)| *v != work);
            let served = names::volume(env, "served");
            base.mounts
                .push((served.clone(), "/workspace".into(), false));
            passing.push((served, "/workspace"));
        }
        for (volume, at) in passing {
            if rt.flavor == Flavor::Docker {
                let folder = rt.volume_folder(&volume)?;
                base.mounts.retain(|(v, _, _)| *v != volume);
                base.shared_binds.push((folder, at.into(), "rslave"));
            } else {
                base.propagation.push((at.into(), "rslave"));
            }
        }
    }
    let a = names::addrs(state.octet);
    let gvisor = cfg.isolation(&ctx.global) == Isolation::Gvisor;
    let runsc = if gvisor {
        let missing = cfg
            .baseline
            .refuses_start(rt.flavor, false)
            .unwrap_or_else(|| {
                "`isolation = \"gvisor\"` needs gVisor: run `umpio setup`, or set `isolation = \
                 \"container\"`"
                    .into()
            });
        Some(ctx.global.gvisor.clone().context(missing)?)
    } else {
        cfg.resources.oci_runtime.clone()
    };
    if gvisor && (cfg.resources.memory.is_some() || cfg.resources.cpus.is_some()) {
        crate::progress::warn("memory and CPU limits don't apply to gVisor envs (rootless podman)");
    }
    Ok(RunSpec {
        hostname: Some(env.into()),
        networks: vec![(names::internal_net(env), Some(a.dev))],
        dns: vec![a.gate.to_string()],
        add_hosts: vec![(shared::GATE_HOST.into(), a.gate.to_string())],
        env: static_dev_env(env, a.gate),
        memory: cfg.resources.memory.clone().filter(|_| !gvisor),
        cpus: cfg.resources.cpus.filter(|_| !gvisor),
        oci_runtime: runsc,
        // gVisor rejects SELinux labels: its own sandbox is the confinement.
        security_opts: if gvisor {
            vec!["label=disable".into()]
        } else {
            Vec::new()
        },
        id_map: dev_id_map(rt, state.octet),
        log_mb: Some(DEV_LOG_MB),
        cap_drop_all: true,
        cap_add: dev_caps(rt.flavor),
        ..base
    })
    .map(|mut spec| {
        workspace_mounted(&mut spec);
        if in_dev {
            spec.cap_add.push("SYS_ADMIN".into());
            spec.devices.push("/dev/fuse".into());
            // Sysbox makes a device only as the container is made, not as it starts again;
            // a bind of the node stays (a device opens to write on a read-only mount).
            spec.binds.push(("/dev/fuse".into(), "/dev/fuse".into()));
        }
        if !cfg.sudo(&ctx.global) {
            no_root(&mut spec);
        }
        spec
    })
}

/// What `sudo = false` adds to the dev container: no process in it gains privileges through
/// setuid (sudo, su) or file capabilities, and init.sh writes no sudo rule. The CLI's own root
/// work runs as root from the start (`runtime::Exec::root`), so it needs neither.
fn no_root(spec: &mut RunSpec) {
    spec.security_opts.push("no-new-privileges".into());
    spec.env.push((vars::SUDO.into(), "off".into()));
    spec.labels.push((names::LABEL_SUDO.into(), "off".into()));
}

/// Whether env `env`'s dev container was made with `sudo = false`, read from its label:
/// `None` without a container.
pub fn made_without_sudo(rt: &Runtime, env: &str) -> Option<bool> {
    rt.container_state_label(&names::dev(env), names::LABEL_SUDO)
        .map(|(_, v)| v == "off")
}

/// Whether the runtime can make a dev container with `sudo = false`: Apple's `container` sets
/// no `no-new-privileges` on a container yet.
pub fn sudo_off_enforced(rt: &Runtime) -> bool {
    rt.flavor != Flavor::Apple
}

/// Why sudo can't be off on Apple's `container`, for a command that would turn it off.
pub const SUDO_OFF_ON_APPLE: &str = "Apple's `container` can't keep an env's user from root yet; podman and Docker can \
     (`umpio setup --runtime podman`)";

/// Refuses to start env `env` with sudo off where the runtime can't keep its user from root:
/// its own file says so, or a umpio.toml or config.toml it takes.
fn sudo_enforceable(ctx: &Ctx, env: &str, cfg: &EnvConfig) -> Result<()> {
    if !cfg.sudo(&ctx.global) && !sudo_off_enforced(&ctx.rt) {
        bail!(
            "env `{env}` has sudo off, which Apple's `container` can't enforce yet: \
             `umpio sudo on -e {env}`"
        );
    }
    Ok(())
}

/// The dev container's capabilities, every other one dropped: podman's default set, which is
/// what init.sh, sudo and sshd need, whatever the runtime's own config would add (Docker's adds
/// MKNOD and NET_RAW). AUDIT_WRITE on Docker, where root is the kernel's and sudo warns on every
/// command without it; NET_ADMIN on Apple for the tun device.
fn dev_caps(flavor: Flavor) -> Vec<String> {
    [
        "CHOWN",
        "DAC_OVERRIDE",
        "FOWNER",
        "FSETID",
        "KILL",
        "NET_BIND_SERVICE",
        "SETFCAP",
        "SETGID",
        "SETPCAP",
        "SETUID",
        "SYS_CHROOT",
    ]
    .into_iter()
    .chain((flavor == Flavor::Docker).then_some("AUDIT_WRITE"))
    .chain((flavor == Flavor::Apple).then_some("NET_ADMIN"))
    .map(String::from)
    .collect()
}

/// The dev container on Apple: a VM of its own, which is the isolation `isolation = "gvisor"`
/// asks for, so the setting (and an OCI runtime) has nothing to choose there. No network: its
/// only link is the tun device `sandbox` makes on the published socket.
fn apple_dev_spec(ctx: &Ctx, env: &str, cfg: &EnvConfig, base: RunSpec) -> RunSpec {
    let dev_sock = link_sockets(ctx, env).dev;
    let gate_ip: Ipv4Addr = APPLE_GATE_IP.parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
    let mut env_vars = static_dev_env(env, gate_ip);
    env_vars.push((vars::NET.into(), "tun".into()));
    env_vars.push((vars::DEV_IP.into(), APPLE_DEV_IP.into()));
    // Apple keeps the container's output uncapped: init.sh closes it once ready.
    env_vars.push((vars::OUTPUT.into(), "startup".into()));
    RunSpec {
        networks: vec![("none".into(), None)],
        dns: vec![APPLE_GATE_IP.into()],
        env: env_vars,
        published_sockets: vec![(dev_sock.display().to_string(), APPLE_DEV_SOCKET.into())],
        // The VM's console is logged uncapped on the host: the kernel writes to it only what
        // stops it, and keeps no audit trail (with none, sudo stays quiet without AUDIT_WRITE).
        kernel_args: vec!["loglevel=1".into(), "audit=0".into()],
        // Without MKNOD: init.sh removes the VM's console nodes.
        cap_drop_all: true,
        cap_add: dev_caps(Flavor::Apple),
        memory: Some(
            cfg.resources
                .memory
                .clone()
                .unwrap_or_else(|| APPLE_DEV_MEMORY.into()),
        ),
        cpus: cfg.resources.cpus,
        ..base
    }
}

/// Why `start_dev` restarts a dev container that is running.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Restart {
    No,
    /// The gate (re)started: until the dev container restarts, its network stack keeps
    /// reaching for the gate it started with, at the same address, and gets nothing.
    Gate,
    /// It started with an older env CA: init.sh puts the tools volume's in its trust stores
    /// at start.
    Ca,
}

/// Start the dev container and wait for its init.sh.
fn start_dev(
    ctx: &Ctx,
    env: &str,
    p: &Plan,
    state: &EnvState,
    ids: &ImageIds,
    restart: Restart,
) -> Result<Launch> {
    let rt = &ctx.rt;
    let helper_new = crate::progress::wait("starting the env's mounts", || {
        crate::mounts::up(ctx, env, &p.cfg, &ids.tools)
    })?;
    // A helper's mount of the env's folder is in place before the dev container binds it.
    if let Err(e) = crate::mounts::workspace_ready(ctx, env, &p.cfg, true) {
        if !rt.is_running(&names::dev(env)) {
            let _ = crate::mounts::down(ctx, env);
        }
        return Err(e);
    }
    // A dev container running holds what the helper before shared with it: the mount of the
    // env's folder, which answers nothing now, and the shares folder's old bind, which gets
    // none of the new helper's mounts.
    let remount = helper_new;
    let started = (|| -> Result<Launch> {
        let _waiting = crate::progress::waiting("starting the dev container");
        let spec = dev_spec(ctx, env, p, state, &ids.tools)?;
        if let Some(runtime) = spec.oci_runtime.as_deref()
            && let Err(e) = crate::machine::current_wrapper(&ctx.paths, rt, runtime)
        {
            crate::progress::warn(&format!(
                "gVisor's wrapper keeps an older umpio's flags ({e:#}); `umpio setup` writes it"
            ));
        }
        let mut launch = start_or_create(ctx, &spec, &ids.dev, Some(env))?;
        // On Apple the watcher joins the dev container's tun link to the gate: init.sh needs it
        // before it can finish.
        if rt.flavor == Flavor::Apple {
            crate::watch::spawn(ctx);
        }
        if launch == Launch::AlreadyRunning && (restart != Restart::No || remount) {
            crate::progress::say(|| {
                eprintln!(
                    "{} (what runs in it stops)",
                    match restart {
                        Restart::Gate => "the gate restarted, so the dev container restarts too",
                        Restart::Ca => "the dev container restarts to trust the new CA",
                        Restart::No =>
                            "the env's mounts were made anew, so the dev container \
                                    restarts too",
                    }
                )
            });
            // Not `restart`: podman gives up on it when the network teardown errs, as it does for
            // a gVisor container whose addresses runsc already took over.
            rt.stop(&names::dev(env))?;
            rt.run(["start", &names::dev(env)])?;
            launch = Launch::Started;
        }
        if rt.flavor == Flavor::Docker && p.cfg.transparent.unwrap_or(true) {
            rt.run([
                "run",
                "--rm",
                "--network",
                &format!("container:{}", names::dev(env)),
                "--cap-add",
                "NET_ADMIN",
                &ctx.image("tools"),
                "ip",
                "route",
                "replace",
                "default",
                "via",
                &names::addrs(state.octet).gate.to_string(),
            ])?;
        }
        wait_until(Duration::from_secs(90), || {
            rt.succeeds(exec(&names::dev(env)).root().argv([
                "test",
                "-f",
                shared::dir!(run, "ready"),
            ]))
            .then_some(())
        })
        .with_context(|| {
            format!(
                "dev container did not finish init (see `{} logs {}`)",
                rt.name(),
                names::dev(env)
            )
        })?;
        // Where the dev container mounts the env's folder itself, once it runs.
        crate::mounts::workspace_ready(ctx, env, &p.cfg, false)?;
        Ok(launch)
    })();
    // A helper serves the folder only to a dev container that runs.
    if started.is_err() && !rt.is_running(&names::dev(env)) {
        let _ = crate::mounts::down(ctx, env);
    }
    started
}

/// Once both containers run: the self-test when `selftest`, then the runtime env, the login
/// name, home files, agents' setup, SSH access and the shares' folders, in one exec.
fn after_start(
    ctx: &Ctx,
    env: &str,
    p: &Plan,
    state: &EnvState,
    selftest: bool,
    quiet: bool,
) -> Result<()> {
    // Isolation first: secrets, dotfiles and the SSH key enter only a container that passed.
    if selftest {
        crate::progress::wait("checking the env's isolation", || check_isolation(ctx, env))?;
    }
    let _waiting = crate::progress::waiting("setting up the env");
    // Nothing runs without the runtime env, as nothing did when it was written on its own.
    let mut b = Batch::default();
    let runtime_env = b.add_input(
        sync::runtime_env_step(),
        sync::runtime_env_input(ctx, env, &p.compiled)?,
    );
    let login = b.add(Step::root(["cat", shared::dir!(run, "user")]).after(runtime_env));
    let personal = personal::steps(ctx, &p.cfg, state.home(), &mut b, runtime_env);
    let agents =
        crate::agents::configure_steps(ctx, env, &p.cfg, &mut b, runtime_env, personal.home())?;
    let ssh = ssh::authorize_step(ctx).map(|(s, key)| b.add_input(s.after(runtime_env), key));
    // Shares removed while the env was stopped: their folders go (best effort), but never one
    // a mount may still hold.
    if let Some(held) = crate::mounts::held(ctx, env)
        && !crate::mounts::prune(ctx, env, &crate::liverelay::pruned_but(&p.cfg, &held))
    {
        b.add(crate::liverelay::prune_step(&p.cfg, &held).after(runtime_env));
    }
    sync::forget_runtime_env(ctx, env)?;
    let mut ran = b.run(ctx, env);
    sync::forget_runtime_env(ctx, env)?;
    sync::runtime_env_written(ran.take(runtime_env))?;
    // The login name is read back from the sandbox and ends up in the ssh_config the user
    // includes, so only a plain POSIX user name is kept.
    let reported = crate::provision::output(ran.take(login))
        .ok()
        .map(|u| u.trim().to_string());
    let user = reported
        .as_deref()
        .filter(|u| ssh::valid_user(u))
        .map(str::to_string);
    if user.is_none() && reported.is_some_and(|u| !u.is_empty()) {
        crate::progress::warn("the env reported an invalid login name; SSH uses `dev`");
    }
    if state.user != user {
        EnvState::update(&ctx.paths, env, |s| s.user = user)?;
    }
    personal.report(ctx, env, &mut ran, quiet);
    // Home files may have replaced an agent's config, and with it the entries written there; an
    // agent with options gets them on every start.
    agents.report(ctx, env, &mut ran)?;
    if let Err(e) = ssh.and_then(|ix| ssh::authorized(ctx, env, ran.take(ix))) {
        crate::progress::warn(&format!("SSH access not set up ({e:#})"));
    }
    ssh::write_config(ctx)?;
    Ok(())
}

/// The isolation self-test; a dev container that fails it is stopped.
fn check_isolation(ctx: &Ctx, env: &str) -> Result<()> {
    let report = selftest(ctx, env, None)?;
    if !report.ok {
        ctx.rt.run(["stop", "-t", "2", &names::dev(env)]).ok();
        bail!(
            "isolation self-test FAILED — the dev container was stopped:\n{}\nrun `umpio doctor` for details",
            report.render()
        );
    }
    Ok(())
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SelftestCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SelftestReport {
    pub ok: bool,
    pub checks: Vec<SelftestCheck>,
}

impl SelftestReport {
    pub fn render(&self) -> String {
        self.checks
            .iter()
            .map(|c| {
                format!(
                    "  {} {:<14} {}",
                    if c.ok { "ok  " } else { "FAIL" },
                    c.name,
                    c.detail
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

pub fn selftest(ctx: &Ctx, env: &str, probe: Option<&str>) -> Result<SelftestReport> {
    let mut args = exec(&names::dev(env))
        .user(UID)
        .argv([shared::SANDBOX, "selftest", "--json"]);
    if let Some(p) = probe {
        args.push("--probe".into());
        args.push(p.into());
    }
    // What the container was made with, not what the config says now: a change waits for
    // `up --recreate`.
    if made_without_sudo(&ctx.rt, env) == Some(true) {
        args.push("--no-sudo".into());
    }
    let out = ctx
        .rt
        .command()
        .args(&args)
        .output()
        .context("run selftest")?;
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(text.trim()).with_context(|| {
        format!(
            "selftest output: {}{}",
            text.trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        )
    })
}

/// Stop umpio's VM when no dev container runs in it. The VM holds only envs and the vault's
/// secrets in memory, so this gives its memory back; the next `up` starts it and unlocks the
/// vault again. Asked of the VM, not this config: other config dirs (UMPIO_HOME) and the other
/// instance (`names::instance`) may have envs there.
pub fn stop_vm_if_unused(ctx: &Ctx) -> Result<bool> {
    if !machine::is_umpio(ctx.rt.connection.as_deref()) {
        return Ok(false);
    }
    let dev = ctx.rt.run([
        "ps",
        "-q",
        "--filter",
        &format!("label={}=dev", names::LABEL_ROLE),
    ])?;
    if !dev.trim().is_empty() {
        return Ok(false);
    }
    machine::stop(&ctx.rt.bin)?;
    Ok(true)
}

/// Stop the env's containers; whether any was running. What its repos hold that no remote
/// has is kept first (`used::stopping`): `umpio prune --envs` can't ask a stopped env.
pub fn down(ctx: &Ctx, env: &str) -> Result<bool> {
    down_with(ctx, env, None)
}

/// [`down`] by a caller that has just asked the env's repos what they hold (`work`).
pub fn down_with(ctx: &Ctx, env: &str, work: Option<crate::used::Work>) -> Result<bool> {
    // One look at its containers serves every step: nothing here starts one.
    let e = Env::new(ctx, env);
    let (dev, gate) = (names::dev(env), names::gate(env));
    crate::used::stopping(ctx, env, e.runs(&dev), work);
    let _waiting = crate::progress::waiting(&format!("stopping `{env}`"));
    // `umpio ui`'s terminal sessions hang up as a terminal closing would, so their shells
    // save what they keep; the stop would kill them outright. An older helper has none.
    if e.runs(&dev) {
        let _ = ctx.rt.run_limited(
            crate::connect::pty_argv(env, &["close", "--all"]),
            std::time::Duration::from_secs(10),
            64 * 1024,
        );
    }
    let mut was = false;
    for c in [dev, gate] {
        was |= e.runs(&c) && ctx.rt.stop_running(&c)?;
    }
    crate::mounts::down(ctx, env)?;
    if ctx.rt.flavor == Flavor::Apple {
        // An Apple network's DNS can stay silent after its containers start again, and only a
        // new network answers. The gate keeps nothing but its volume: `up` makes both anew.
        ctx.rt.remove_container(&names::gate(env))?;
        let net = names::egress_net(env);
        if ctx.rt.network_exists(&net) {
            ctx.rt.run(["network", "rm", &net])?;
        }
    }
    if was {
        crate::used::touch(&ctx.paths, env);
    }
    Ok(was)
}

/// Delete the env's containers, networks, volumes, vault binding and state (CA, vault token,
/// accepted umpio.toml), so a new env of the same name starts fresh.
pub fn remove(ctx: &Ctx, env: &str) -> Result<()> {
    let _waiting = crate::progress::waiting(&format!("removing `{env}`"));
    for c in [names::dev(env), names::gate(env)] {
        ctx.rt.remove_container(&c)?;
    }
    crate::mounts::down(ctx, env)?;
    for n in [names::internal_net(env), names::egress_net(env)] {
        if ctx.rt.network_exists(&n) {
            ctx.rt.run(["network", "rm", &n])?;
        }
    }
    for v in ["tools", "gate", "work", "home", "shares", "served"] {
        let name = names::volume(env, v);
        if ctx.rt.volume_exists(&name) {
            crate::mounts::remove_volume(&ctx.rt, &name, &ctx.image("tools"))?;
        }
    }
    if ctx.rt.is_running(&names::vault()) {
        let _ = ctl::vault::<bool>(&ctx.rt, &shared::ctl::VaultCtl::Unbind { env: env.into() });
    }
    forget(ctx, env)
}

/// Delete what this machine keeps of the env: its state and its shares' clones.
pub fn forget(ctx: &Ctx, env: &str) -> Result<()> {
    let state = ctx.paths.env_state(env);
    if state.exists() {
        std::fs::remove_dir_all(&state)?;
    }
    crate::shares::forget(env);
    crate::autopull::forget(&ctx.paths, env);
    crate::push::forget_env(&ctx.paths, env);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::{self, Reads};

    /// A context in `dir` with env `web`, its file `text`, and no runtime.
    fn with_env(dir: &Path, text: &str) -> Ctx {
        let ctx = Ctx::new(
            Paths {
                config: dir.join("config"),
                data: dir.join("data"),
            },
            GlobalConfig::default(),
            Runtime {
                bin: dir.join("no-runtime").display().to_string(),
                flavor: Flavor::Podman,
                connection: None,
                api: None,
            },
        );
        std::fs::create_dir_all(ctx.paths.envs_dir()).unwrap();
        std::fs::write(ctx.paths.env_config("web"), text).unwrap();
        ctx
    }

    #[test]
    fn a_handle_reads_each_part_of_an_env_once_and_a_write_through_it_anew() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = with_env(dir.path(), "version = 2\npresets = [\"npm\"]\n");
        EnvState::fresh(7, None).save(&ctx.paths, "web").unwrap();
        reads::take();
        let mut e = Env::new(&ctx, "web");
        for _ in 0..2 {
            assert_eq!(e.file().unwrap().presets, ["npm"]);
            e.own().unwrap();
            e.layered().unwrap();
            e.workspace().unwrap();
            e.mutes().unwrap();
            assert!(e.plan().unwrap().compiled.policy.rules.len() > 1);
            assert_eq!(e.state().unwrap().map(|s| s.octet), Some(7));
        }
        let once = Reads {
            file: 1,
            accepted: 1,
            state: 1,
            compile: 1,
        };
        assert_eq!(reads::take(), once);

        // A plan taken before the file is written is never the one served after it.
        let rule = shared::policy::Rule::read("docs.rs");
        e.edit(|f| f.add_rule(&rule)).unwrap();
        assert_eq!(e.file().unwrap().allow.len(), 1, "what the edit wrote");
        let hosts = |p: &Plan| {
            p.compiled
                .policy
                .rules
                .iter()
                .any(|r| r.rule.host == "docs.rs")
        };
        assert!(hosts(e.plan().unwrap()));
        // Its file was read to be changed, and compiled again; its state and umpio.toml stand.
        let edited = Reads {
            file: 1,
            compile: 1,
            ..Reads::default()
        };
        assert_eq!(reads::take(), edited);

        EnvState::update(&ctx.paths, "web", |s| s.octet = 8).unwrap();
        assert_eq!(
            e.state().unwrap().map(|s| s.octet),
            Some(7),
            "kept until told"
        );
        e.changed_state();
        assert_eq!(e.state().unwrap().map(|s| s.octet), Some(8));
        e.plan().unwrap();
        let state = Reads {
            state: 2,
            compile: 1,
            ..Reads::default()
        };
        assert_eq!(reads::take(), state, "updated, then read once");

        std::fs::write(ctx.paths.env_config("web"), "version = 2\n").unwrap();
        assert_eq!(e.file().unwrap().presets, ["npm"], "kept until told");
        e.changed_file();
        assert!(e.file().unwrap().presets.is_empty());
        e.changed();
        e.layered().unwrap();
        e.state().unwrap();
        let again = Reads {
            file: 2,
            accepted: 1,
            state: 1,
            compile: 0,
        };
        assert_eq!(reads::take(), again);
    }

    /// One look at the env's containers serves every step of a stop.
    #[cfg(unix)]
    #[test]
    fn a_stop_asks_the_runtime_once_what_runs() {
        use crate::sync::tests::{asked, running_env};
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let ctx = running_env(d, "");
        assert!(down(&ctx, "e").unwrap());
        let calls = asked(d);
        let inspects = calls.iter().filter(|c| *c == "inspect").count();
        assert_eq!((calls[0].as_str(), inspects), ("inspect", 1), "{calls:?}");
        assert!(
            calls.iter().any(|c| c.contains("pty close --all")),
            "{calls:?}"
        );
        let stops: Vec<&str> = calls
            .iter()
            .filter(|c| c.starts_with("stop "))
            .map(String::as_str)
            .collect();
        let (dev, gate) = (names::dev("e"), names::gate("e"));
        let stopped = [format!("stop -t 5 {dev} <"), format!("stop -t 5 {gate} <")];
        assert_eq!(stops, stopped);
    }

    /// A stop as the one look finds the env: only what runs is stopped, its terminals hang up
    /// only while its dev container runs, and an env with nothing running wasn't (its last use
    /// stands).
    #[cfg(unix)]
    #[test]
    fn a_stop_stops_only_what_the_look_found_running() {
        use crate::sync::tests::running_env;
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let mut ctx = running_env(d, "");
        let (vault, gate, dev) = (names::vault(), names::gate("e"), names::dev("e"));
        // `container inspect` prints the file `look` and exits as `look.code` says.
        let p = d.display();
        ctx.rt = crate::runtime::scripted(
            d,
            &format!("*'container inspect'*) cat '{p}/look'; exit \"$(cat '{p}/look.code')\" ;;"),
        );
        let stop = |look: &str, code: i32| {
            std::fs::write(d.join("look"), look).unwrap();
            std::fs::write(d.join("look.code"), code.to_string()).unwrap();
            let _ = std::fs::remove_file(ctx.paths.env_state("e").join("used"));
            let was = down(&ctx, "e").unwrap();
            let calls = crate::runtime::calls(d);
            let inspects = calls.iter().filter(|c| c.contains("container inspect"));
            assert_eq!(inspects.count(), 1, "{calls:?}");
            let hung_up = calls.iter().any(|c| c.contains("pty close --all"));
            let stops: Vec<String> = calls
                .iter()
                .filter_map(|c| c.strip_prefix("stop -t 5 "))
                .map(|c| c.trim_end_matches(" <").to_string())
                .collect();
            let touched = matches!(crate::used::of(&ctx.paths, "e"), crate::used::Used::At(_));
            (was, hung_up, stops, touched)
        };
        let all_exited = format!("{vault}\texited\tv\n{gate}\texited\tg\n{dev}\texited\td\n");
        assert_eq!(stop(&all_exited, 0), (false, false, vec![], false));
        let gate_runs = format!("{vault}\trunning\tv\n{gate}\trunning\tg\n{dev}\texited\td\n");
        assert_eq!(stop(&gate_runs, 0), (true, false, vec![gate.clone()], true));
        // The vault isn't there: the call fails, and prints the two that are.
        let no_vault = format!("{gate}\trunning\tg\n{dev}\trunning\td\n");
        assert_eq!(stop(&no_vault, 1), (true, true, vec![dev, gate], true));
    }

    #[test]
    fn a_handle_says_a_file_that_doesnt_read_as_often_as_it_is_asked() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = with_env(dir.path(), "version = 2\npresets = 3\n");
        let err = |r: Result<_>| r.map(drop).map_err(|e| format!("{e:#}")).unwrap_err();
        let e = Env::new(&ctx, "web");
        let first = err(e.plan().map(drop));
        assert_eq!(err(e.plan().map(drop)), first);
        assert_eq!(err(plan(&ctx, "web").map(drop)), first);
        assert!(first.contains("web.toml"), "{first}");
        // Its file is reported before a state that doesn't parse either, as `plan` did.
        std::fs::create_dir_all(ctx.paths.env_state("web")).unwrap();
        std::fs::write(ctx.paths.env_state("web").join("state.json"), "{").unwrap();
        assert_eq!(err(Env::new(&ctx, "web").plan().map(drop)), first);
        let none = err(Env::new(&ctx, "none").file().map(drop));
        assert_eq!(none, format!("{:#}", config::no_env("none")));
    }

    #[test]
    fn a_dev_container_keeps_podmans_default_capabilities_on_every_runtime() {
        for flavor in [Flavor::Podman, Flavor::Docker, Flavor::Apple] {
            let caps = dev_caps(flavor);
            for need in ["CHOWN", "SETUID", "SETGID", "SYS_CHROOT"] {
                assert!(caps.iter().any(|c| c == need), "{flavor:?} lacks {need}");
            }
            for extra in ["MKNOD", "NET_RAW", "SYS_ADMIN", "SYS_PTRACE"] {
                assert!(!caps.iter().any(|c| c == extra), "{flavor:?} has {extra}");
            }
            let tun = caps.iter().any(|c| c == "NET_ADMIN");
            assert_eq!(tun, flavor == Flavor::Apple, "{flavor:?}");
            // sudo's audit record: only Docker's root is the kernel's.
            let audit = caps.iter().any(|c| c == "AUDIT_WRITE");
            assert_eq!(audit, flavor == Flavor::Docker, "{flavor:?}");
        }
    }

    #[test]
    fn sudo_off_makes_a_dev_container_nothing_in_it_gains_privileges_in() {
        let rt = |flavor| Runtime {
            bin: "x".into(),
            flavor,
            connection: None,
            api: None,
        };
        let mut spec = RunSpec {
            name: "d".into(),
            image: "i".into(),
            ..Default::default()
        };
        no_root(&mut spec);
        for flavor in [Flavor::Podman, Flavor::Docker] {
            let a = rt(flavor).run_args(&spec, false).join(" ");
            assert!(a.contains("--security-opt no-new-privileges"), "{a}");
            assert!(a.contains(&format!("{}=off", vars::SUDO)), "{a}");
            assert!(a.contains(&format!("{}=off", names::LABEL_SUDO)), "{a}");
            assert!(sudo_off_enforced(&rt(flavor)));
        }
        assert!(!sudo_off_enforced(&rt(Flavor::Apple)));
    }

    #[cfg(unix)]
    #[test]
    fn a_dev_container_gets_fuse_only_where_it_makes_its_mounts_itself() {
        let dir = tempfile::tempdir().unwrap();
        let spec_on = |rt: Runtime| {
            let mut ctx = with_env(
                dir.path(),
                "[shares.code]\nfrom = '/srv/code'\nmount = true\n",
            );
            ctx.rt = rt;
            let p = plan(&ctx, "web").unwrap();
            dev_spec(&ctx, "web", &p, &EnvState::fresh(7, None), "tools").unwrap()
        };
        // umpio's VM, where the env's helper makes the mounts.
        let podman = spec_on(Runtime {
            bin: "podman".into(),
            flavor: Flavor::Podman,
            connection: Some(crate::machine::name().into()),
            api: None,
        });
        let sysbox = spec_on(crate::runtime::fake_docker(dir.path(), "sysbox-runc"));
        let fuse = |s: &RunSpec| {
            (
                s.labels
                    .contains(&(names::LABEL_MOUNTS.into(), "on".into())),
                s.cap_add.contains(&"SYS_ADMIN".into()),
                s.devices.contains(&"/dev/fuse".into()),
                s.binds.contains(&("/dev/fuse".into(), "/dev/fuse".into())),
            )
        };
        assert_eq!(fuse(&podman), (true, false, false, false));
        assert_eq!(fuse(&sysbox), (true, true, true, true));
    }

    #[test]
    fn a_mounted_workspace_is_named_to_init() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("site");
        let spec_of = |mount: bool| {
            let text = format!(
                "[workspace]\ndir = '{}'\nmount = {mount}\n",
                folder.display()
            );
            let mut ctx = with_env(dir.path(), &text);
            ctx.rt = Runtime {
                bin: "podman".into(),
                flavor: Flavor::Podman,
                connection: Some(crate::machine::name().into()),
                api: None,
            };
            let p = plan(&ctx, "web").unwrap();
            dev_spec(&ctx, "web", &p, &EnvState::fresh(7, None), "tools").unwrap()
        };
        let named = |s: &RunSpec| s.env.contains(&(vars::WORKSPACE.into(), "mount".into()));
        assert!(named(&spec_of(true)));
        assert!(!named(&spec_of(false)));
    }

    #[test]
    fn init_starts_as_a_root_exec_does() {
        let a = crate::runtime::exec("d").root().argv(&INIT[3..]);
        assert!(a.ends_with(&INIT.map(String::from)), "{a:?}");
    }

    #[test]
    fn a_volume_made_again_is_set_to_discard_again() {
        let done: BTreeSet<String> = ["work", "home"].map(String::from).into();
        // `home` was reset, `gate` predates discarding.
        let volumes = [("work", false), ("home", true), ("gate", false)];
        assert_eq!(to_discard(&volumes, &done), ["home", "gate"]);
    }

    #[test]
    fn the_install_question_outlives_an_up_that_didnt_answer_it() {
        let mut s = EnvState::fresh(1, None);
        filled(&mut s, true, false);
        assert!(s.seeded && s.installs_pending);
        // An `up` cut short after the clone: the next one finds the state saved so.
        let saved = serde_json::to_vec(&s).unwrap();
        let mut next: EnvState = serde_json::from_slice(&saved).unwrap();
        assert!(next.installs_pending);
        // A workspace volume filled again doesn't answer it.
        filled(&mut next, false, false);
        assert!(next.installs_pending);
        let mut copied = EnvState::fresh(2, None);
        filled(&mut copied, false, false);
        assert!(!copied.installs_pending);
        let old: EnvState =
            serde_json::from_str(r#"{"octet":3,"home":null,"vault_token":"t","seeded":true}"#)
                .unwrap();
        assert!(!old.installs_pending);
    }

    #[test]
    fn a_folder_copied_in_is_never_mounted_later_nor_the_other_way() {
        let folder = |mount: bool| crate::config::Workspace {
            dir: Some("/home/me/site".into()),
            mount,
            ..Default::default()
        };
        let mut copied = EnvState::fresh(1, None);
        assert!(
            fill_agrees("site", &copied, &folder(true)).is_ok(),
            "not filled yet"
        );
        filled(&mut copied, false, false);
        assert!(fill_agrees("site", &copied, &folder(false)).is_ok());
        let e = fill_agrees("site", &copied, &folder(true)).unwrap_err();
        assert!(format!("{e}").contains("then `umpio pull -e site`"), "{e}");

        let mut mounted = EnvState::fresh(2, None);
        filled(&mut mounted, false, true);
        assert!(fill_agrees("site", &mounted, &folder(true)).is_ok());
        let e = fill_agrees("site", &mounted, &folder(false)).unwrap_err();
        assert!(
            format!("{e}").contains("`umpio rm -e site` (the folder stays)"),
            "{e}"
        );
        // What an older umpio filled was copied in.
        let old: EnvState =
            serde_json::from_str(r#"{"octet":3,"home":null,"vault_token":"t","seeded":true}"#)
                .unwrap();
        assert!(fill_agrees("site", &old, &folder(true)).is_err());
    }

    #[test]
    fn an_imported_env_gets_this_machines_folders_only_after_a_yes() {
        use crate::config::{Repo, Workspace};
        let ws = |dir: Option<&str>, repos: &[(&str, &Repo)]| Workspace {
            dir: dir.map(String::from),
            repos: repos
                .iter()
                .map(|(n, r)| (n.to_string(), (*r).clone()))
                .collect(),
            ..Default::default()
        };
        let folder = Repo {
            dir: Some("/srv/api".into()),
            ..Default::default()
        };
        let remote = Repo {
            url: Some("acme/lib".into()),
            ..Default::default()
        };
        let state = |seeded, imported, repos: &[&str]| EnvState {
            seeded,
            imported,
            repos: repos.iter().map(|r| r.to_string()).collect(),
            ..EnvState::fresh(1, None)
        };
        let with_dir = ws(Some("/srv/web"), &[]);
        // Its volume gone, the workspace would be copied from this machine's folder.
        let f = fill(&state(true, true, &[]), true, &with_dir);
        assert!(f.refill && f.needs_yes);
        // The volume holds what came in the archive: nothing is copied again.
        assert_eq!(
            fill(&state(true, true, &[]), false, &with_dir),
            Fill {
                refill: false,
                needs_yes: false,
                seeded: BTreeSet::new(),
            }
        );
        let with_repo = ws(None, &[("api", &folder)]);
        assert!(fill(&state(true, true, &[]), false, &with_repo).needs_yes);
        assert!(!fill(&state(true, true, &["api"]), false, &with_repo).needs_yes);
        let f = fill(&state(true, true, &["api"]), true, &with_repo);
        assert!(
            f.needs_yes && f.seeded.is_empty(),
            "a new volume holds no repo"
        );
        // A remote's repo comes from the remote.
        assert!(
            !fill(
                &state(true, true, &[]),
                false,
                &ws(None, &[("lib", &remote)])
            )
            .needs_yes
        );
        // An env made here copies its own folders.
        let f = fill(&state(true, false, &["api"]), true, &with_dir);
        assert!(f.refill && !f.needs_yes && f.seeded.is_empty());
        let f = fill(&state(false, false, &["api"]), false, &with_repo);
        assert!(f.refill && !f.needs_yes && f.seeded.contains("api"));
    }
}
