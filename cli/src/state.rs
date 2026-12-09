//! An env's host-side state (`<data>/envs/<env>/state.json`): its subnet, vault token, the
//! dev user's home and login name, and whether its workspace and repositories have been
//! filled. The env's first `up` makes it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::config;
use crate::env::Ctx;
use crate::names;
use crate::paths::{Paths, write_private};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvState {
    pub octet: u8,
    /// Home of uid 1000 in the image, where the home volume is mounted; `None` when the image
    /// has no such user (init.sh creates `/home/dev`).
    pub home: Option<String>,
    pub vault_token: String,
    /// The folder has been copied into the workspace volume.
    #[serde(default)]
    pub seeded: bool,
    /// Made by `umpio import`, whose archive named its folders: should its workspace volume be
    /// gone, they are copied in from this machine only after the user's yes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub imported: bool,
    /// Repositories copied or cloned into the workspace volume, or found there (`repos.rs`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub repos: BTreeSet<String>,
    /// The env's own remote is cloned and nobody has said yes to installing what it pins:
    /// until someone does, `up` asks, or installs nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub installs_pending: bool,
    /// Login user in the dev container (uid 1000).
    #[serde(default)]
    pub user: Option<String>,
    /// Mounts may have been made for the env (`mounts.rs`): its stop, removal and prune look
    /// for them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mounts: bool,
    /// `/workspace` was filled by mounting the env's folder, not copying it in.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub workspace_mounted: bool,
    /// What the tools volume was filled from: the tools image and the env's CA, hashed.
    #[serde(default)]
    pub tools: Option<String>,
    /// The CA (`EnvCa::pem_sha256`) the dev container last started with: init.sh puts it in
    /// the container's trust stores at each start.
    #[serde(default)]
    pub dev_ca: Option<String>,
    /// The volumes (`work`, `home`, …) that give this Mac's disk back as files in them go, on
    /// Apple's runtime (`env::discard_volumes`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub discard: BTreeSet<String>,
    /// What has been written of the model servers into each agent's config, by agent: what is
    /// removed when a server goes (`agents::configure`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub agent_servers: BTreeMap<String, crate::servers::Written>,
    /// A digest of what was last written into each agent's config: a rule change rewrites
    /// only what changed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub agent_sets: BTreeMap<String, String>,
}

impl EnvState {
    /// The dev user's login name for SSH: the recorded one if it is a plain user name.
    pub fn login(&self) -> &str {
        self.user
            .as_deref()
            .filter(|u| crate::ssh::valid_user(u))
            .unwrap_or("dev")
    }

    /// Where the home volume is mounted in the dev container.
    pub fn home(&self) -> &str {
        self.home.as_deref().unwrap_or("/home/dev")
    }

    fn path(paths: &Paths, env: &str) -> PathBuf {
        paths.env_state(env).join("state.json")
    }

    pub fn load(paths: &Paths, env: &str) -> Result<Option<Self>> {
        crate::reads::add(|r| r.state += 1);
        let p = Self::path(paths, env);
        match std::fs::read(&p) {
            Ok(b) => Ok(Some(
                serde_json::from_slice(&b).with_context(|| format!("parse {}", p.display()))?,
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, paths: &Paths, env: &str) -> Result<()> {
        write_private(&Self::path(paths, env), &serde_json::to_vec_pretty(self)?)
    }

    /// Change the saved state with `f`; nothing when the env has none.
    pub fn update(paths: &Paths, env: &str, f: impl FnOnce(&mut Self)) -> Result<()> {
        if let Some(mut s) = Self::load(paths, env)? {
            f(&mut s);
            s.save(paths, env)?;
        }
        Ok(())
    }
}

/// The env's state, made on its first `up`: a free subnet, a vault token, and the home of the
/// dev user in `image`.
pub fn ensure(ctx: &Ctx, env: &str, image: &str) -> Result<EnvState> {
    if let Some(s) = EnvState::load(&ctx.paths, env)? {
        return Ok(s);
    }
    let home = detect_home(ctx, image);
    reserve(ctx, env, |octet| EnvState::fresh(octet, home))
}

/// Save `env`'s first state, `make` given a free octet: under a lock, and with the state
/// written before the lock goes, so an `up` or import running beside it picks another.
pub fn reserve(ctx: &Ctx, env: &str, make: impl FnOnce(u8) -> EnvState) -> Result<EnvState> {
    std::fs::create_dir_all(&ctx.paths.data)?;
    let lock = std::fs::File::create(ctx.paths.data.join("octets.lock"))?;
    lock.lock().context("lock the subnets")?;
    let used: Vec<String> = ctx.rt.subnets()?.into_iter().map(|(_, s)| s).collect();
    let nat = ctx.rt.flavor == crate::runtime::Flavor::Apple;
    let octet =
        free_octet(names::env_octets(), &taken(&ctx.paths)?, &used, nat).with_context(|| {
            let r = names::env_octets();
            format!(
                "no free subnet left in 10.213.{}-{}.0/24, this umpio's range: `{} rm` an env \
                 to free one",
                r.start(),
                r.end(),
                names::instance()
            )
        })?;
    let s = make(octet);
    s.save(&ctx.paths, env)?;
    Ok(s)
}

impl EnvState {
    /// A new env's state on subnet `octet`, with a vault token of its own.
    pub fn fresh(octet: u8, home: Option<String>) -> Self {
        EnvState {
            octet,
            home,
            vault_token: hex::encode(rand::random::<[u8; 32]>()),
            seeded: false,
            imported: false,
            repos: BTreeSet::new(),
            installs_pending: false,
            user: None,
            mounts: false,
            workspace_mounted: false,
            tools: None,
            dev_ca: None,
            discard: BTreeSet::new(),
            agent_servers: BTreeMap::new(),
            agent_sets: BTreeMap::new(),
        }
    }
}

/// The octets of every env with state here, one whose config isn't written yet (an import
/// under way) included. The octet also picks the env's dev container's ID range
/// (`env::dev_id_map`).
fn taken(paths: &Paths) -> Result<BTreeSet<u8>> {
    let mut names: BTreeSet<String> = config::list_envs(paths)?.into_iter().collect();
    if let Ok(dirs) = std::fs::read_dir(paths.data.join("envs")) {
        names.extend(
            dirs.flatten()
                .filter_map(|d| d.file_name().into_string().ok())
                .filter(|n| config::validate_name(n).is_ok()),
        );
    }
    let mut taken = BTreeSet::new();
    for env in names {
        if let Some(s) = EnvState::load(paths, &env)? {
            taken.insert(s.octet);
        }
    }
    Ok(taken)
}

/// The first octet no env here has (`taken`) and no network's subnet (`used`) holds; with
/// `nat` (Apple), its NAT subnet too.
fn free_octet(
    octets: std::ops::RangeInclusive<u8>,
    taken: &BTreeSet<u8>,
    used: &[String],
    nat: bool,
) -> Option<u8> {
    octets.into_iter().find(|o| {
        let a = names::addrs(*o);
        let held = |s: &String| *s == a.subnet || (nat && *s == a.egress_subnet);
        !taken.contains(o) && !used.iter().any(held)
    })
}

/// Home of uid 1000 in the image, or None.
fn detect_home(ctx: &Ctx, image: &str) -> Option<String> {
    ctx.rt
        .run([
            "run",
            "--rm",
            "--network",
            "none",
            "--entrypoint",
            "sh",
            image,
            "-c",
            "awk -F: '$3==1000{print $6}' /etc/passwd 2>/dev/null",
        ])
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| s.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_env_gets_an_octet_no_env_here_or_network_has() {
        let taken: BTreeSet<u8> = [1, 2, 4].into();
        let used = vec!["10.213.3.0/24".to_string(), "10.88.0.0/16".to_string()];
        assert_eq!(free_octet(1..=254, &taken, &used, false), Some(5));
        // On Apple an env's NAT subnet must be free as well.
        let nat = ["10.212.5.0/24".to_string()];
        assert_eq!(free_octet(5..=254, &taken, &nat, true), Some(6));
        assert_eq!(free_octet(5..=254, &taken, &nat, false), Some(5));
        assert_eq!(free_octet(1..=254, &BTreeSet::new(), &[], false), Some(1));
        assert_eq!(
            free_octet(128..=254, &BTreeSet::new(), &[], false),
            Some(128)
        );
        let all: BTreeSet<u8> = (1..=253).collect();
        assert_eq!(free_octet(1..=254, &all, &[], false), Some(254));
        assert_eq!(
            free_octet(1..=254, &all, &["10.213.254.0/24".to_string()], false),
            None
        );
    }

    #[test]
    fn an_env_with_state_but_no_config_yet_holds_its_octet() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config: dir.path().join("config"),
            data: dir.path().join("data"),
        };
        std::fs::create_dir_all(paths.envs_dir()).unwrap();
        std::fs::write(paths.env_config("web"), "").unwrap();
        EnvState::fresh(3, None).save(&paths, "web").unwrap();
        // An import under way: its state first, its config once its volumes are written.
        EnvState::fresh(4, None).save(&paths, "moving").unwrap();
        assert_eq!(taken(&paths).unwrap(), BTreeSet::from([3, 4]));
    }

    /// Copy `from` into `to`, folders and all.
    fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap().flatten() {
            let (src, dst) = (e.path(), to.join(e.file_name()));
            if src.is_dir() {
                copy_tree(&src, &dst);
            } else {
                std::fs::copy(&src, &dst).unwrap();
            }
        }
    }

    /// What is kept of env `web` as released versions wrote it
    /// (`cli/tests/fixtures/upgrade/<version>/data/`, laid out as the data folder).
    #[test]
    fn what_a_released_version_kept_of_an_env_still_loads() {
        use crate::base::{Base, Kind};
        let fixtures =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/upgrade");
        let mut seen = 0;
        for version in std::fs::read_dir(&fixtures).unwrap().flatten() {
            let data = version.path().join("data");
            if !data.is_dir() {
                continue;
            }
            seen += 1;
            let at = data.display();
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths {
                config: dir.path().join("config"),
                data: dir.path().join("data"),
            };
            copy_tree(&data, &paths.data);

            let base = Base::load(&paths, "web", None).unwrap_or_else(|| panic!("{at}: base"));
            let mut kinds: Vec<Kind> = base.files.values().map(|p| p.kind).collect();
            kinds.dedup();
            assert_eq!(kinds, [Kind::Link, Kind::Executable, Kind::File], "{at}");
            assert!(base.head.is_some(), "{at}");

            let state = EnvState::load(&paths, "web")
                .unwrap_or_else(|e| panic!("{at}: {e:#}"))
                .unwrap();
            assert!(state.seeded && state.repos.contains("api"), "{at}");
            // Whether mounts may have been made for it (0.9.2 on).
            let kept = std::fs::read_to_string(paths.env_state("web").join("state.json"));
            if kept.is_ok_and(|s| s.contains("\"mounts\"")) {
                assert!(state.mounts, "{at}");
            }
            assert_eq!(
                state.agent_servers["claude"].default.as_deref(),
                Some("local")
            );

            let work = crate::used::work(&paths, "web").unwrap_or_else(|| panic!("{at}: work"));
            assert_eq!(work.unpushed[0].commits, 1, "{at}");

            let pending = crate::autopull::Pending::load(&paths, "web");
            assert!(
                pending.pull && pending.dirty && pending.attempts == 1,
                "{at}"
            );

            // How its installs last ended (0.8.2 on): one that worked, one the gate denied.
            if paths.env_state("web").join("installs.json").exists() {
                use crate::installs::{Last, Part};
                let last = Last::load(&paths, "web");
                assert!(last.why(Part::Packages).is_none(), "{at}");
                assert!(last.get(Part::Packages).is_some(), "{at}");
                let why = last
                    .why(Part::Tools)
                    .unwrap_or_else(|| panic!("{at}: tools"));
                assert!(why.ends_with("the gate denied nodejs.org"), "{at}: {why}");
                assert!(last.get(Part::Commands).is_none(), "{at}");
            }

            // The shells `umpio ui` made (0.8.4 on): one started in the env, one not yet.
            if paths.env_state("web").join("terminals.json").exists() {
                let shells = crate::terminal::recorded(&paths, "web");
                assert_eq!(shells.len(), 2, "{at}");
                assert_eq!(shells[1].1, 2, "{at}");
            }

            // The terminals its dev container knows (0.8.5 on), for the start they were found.
            let state_dir = paths.env_state("web");
            if state_dir.join("terminfo.json").exists() {
                let started = "2026-12-05T09:30:00.123456789Z";
                let known = crate::terminfo::known(&paths, "web", started);
                assert!(known.contains("ubuntu:xterm-ghostty"), "{at}: {known:?}");
            }

            // What reapply had the vault and the dev container hold (0.8.5 on).
            if let Ok(applied) = std::fs::read(state_dir.join("applied.json")) {
                let held: std::collections::BTreeMap<String, crate::sync::Held> =
                    serde_json::from_slice(&applied).unwrap_or_else(|e| panic!("{at}: {e}"));
                let parts: Vec<&str> = held.keys().map(String::as_str).collect();
                assert_eq!(parts, ["bound", "runtime_env"], "{at}");
            }
        }
        assert!(seen >= 1, "only {seen} fixtures");
    }
}
