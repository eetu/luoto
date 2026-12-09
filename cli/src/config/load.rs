//! Config files read and written whole.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use toml_edit::DocumentMut;

use super::types::{Drops, EnvConfig, GlobalConfig, no_drops};
use crate::paths::Paths;

pub fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 40
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if !ok {
        bail!("env names are 1-40 chars of a-z, 0-9 and '-' (got `{name}`)");
    }
    if name == "vault" {
        bail!("`vault` is reserved");
    }
    // A source build names env x's containers `umpio-dev-x` in the same VM (names.rs).
    if name == "dev" || name.starts_with("dev-") {
        bail!(
            "env names can't be `dev` or start with `dev-` (umpio's dev build names its envs so)"
        );
    }
    // `umpio-x-gate` is env x's gate and `umpio-x-out` its egress network (see names.rs).
    if let Some(suffix) = ["-gate", "-out"].iter().find(|s| name.ends_with(*s)) {
        bail!("env names can't end in `{suffix}` (umpio names another env's containers so)");
    }
    Ok(())
}

pub fn load_global(paths: &Paths) -> Result<GlobalConfig> {
    let p = paths.global_config();
    match std::fs::read_to_string(&p) {
        Ok(s) => parse_global(&crate::format::upgrade(&p, &s)?.text)
            .with_context(|| format!("parse {}", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(GlobalConfig::default()),
        Err(e) => Err(e).with_context(|| format!("read {}", p.display())),
    }
}

/// config.toml's text, its source tokens checked: an `azcli:` ref is a token for all of your
/// Azure, which only `[credentials.azure]` hands out, to the hosts it names.
pub fn parse_global(text: &str) -> Result<GlobalConfig> {
    let cfg: GlobalConfig = toml::from_str(text)?;
    let tokens = [
        (
            "sources.op.service_account_token",
            cfg.sources.op.service_account_token.as_deref(),
        ),
        (
            "sources.vault.token",
            cfg.sources.vault.as_ref().map(|v| v.token.as_str()),
        ),
    ];
    for (key, r) in tokens {
        if r.is_some_and(|r| r.starts_with(crate::azure_identity::AZCLI)) {
            bail!("{key}: an `azcli:` ref is only for [credentials.azure], which writes its own");
        }
    }
    if let Some((name, _)) = cfg
        .library
        .iter()
        .find(|(_, l)| l.credentials.azure.is_some())
    {
        bail!(
            "library.{name}.credentials.azure: an Azure identity is one env's own; \
             [credentials.azure] goes in its file (envs/<env>.toml)"
        );
    }
    no_drops(
        "config.toml",
        [
            ("[install] packages", &cfg.install.packages),
            ("[install] run", &cfg.install.run),
            ("[install] hosts", &cfg.install.hosts),
        ],
    )?;
    // Model servers are each env's own, and so is which one an agent starts on.
    if let Some((name, _)) = cfg.agents.0.iter().find(|(_, o)| o.model_server.is_some()) {
        bail!(
            "agents.{name}.model_server: an agent's model server is set in each env's file \
             (`umpio agent auth`), not config.toml"
        );
    }
    Ok(cfg)
}

pub fn save_global(paths: &Paths, cfg: &GlobalConfig) -> Result<()> {
    let p = paths.global_config();
    std::fs::create_dir_all(p.parent().unwrap_or(Path::new(".")))?;
    let cfg = GlobalConfig {
        version: Some(crate::format::CURRENT),
        ..cfg.clone()
    };
    std::fs::write(&p, toml::to_string_pretty(&cfg)?)
        .with_context(|| format!("write {}", p.display()))
}

pub fn list_envs(paths: &Paths) -> Result<Vec<String>> {
    let dir = paths.envs_dir();
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Ok(out);
    };
    for entry in rd {
        let p = entry?.path();
        if p.extension().is_some_and(|e| e == "toml")
            && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
        {
            out.push(stem.to_string());
        }
    }
    out.sort();
    Ok(out)
}

/// Envs' configs read once for what looks at them many times (the watcher's tick), by name;
/// `None` where a file doesn't read (a typo, a save under way).
pub type Configs = BTreeMap<String, Option<EnvConfig>>;

/// [`Configs`] of `envs`, read only.
pub fn configs(paths: &Paths, envs: &[String]) -> Configs {
    envs.iter()
        .map(|e| (e.clone(), EnvConfig::load(paths, e).ok()))
        .collect()
}

pub struct EnvFile {
    pub path: PathBuf,
    pub doc: DocumentMut,
    pub cfg: EnvConfig,
    /// The format the file is in on disk.
    from: u32,
    /// Its upgrade to the current format changed more than `version`: `save` keeps the old
    /// file beside it.
    upgraded: bool,
}

/// The error for an env name that names none.
pub fn no_env(name: &str) -> anyhow::Error {
    anyhow::anyhow!("no env `{name}` (`umpio list` lists them)")
}

impl EnvConfig {
    /// Env `name`'s config as [`EnvFile::load`] reads it, for a caller that changes nothing:
    /// a file in the current format is parsed once.
    pub fn load(paths: &Paths, name: &str) -> Result<Self> {
        crate::reads::add(|r| r.file += 1);
        validate_name(name)?;
        let path = paths.env_config(name);
        if !path.exists() {
            return Err(no_env(name));
        }
        let text =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        Self::parse(path, &text)
    }

    /// `text`, the file at `path`, as [`EnvFile::parse`] reads it.
    pub fn parse(path: PathBuf, text: &str) -> Result<Self> {
        match toml::from_str::<EnvConfig>(text) {
            Ok(cfg) if cfg.version == Some(crate::format::CURRENT) => cfg.finished(&path),
            // An older format, a newer one, or an error said as the full read says it.
            _ => EnvFile::parse(path, text).map(|f| f.cfg),
        }
    }

    /// What every read does to a parsed file: its `-name` drops taken out, its shares checked.
    fn finished(mut self, path: &Path) -> Result<Self> {
        self.drops = Drops::take(&mut self).with_context(|| path.display().to_string())?;
        crate::shares::check_config(&self.shares).with_context(|| path.display().to_string())?;
        self.workspace
            .check()
            .with_context(|| path.display().to_string())?;
        Ok(self)
    }
}

impl EnvFile {
    pub fn load(paths: &Paths, name: &str) -> Result<Self> {
        crate::reads::add(|r| r.file += 1);
        validate_name(name)?;
        let path = paths.env_config(name);
        if !path.exists() {
            return Err(no_env(name));
        }
        let text =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        Self::parse(path, &text)
    }

    pub fn parse(path: PathBuf, text: &str) -> Result<Self> {
        let up = crate::format::upgrade(&path, text)?;
        let cfg = toml::from_str::<EnvConfig>(&up.text)
            .with_context(|| format!("parse {}", path.display()))?
            .finished(&path)?;
        Ok(EnvFile {
            path,
            doc: up.doc,
            cfg,
            from: up.from,
            upgraded: !up.notes.is_empty(),
        })
    }

    pub fn create(paths: &Paths, name: &str, cfg: &EnvConfig) -> Result<Self> {
        validate_name(name)?;
        let path = paths.env_config(name);
        if path.exists() {
            bail!("env `{name}` already exists ({})", path.display());
        }
        let header = format!(
            "# umpio env `{name}`. Edit freely; apply with `umpio up -e {name}`.\n\
             # Reference: presets {:?}\n\n",
            shared::presets::names().collect::<Vec<_>>()
        );
        let cfg = EnvConfig {
            version: Some(crate::format::CURRENT),
            ..cfg.clone()
        };
        let text = format!("{header}{}", toml::to_string_pretty(&cfg)?);
        std::fs::create_dir_all(paths.envs_dir())?;
        std::fs::write(&path, &text)?;
        Self::parse(path, &text)
    }

    pub fn save(&mut self) -> Result<()> {
        let text = self.doc.to_string();
        // Re-validate what we are about to write: a file that wouldn't load again is never
        // written.
        let mut cfg: EnvConfig =
            toml::from_str(&text).context("edited env config no longer parses")?;
        cfg.drops = Drops::take(&mut cfg).context("edited env config")?;
        crate::shares::check_config(&cfg.shares).context("edited env config")?;
        cfg.workspace.check().context("edited env config")?;
        self.cfg = cfg;
        // Writing upgrades the file to the current format; an old one the upgrade changed stays
        // beside it.
        let kept = if self.upgraded {
            let old = self.path.with_extension(format!("toml.v{}", self.from));
            std::fs::copy(&self.path, &old)
                .with_context(|| format!("keep {} as {}", self.path.display(), old.display()))?;
            Some(old)
        } else {
            None
        };
        std::fs::write(&self.path, text)
            .with_context(|| format!("write {}", self.path.display()))?;
        if let Some(old) = kept {
            crate::format::written(&self.path, self.from, &old);
            self.upgraded = false;
        }
        self.from = crate::format::CURRENT;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::Path;

    use crate::paths::Paths;

    #[test]
    fn env_files_carry_their_format() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config: dir.path().join("config"),
            data: dir.path().join("data"),
        };
        let f = EnvFile::create(&paths, "web", &EnvConfig::default()).unwrap();
        assert_eq!(f.cfg.version, Some(crate::format::CURRENT));
        let newer = format!("version = {}\n", crate::format::CURRENT + 1);
        assert!(EnvFile::parse(f.path, &newer).is_err());
    }

    /// config.toml as `umpio setup` wrote it in each release
    /// (`cli/tests/fixtures/upgrade/<version>/global/`).
    #[test]
    fn config_toml_released_versions_wrote_loads() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/upgrade");
        let mut seen = 0;
        for version in std::fs::read_dir(&fixtures).unwrap().flatten() {
            let file = version.path().join("global").join("config.toml");
            let Ok(text) = std::fs::read_to_string(&file) else {
                continue;
            };
            seen += 1;
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths {
                config: dir.path().join("config"),
                data: dir.path().join("data"),
            };
            std::fs::create_dir_all(&paths.config).unwrap();
            std::fs::write(paths.global_config(), &text).unwrap();
            let at = file.display();
            let g = load_global(&paths).unwrap_or_else(|e| panic!("{at}: {e:#}"));
            // The VM setup made, and its gVisor wrapper, had luoto's name until 0.9.0.
            let released = version.file_name().to_string_lossy().into_owned();
            let vm = if crate::upgrade::newer("0.9.0", &released) {
                "luoto"
            } else {
                "umpio"
            };
            assert_eq!(
                (g.runtime.as_deref(), g.connection.as_deref()),
                (Some("podman"), Some(vm)),
                "{at}"
            );
            assert_eq!(
                g.gvisor.as_deref(),
                Some(format!("/usr/local/lib/gvisor/{vm}-runsc").as_str()),
                "{at}"
            );
            assert_eq!(g.cas.len(), 1, "{at}");
        }
        assert!(seen >= 2, "only {seen} fixtures");
    }

    #[test]
    fn names_are_restricted() {
        assert!(validate_name("my-env-2").is_ok());
        assert!(validate_name("My_Env").is_err());
        assert!(validate_name("../x").is_err());
        assert!(validate_name("vault").is_err());
        assert!(validate_name("dev").is_err());
        assert!(validate_name("dev-web").is_err());
        assert!(validate_name("devops").is_ok());
    }
}
