//! Host-side configuration: the global `config.toml` and one `envs/<name>.toml` per env.
//! Env files are meant to be read and edited by hand; CLI edits go through toml_edit so
//! comments and ordering survive.

mod credentials;
mod edit;
mod load;
mod types;

pub use self::credentials::{ListAs, Relisted};
pub use self::edit::new_rule_id;
#[cfg(test)]
pub(crate) use self::load::parse_global;
pub use self::load::{
    Configs, EnvFile, configs, list_envs, load_global, no_env, save_global, validate_name,
};
pub(crate) use self::types::is_default;
pub use self::types::{
    AgentOpts, Agents, AzureCred, AzureDevopsCred, Credentials, CustomCred, Egress, EnvConfig,
    GitCred, GithubCred, GlobalConfig, Install, Isolation, ProviderValue, Repo, Resources, Server,
    SshCred, Workspace, no_drops,
};

/// Append the items of `add` that `base` lacks, in order.
pub fn extend_unique<T: PartialEq>(base: &mut Vec<T>, add: impl IntoIterator<Item = T>) {
    for x in add {
        if !base.contains(&x) {
            base.push(x);
        }
    }
}

#[cfg(test)]
mod tests {

    pub(super) const SAMPLE: &str = r#"
# my env
image = "localhost/umpio-base:dev"
presets = ["npm"]   # registries

[workspace]
dir = "/home/me/foo"

[[allow]]
id = "r1"
host = "docs.rs"

[credentials.github]
app_id = "123"
installation_id = 456
private_key = "op://Dev/app/key"
repos = ["octo/foo"]
permissions = { contents = "write" }

[credentials.anthropic]
oauth_token = "op://Private/claude/token"
"#;
}
