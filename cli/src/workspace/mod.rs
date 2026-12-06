//! An env's workspace is a volume seeded from a host folder. This module resolves envs from
//! folders and moves files between host and sandbox without trusting what comes out.

mod pull;
mod push;
mod read;
mod resolve;
mod risky;
mod scan;
mod write;

pub use self::pull::{
    PullPlan, PullPlans, PullTarget, Pulled, Unpulled, apply_pulls, describe, host_ignored,
    plan_pull, pull_plans, pull_targets, settle, unpulled,
};
pub(crate) use self::pull::{never_copied_find, never_copied_lines};
pub use self::push::{keep_base, push};
pub use self::read::{Oversize, framed, read_files};
pub use self::resolve::{canonical, expand, name_from, network_path, resolve};
pub(crate) use self::risky::fold;
pub use self::risky::{IN_BARE_REPO, bare_roots, check_pull_dest, in_bare_root};
pub(crate) use self::scan::{
    Keep, Scanned, TarError, rooted, scan_plan, scan_tar, tar_args, tar_listed_args,
};
pub use self::write::{Take, apply_pull};
pub(crate) use self::write::{plain_inside, temp_name};
#[cfg(test)]
pub(crate) use self::{
    pull::PlanEntry,
    risky::risky_nested,
    scan::{TarRead, build_plan},
};

/// Heavy or machine-specific directories skipped when copying in either direction
/// (`.terraform` holds the host platform's provider binaries; `terraform init` in the env
/// fetches its own).
const COPY_SKIP: &[&str] = &[
    "node_modules",
    "target",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    ".next",
    ".svelte-kit",
    ".gradle",
    ".terraform",
];

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::Path;

    use crate::base::{Base, Print};

    pub(super) fn plan_of(raw: &[u8], dest: &Path, skip: &[String]) -> PullPlan {
        let read = TarRead {
            raw: raw.to_vec(),
            failed: None,
        };
        build_plan(&read, dest, skip, None).unwrap()
    }

    pub(super) fn plan_based(raw: &[u8], dest: &Path, base: &Base) -> PullPlan {
        let read = TarRead {
            raw: raw.to_vec(),
            failed: None,
        };
        build_plan(&read, dest, &[], Some(base)).unwrap()
    }

    pub(super) const PLAIN: Take = Take {
        risky: false,
        conflicts: false,
    };

    pub(super) const RISKY: Take = Take {
        risky: true,
        conflicts: false,
    };

    /// The base a copy of `files` into an env leaves.
    pub(super) fn base_of(files: &[(&str, &[u8])]) -> Base {
        Base {
            files: files
                .iter()
                .map(|(p, b)| (p.to_string(), Print::of_bytes(b, false)))
                .collect(),
            head: None,
        }
    }

    /// The temporary files left in `dir` while writing.
    pub(super) fn temp_files(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with(".luoto-"))
            .collect()
    }

    pub(super) fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (path, data) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, path, *data).unwrap();
        }
        b.into_inner().unwrap()
    }

    pub(super) fn tarball(entries: &[(&str, &[u8], u32)], links: &[(&str, &str)]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (p, data, mode) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(*mode);
            h.set_entry_type(tar::EntryType::Regular);
            h.set_cksum();
            b.append_data(&mut h, p, *data).unwrap();
        }
        for (p, target) in links {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            b.append_link(&mut h, p, target).unwrap();
        }
        b.into_inner().unwrap()
    }
}
