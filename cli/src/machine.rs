//! umpio's own podman machine on macOS and Windows (Linux runs containers natively): a VM with
//! none of your folders mounted (one made by luoto 0.7 may keep its read-only shares folder), a
//! subordinate ID range large enough to give every env's dev container its own, and gVisor for
//! the dev containers. Podman runs one machine at a time, so
//! starting umpio's stops whichever other machine is running, after asking.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;

use crate::runtime::Runtime;

/// The machine (and podman connection) the CLI creates.
pub const NAME: &str = shared::identity::NAME;
/// Set once this process made the machine, [`NAME`], whatever the config named before.
static MADE: AtomicBool = AtomicBool::new(false);

/// The machine the CLI uses: [`NAME`], or the one luoto made (`from_luoto::vm`).
pub fn name() -> &'static str {
    match crate::from_luoto::vm() {
        Some(vm) if !MADE.load(Ordering::Relaxed) => vm,
        _ => NAME,
    }
}

/// gVisor release installed into the machine; bump deliberately (it is in the trusted base).
pub const GVISOR_RELEASE: &str = "20261019.0";
/// Where the release is unpacked inside the machine; `runsc` looks for its helpers beside it.
pub const GVISOR_DIR: &str = "/usr/local/lib/gvisor";

/// IDs per container user namespace, and how many such ranges the machine's user gets.
pub const ID_RANGE: u32 = 65_536;
const ID_RANGES: u32 = 512;

/// podman machine is how the CLI gets a VM; Linux hosts run containers without one.
pub fn supported() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}

/// The kernel a plain container is on: the VM's where the runtime has a VM around it.
pub fn kernel() -> &'static str {
    if supported() {
        "the VM's kernel"
    } else {
        "this machine's kernel"
    }
}

/// Whether `connection` is umpio's machine (configured by [`prepare`]).
pub fn is_umpio(connection: Option<&str>) -> bool {
    connection == Some(name())
}

/// Whether the runtime is umpio's VM and the VM is stopped, so nothing in it can be asked
/// about.
pub fn stopped(rt: &Runtime) -> bool {
    is_umpio(rt.connection.as_deref()) && !running(&rt.bin)
}

/// Whether the runtime is umpio's VM and the VM was deleted, taking every env's containers
/// and volumes with it. A listing podman couldn't give is no proof: then it isn't gone.
pub fn gone(rt: &Runtime) -> bool {
    is_umpio(rt.connection.as_deref())
        && machines(&rt.bin).is_some_and(|all| !all.iter().any(|(n, _)| n == name()))
}

/// The oldest Apple `container` supported.
pub const APPLE_MIN: (u32, u32, u32) = (1, 7, 1);

/// Whether Apple's `container` can run here: macOS 26 or later on Apple silicon (also for an
/// Intel build of the CLI under Rosetta).
pub fn apple_host() -> bool {
    let read = |cmd: &str, args: &[&str]| {
        Command::new(cmd)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    cfg!(target_os = "macos")
        && read("sysctl", &["-n", "hw.optional.arm64"]).as_deref() == Some("1")
        && read("sw_vers", &["-productVersion"]).is_some_and(|v| macos_major(&v) >= Some(26))
}

fn macos_major(version: &str) -> Option<u32> {
    version.split('.').next()?.trim().parse().ok()
}

/// Apple's `container` needs its system service, not a VM: started here when it is stopped.
pub fn ensure_apple_service(rt: &Runtime) -> Result<()> {
    match apple_service(rt) {
        AppleService::Running => Ok(()),
        AppleService::Stopped => start_apple_service(rt, false),
        AppleService::Stuck(networks) => Err(apple_stuck(&networks)),
    }
}

/// How long `container system status` gets: it answers at once unless the service is stuck.
const APPLE_STATUS_LIMIT: Duration = Duration::from_secs(10);
/// How often a start of the service looks for a network it waits on in vain.
const APPLE_START_TICK: Duration = Duration::from_secs(3);

/// Apple's container service as `container system status` finds it.
#[derive(Debug, PartialEq, Eq)]
pub enum AppleService {
    Running,
    Stopped,
    /// It gives no answer, as when it waits on a network that doesn't start: the ones
    /// launchd shows failing, maybe none.
    Stuck(Vec<String>),
}

/// The service as it answers: a wait named on the spinner while it is slow.
pub fn apple_service(rt: &Runtime) -> AppleService {
    crate::progress::wait("asking Apple's container service", || {
        apple_service_quietly(rt)
    })
}

/// [`apple_service`] printing nothing, for setup's look under its splash.
pub fn apple_service_quietly(rt: &Runtime) -> AppleService {
    match rt.run_limited(["system", "status"], APPLE_STATUS_LIMIT, 64 * 1024) {
        Ok(s) if apple_service_running(&s) => AppleService::Running,
        Err(e) if e.is::<crate::runtime::NoAnswer>() => AppleService::Stuck(failed_networks()),
        _ => AppleService::Stopped,
    }
}

/// Start the service; its first start downloads the kernel every container boots, which
/// `container` would otherwise ask about. The service starts every network it has before it
/// answers, and waits without end on one that doesn't start: one launchd shows failing on
/// two looks in a row ends the start. In `umpio setup`, which restarts such a service, the error
/// can't send the user to setup again.
pub fn start_apple_service(rt: &Runtime, in_setup: bool) -> Result<()> {
    let seen = Mutex::new(Vec::<String>::new());
    let stuck = Mutex::new(Vec::<String>::new());
    let stop = || {
        let now = failed_networks();
        let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
        let again: Vec<String> = now.iter().filter(|n| seen.contains(n)).cloned().collect();
        *seen = now;
        if again.is_empty() {
            return false;
        }
        *stuck.lock().unwrap_or_else(PoisonError::into_inner) = again;
        true
    };
    let status = crate::progress::step("starting the container service", || {
        crate::progress::tool_watched(
            rt,
            ["system", "start", "--enable-kernel-install"],
            (APPLE_START_TICK, &stop),
        )
    })?;
    let stuck = stuck.into_inner().unwrap_or_else(PoisonError::into_inner);
    if !stuck.is_empty() {
        return Err(if in_setup {
            anyhow!(
                "Apple's container service is stuck on network {}, which doesn't start when \
                 the service does; `umpio doctor --report` writes a report for an issue",
                quoted(&stuck)
            )
        } else {
            apple_stuck(&stuck)
        });
    }
    if !status.success() {
        bail!("`container system start --enable-kernel-install` failed");
    }
    Ok(())
}

/// Restart a service that doesn't answer. `container system stop` asks the service first,
/// so it hangs too: this unloads every launchd job of the service, as that command ends, and
/// starts it again. The containers it runs stop: `yes`, or a yes on the terminal, allows it.
pub fn restart_apple_service(rt: &Runtime, yes: bool) -> Result<()> {
    let ok = yes
        || crate::prompt::confirm(
            "Apple's container service isn't answering. Restart it? The containers it runs stop",
        );
    if !ok {
        return Err(crate::prompt::declined("restarted", "umpio setup --yes"));
    }
    crate::progress::step("stopping the container service", unload_apple_jobs)?;
    start_apple_service(rt, true)
}

/// What a command says of a service that doesn't answer: the networks it waits on, and how
/// to restart it.
pub fn apple_stuck(networks: &[String]) -> anyhow::Error {
    if networks.is_empty() {
        return anyhow!("Apple's container service isn't answering; `umpio setup` restarts it");
    }
    anyhow!(
        "Apple's container service is stuck on network {}, which doesn't start; \
         `umpio setup` restarts the service",
        quoted(networks)
    )
}

/// `names` each in backticks, joined by commas.
pub fn quoted(names: &[String]) -> String {
    names
        .iter()
        .map(|n| format!("`{n}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The labels of Apple's container service among launchd's jobs.
#[cfg(any(unix, test))]
const APPLE_JOBS: &str = "com.apple.container.";
/// A network's job: `<this><plugin>.<network>`.
const APPLE_NETWORK_JOBS: &str = "com.apple.container.container-network-";

/// What `launchctl list` prints: a job a line, its PID (`-` when not running), its last exit
/// status and its label. Empty where it can't run.
fn launchd_jobs() -> String {
    Command::new("launchctl")
        .arg("list")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// The networks of Apple's service whose job launchd shows failing: not running, its last
/// exit an error.
fn failed_networks() -> Vec<String> {
    parse_failed_networks(&launchd_jobs())
}

fn parse_failed_networks(list: &str) -> Vec<String> {
    list.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (pid, status, label) = (f.next()?, f.next()?, f.next()?);
            let (_plugin, network) = label.strip_prefix(APPLE_NETWORK_JOBS)?.split_once('.')?;
            (pid == "-" && status != "0" && !network.is_empty()).then(|| network.to_string())
        })
        .collect()
}

/// The labels of every launchd job of Apple's service in `list`.
#[cfg(any(unix, test))]
fn parse_apple_jobs(list: &str) -> Vec<String> {
    list.lines()
        .filter_map(|l| l.split_whitespace().nth(2))
        .filter(|label| label.starts_with(APPLE_JOBS))
        .map(str::to_string)
        .collect()
}

/// Unload every launchd job of Apple's service, in this user's GUI domain where `container`
/// registers them.
#[cfg(unix)]
fn unload_apple_jobs() -> Result<()> {
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    for label in parse_apple_jobs(&launchd_jobs()) {
        // One that ended between the listing and here is gone already.
        let _ = Command::new("launchctl")
            .args(["bootout", &format!("gui/{uid}/{label}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let left = parse_apple_jobs(&launchd_jobs());
    if !left.is_empty() {
        bail!("launchd kept {}", quoted(&left));
    }
    Ok(())
}

#[cfg(not(unix))]
fn unload_apple_jobs() -> Result<()> {
    bail!("Apple's container runs only on macOS")
}

/// Whether `container system status` says the service runs.
fn apple_service_running(status: &str) -> bool {
    status.lines().any(|l| {
        let mut w = l.split_whitespace();
        w.next() == Some("status") && w.next() == Some("running")
    })
}

/// `container build`'s flags sizing its builder VM, which starts with 2 CPUs and 2 GB: too
/// small for this Rust workspace. `just images` computes the same.
pub fn apple_builder() -> [String; 4] {
    let cpus = std::thread::available_parallelism().map_or(4, |n| n.get());
    let gib = host_memory_mib().map_or(8, |m| half_memory_mib(m) / 1024);
    [
        "--cpus".into(),
        cpus.to_string(),
        "--memory".into(),
        format!("{gib}g"),
    ]
}

/// The API socket podman forwards from the machine (macOS); None where it isn't a file.
pub fn api_socket() -> Option<std::path::PathBuf> {
    cfg!(target_os = "macos").then(|| {
        std::env::temp_dir()
            .join("podman")
            .join(format!("{}-api.sock", name()))
    })
}

/// What dev containers run on: `runsc` with the flags they need (see [`RUNSC_FLAGS`]).
/// Podman keeps a container's runtime path but not its flags, so a wrapper carries them to
/// every later call (start, exec, kill, delete).
pub fn runsc_path() -> String {
    format!("{GVISOR_DIR}/{}", shared::identity::RUNSC_WRAPPER)
}

/// Rootless runsc can't create cgroups; gVisor ignores setuid bits (sudo) unless allowed; its
/// root-filesystem overlay would drop writes (`sudo apt install …`) on every stop and leave a
/// backing file that blocks the next start, so the container keeps its own writable layer; and
/// its default dentry cache is too small for a repo's tree, which a mounted share's
/// `git status` would then walk anew each time. A tree of up to 100,000 files stays cached, at
/// about 3 to 5 KB of the sandbox's memory and a descriptor for each file it walked.
pub const RUNSC_FLAGS: &str = "--ignore-cgroups --allow-suid --overlay2=none --dcache=100000";

/// The wrapper script around `runsc` at `runsc`.
pub fn runsc_wrapper(runsc: &str) -> String {
    format!("#!/bin/sh\nexec {runsc} {RUNSC_FLAGS} \"$@\"\n")
}

/// Where the flags the runsc wrapper was last written with are kept.
fn wrapper_flags(paths: &crate::paths::Paths) -> PathBuf {
    paths.data.join("runsc-flags")
}

/// Record that the runsc wrapper now carries [`RUNSC_FLAGS`].
pub fn wrapper_written(paths: &crate::paths::Paths) -> Result<()> {
    std::fs::create_dir_all(&paths.data)?;
    std::fs::write(wrapper_flags(paths), RUNSC_FLAGS)?;
    Ok(())
}

/// Write the runsc wrapper at `runtime` again where it is umpio's own (in umpio's VM, or
/// setup's in this machine's data folder) and an older umpio wrote it: podman keeps a
/// container's runtime path, so the next start of a gVisor container takes the flags. A call
/// into the VM once per change of [`RUNSC_FLAGS`].
pub fn current_wrapper(paths: &crate::paths::Paths, rt: &Runtime, runtime: &str) -> Result<()> {
    if std::fs::read_to_string(wrapper_flags(paths)).is_ok_and(|f| f == RUNSC_FLAGS) {
        return Ok(());
    }
    let local = paths.data.join(shared::identity::RUNSC_WRAPPER);
    if is_umpio(rt.connection.as_deref()) && runtime == runsc_path() {
        write_wrapper(&rt.bin)?;
    } else if Path::new(runtime) == local {
        if let Some(want) = rewritten(&std::fs::read_to_string(&local)?) {
            std::fs::write(&local, want)?;
        }
    } else {
        return Ok(());
    }
    wrapper_written(paths)
}

/// Wrapper `script` as [`runsc_wrapper`] writes it now, around the same `runsc`, if it isn't.
fn rewritten(script: &str) -> Option<String> {
    let runsc = script
        .lines()
        .find_map(|l| l.strip_prefix("exec "))?
        .split(' ')
        .next()?;
    let want = runsc_wrapper(runsc);
    (want != script).then_some(want)
}

/// Intermediate ID where the dev container of env `octet` starts its user namespace: each env
/// gets its own range, and none maps to the machine user that owns podman.
pub fn dev_id_start(octet: u8) -> u32 {
    1 + u32::from(octet) * ID_RANGE
}

/// Podman's machines and whether each runs; `None` when podman couldn't list them.
fn machines(bin: &str) -> Option<Vec<(String, bool)>> {
    let out = Command::new(bin)
        .args(["machine", "ls", "--format", "json"])
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    parse_machines(&out.stdout)
}

fn parse_machines(json: &[u8]) -> Option<Vec<(String, bool)>> {
    let v: Value = serde_json::from_slice(json).ok()?;
    let machines = v
        .as_array()?
        .iter()
        .filter_map(|m| {
            let name = m.get("Name")?.as_str()?.trim_end_matches('*').to_string();
            let running = m.get("Running").and_then(Value::as_bool).unwrap_or(false);
            Some((name, running))
        })
        .collect();
    Some(machines)
}

/// The host's RAM, to size the VM (macOS and Windows; elsewhere no VM is created).
pub fn host_memory_mib() -> Option<u64> {
    let out = if cfg!(target_os = "macos") {
        Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .ok()?
    } else if cfg!(target_os = "windows") {
        Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory",
            ])
            .output()
            .ok()?
    } else {
        return None;
    };
    let bytes: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    Some(bytes / (1024 * 1024))
}

/// What umpio's VM and Apple's image builder get of a host's `mib`: half, 4 to 16 GiB.
pub fn half_memory_mib(mib: u64) -> u64 {
    (mib / 2).clamp(4096, 16_384)
}

pub fn exists(bin: &str) -> bool {
    machines(bin).is_some_and(|all| all.iter().any(|(n, _)| n == name()))
}

pub fn running(bin: &str) -> bool {
    machines(bin).is_some_and(|all| all.iter().any(|(n, r)| n == name() && *r))
}

/// Run `c`, a `podman machine` command: what it prints stays off the terminal, but for its
/// last lines when it fails (`o` and `--verbose` show it as it comes).
fn run(c: Command, what: &str) -> Result<()> {
    if !crate::progress::host(c)?.success() {
        bail!("{what} failed");
    }
    Ok(())
}

/// Create the machine with no host folders mounted.
pub fn create(bin: &str, cpus: u32, memory_mib: u64) -> Result<()> {
    let mut c = Command::new(bin);
    c.args(["machine", "init", NAME, "--volume", ""]).args([
        "--cpus",
        &cpus.to_string(),
        "--memory",
        &memory_mib.to_string(),
    ]);
    crate::progress::step(
        &format!("creating umpio's VM `{NAME}` ({cpus} CPUs, {memory_mib} MiB, no host folders)"),
        || run(c, "podman machine init"),
    )?;
    MADE.store(true, Ordering::Relaxed);
    Ok(())
}

/// Start umpio's machine. Podman runs one machine at a time, so another running one is
/// stopped first: `yes`, or a yes on the terminal, allows that.
pub fn start(bin: &str, yes: bool) -> Result<()> {
    let all = machines(bin);
    if all
        .as_ref()
        .is_some_and(|all| !all.iter().any(|(n, _)| n == name()))
    {
        bail!(
            "umpio's VM `{}` is gone: `umpio setup` creates it again",
            name()
        );
    }
    let all = all.unwrap_or_default();
    if all.iter().any(|(n, r)| n == name() && *r) {
        return Ok(());
    }
    if let Some((other, _)) = all.into_iter().find(|(n, r)| *r && n != name()) {
        let ok = yes
            || crate::prompt::confirm(&format!(
                "umpio's VM is stopped and podman runs one machine at a time. Stop `{other}` and start `{}`?",
                name()
            ));
        if !ok {
            bail!(
                "umpio's VM is stopped while `{other}` runs; `podman machine stop {other}`, then try again"
            );
        }
        let mut c = Command::new(bin);
        c.args(["machine", "stop", &other]);
        crate::progress::step(&format!("stopping `{other}`"), || {
            run(c, "podman machine stop")
        })?;
    }
    let mut c = Command::new(bin);
    c.args(["machine", "start", name()]);
    crate::progress::step("starting umpio's VM", || run(c, "podman machine start"))
}

pub fn stop(bin: &str) -> Result<()> {
    let mut c = Command::new(bin);
    c.args(["machine", "stop", name()]);
    crate::progress::wait("stopping umpio's VM", || run(c, "podman machine stop"))
}

/// Delete the machine with everything in it, and its podman connections.
pub fn remove(bin: &str) -> Result<()> {
    let mut c = Command::new(bin);
    c.args(["machine", "rm", "-f", name()]);
    crate::progress::wait("removing umpio's VM", || run(c, "podman machine rm"))
}

/// The machine's state and size in a line, from `podman machine inspect`.
pub fn info(bin: &str) -> Option<String> {
    let out = Command::new(bin)
        .args(["machine", "inspect", name()])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    describe(&serde_json::from_slice(&out.stdout).ok()?)
}

fn describe(v: &Value) -> Option<String> {
    let m = v.as_array()?.first()?;
    let r = &m["Resources"];
    let n = |v: &Value| v.as_u64().map_or_else(|| "?".into(), |n| n.to_string());
    Some(format!(
        "{}, {} CPUs, {} MiB memory, {} GiB disk, {}",
        m["State"].as_str().unwrap_or("?"),
        n(&r["CPUs"]),
        n(&r["Memory"]),
        n(&r["DiskSize"]),
        if m["Rootful"].as_bool() == Some(true) {
            "rootful"
        } else {
            "rootless"
        }
    ))
}

/// The machine's disk file and the bytes it takes on this machine's disk: a sparse file takes
/// what was written to it and not trimmed since, however little the VM still uses. None where
/// podman's config for the machine doesn't name the file, or off unix (Windows' WSL and
/// Hyper-V disks are no sparse files).
pub fn disk_file(bin: &str) -> Option<(PathBuf, u64)> {
    let out = Command::new(bin)
        .args(["machine", "inspect", name()])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let v: Value = serde_json::from_slice(&out.stdout).ok()?;
    let dir = v.as_array()?.first()?["ConfigDir"]["Path"].as_str()?;
    let config = std::fs::read(Path::new(dir).join(format!("{}.json", name()))).ok()?;
    let path = PathBuf::from(image_path(&serde_json::from_slice(&config).ok()?)?);
    allocated(&path).map(|n| (path, n))
}

/// The disk image in podman's config for a machine (`<config dir>/<name>.json`).
fn image_path(config: &Value) -> Option<&str> {
    config["ImagePath"]["Path"].as_str()
}

#[cfg(unix)]
fn allocated(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| m.blocks() * 512)
}

#[cfg(not(unix))]
fn allocated(_: &Path) -> Option<u64> {
    None
}

/// Tell the VM's disk which blocks its filesystems no longer use, so the disk file on this
/// machine can shrink: without it the file keeps every block ever written to it.
pub fn trim(bin: &str) -> Result<()> {
    ssh(bin, "sudo fstrim -a")
        .map(drop)
        .context("trim umpio's VM disk")
}

/// Run a shell command inside the machine as its user; returns stdout.
pub fn ssh(bin: &str, script: &str) -> Result<String> {
    let out = Command::new(bin)
        .args(["machine", "ssh", name(), script])
        .stdin(Stdio::null())
        .output()
        .context("podman machine ssh")?;
    if !out.status.success() {
        bail!(
            "in umpio's VM: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// What WSL gives every distro unless its `/etc/wsl.conf` says otherwise: the drives
/// (`/mnt/c`), fstab's mounts, Windows programs and the GPU's drivers. Off, each, in umpio's VM.
const WSL_SEALED: [(&str, &[&str]); 3] = [
    ("automount", &["enabled = false", "mountFsTab = false"]),
    ("interop", &["enabled = false", "appendWindowsPath = false"]),
    ("gpu", &["enabled = false"]),
];

/// `current`, an `/etc/wsl.conf`, with [`WSL_SEALED`]'s sections in place of its own.
fn wsl_sealed(current: &str) -> String {
    let mut kept = String::new();
    let mut ours = false;
    for line in current.lines() {
        if let Some(section) = line
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        {
            let section = section.trim().to_ascii_lowercase();
            ours = WSL_SEALED.iter().any(|(s, _)| *s == section);
        }
        if !ours {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    let mut out = kept.trim_end().to_string();
    for (section, keys) in WSL_SEALED {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(&format!("[{section}]"));
        for key in keys {
            out.push('\n');
            out.push_str(key);
        }
    }
    out.push('\n');
    out
}

/// Under WSL, turn off what WSL shares with umpio's VM ([`WSL_SEALED`]), and restart it where
/// that changed anything: WSL reads `/etc/wsl.conf` as the distro starts.
pub fn seal_wsl(bin: &str) -> Result<()> {
    if !cfg!(windows) {
        return Ok(());
    }
    let out = ssh(
        bin,
        "grep -qi microsoft /proc/sys/kernel/osrelease || exit 0; \
         echo wsl; cat /etc/wsl.conf 2>/dev/null || true",
    )
    .context("read umpio's VM's WSL settings")?;
    let Some(current) = out.strip_prefix("wsl\n") else {
        return Ok(());
    };
    let sealed = wsl_sealed(current);
    if sealed == current {
        return Ok(());
    }
    crate::progress::step(
        "turning off WSL's drives, Windows programs and GPU in umpio's VM",
        || {
            ssh(
                bin,
                &format!(
                    "printf %s {} | sudo tee /etc/wsl.conf >/dev/null",
                    crate::text::sh_quote(&sealed)
                ),
            )
            .context("write umpio's VM's WSL settings")?;
            let mut c = Command::new(bin);
            c.args(["machine", "stop", name()]);
            run(c, "podman machine stop")?;
            // WSL ends a distro after its stop returns: a start before that is refused.
            for _ in 0..60 {
                if !running(bin) {
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            let mut c = Command::new(bin);
            c.args(["machine", "start", name()]);
            run(c, "podman machine start")
        },
    )
}

/// Give the machine's user enough subordinate IDs for a range per env, and install gVisor.
pub fn prepare(bin: &str) -> Result<()> {
    let count = ID_RANGE * ID_RANGES;
    ssh(
        bin,
        &format!(
            "set -e; u=$(id -un); want=\"$u:100000:{count}\"; \
             if [ \"$(cat /etc/subuid)\" != \"$want\" ] || [ \"$(cat /etc/subgid)\" != \"$want\" ]; then \
               echo \"$want\" | sudo tee /etc/subuid /etc/subgid >/dev/null; podman system migrate; \
             fi"
        ),
    )
    .context("configure subordinate IDs")?;
    let have = ssh(
        bin,
        &format!("{GVISOR_DIR}/runsc --version 2>/dev/null | head -1"),
    )
    .unwrap_or_default();
    if have.contains(&format!("release-{GVISOR_RELEASE}")) {
        return write_wrapper(bin);
    }
    crate::progress::step(
        &format!("installing gVisor {GVISOR_RELEASE} in umpio's VM"),
        || {
            ssh(
                bin,
                &format!(
                    "set -e; d=$(mktemp -d); cd \"$d\"; \
                     u=https://storage.googleapis.com/gvisor/releases/release/{GVISOR_RELEASE}/$(uname -m); \
                     curl -fsSLO \"$u/gvisor.tar.bz2\"; curl -fsSLO \"$u/gvisor.tar.bz2.sha512\"; \
                     sha512sum -c gvisor.tar.bz2.sha512 >/dev/null; \
                     sudo rm -rf {GVISOR_DIR}; sudo mkdir -p {GVISOR_DIR}; \
                     sudo tar xjf gvisor.tar.bz2 -C {GVISOR_DIR}; cd /; rm -rf \"$d\""
                ),
            )
        },
    )
    .context("install gVisor")?;
    write_wrapper(bin)
}

fn write_wrapper(bin: &str) -> Result<()> {
    let script = runsc_wrapper(&format!("{GVISOR_DIR}/runsc"));
    ssh(
        bin,
        &format!(
            "printf %s {} | sudo tee {} >/dev/null && sudo chmod 755 {}",
            crate::text::sh_quote(&script),
            runsc_path(),
            runsc_path()
        ),
    )
    .context("install the runsc wrapper")?;
    Ok(())
}

/// Host folders mounted into the machine, but luoto 0.7's read-only shares folder.
pub fn host_mounts(bin: &str) -> Result<Vec<String>> {
    let out = ssh(bin, "findmnt -rn -o TARGET,FSTYPE,OPTIONS")?;
    Ok(foreign_mounts(&out))
}

/// The host folders among `findmnt -rn -o TARGET,FSTYPE,OPTIONS` lines, but luoto 0.7's
/// shares folder mounted read-only.
fn foreign_mounts(findmnt: &str) -> Vec<String> {
    findmnt
        .lines()
        .filter_map(|l| {
            let mut f = l.split(' ');
            Some((f.next()?, f.next()?, f.next().unwrap_or("")))
        })
        .filter(|(_, fs, _)| {
            matches!(*fs, "virtiofs" | "9p" | "v9fs" | "drvfs") || fs.starts_with("fuse.sshfs")
        })
        .filter(|(t, _, opts)| !(*t == SHARES_IN_VM && opts.split(',').any(|o| o == "ro")))
        .map(|(t, _, _)| t.to_string())
        .collect()
}

/// The folder luoto 0.7 and older attached to the machine, read-only, for shares' clones: a
/// machine that has it keeps it (podman adds no folder to a machine later, nor removes one),
/// and nothing uses it now. Its tag and where it is inside.
pub const SHARES_TAG: &str = "luoto-shares";
pub const SHARES_IN_VM: &str = "/var/mnt/luoto-shares";

/// The machine's config file, which podman reads at every start.
fn config_file(bin: &str) -> Option<PathBuf> {
    let out = Command::new(bin)
        .args(["machine", "inspect", name()])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let v: Value = serde_json::from_slice(&out.stdout).ok()?;
    let dir = PathBuf::from(v.as_array()?.first()?["ConfigDir"]["Path"].as_str()?);
    let file = format!("{}.json", name());
    std::iter::once(dir.join(&file))
        .chain(
            std::fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path().join(&file)),
        )
        .find(|p| p.is_file())
}

/// Whether the machine's config attaches luoto 0.7's shares folder.
pub fn has_shares(bin: &str) -> bool {
    config_file(bin)
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .is_some_and(|v| shares_entry(&v).is_some())
}

fn shares_entry(config: &Value) -> Option<&Value> {
    config["Mounts"]
        .as_array()?
        .iter()
        .find(|m| m["Tag"] == SHARES_TAG)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_wrapper_an_older_umpio_wrote_gets_todays_flags_around_its_runsc() {
        let old = "#!/bin/sh\nexec /usr/bin/runsc --ignore-cgroups --allow-suid \
                   --overlay2=none \"$@\"\n";
        assert_eq!(
            super::rewritten(old),
            Some(super::runsc_wrapper("/usr/bin/runsc"))
        );
        assert_eq!(super::rewritten(&super::runsc_wrapper("/opt/runsc")), None);
        assert_eq!(super::rewritten("#!/bin/sh\necho mine\n"), None);
    }

    #[test]
    fn a_wrapper_setup_wrote_here_is_rewritten_once_and_the_users_own_runsc_never() {
        use crate::paths::Paths;
        use crate::runtime::{Flavor, Runtime};
        let tmp = tempfile::tempdir().unwrap();
        let paths = |name: &str| Paths {
            config: tmp.path().join(name).join("config"),
            data: tmp.path().join(name).join("data"),
        };
        let local = Runtime {
            bin: "podman".into(),
            flavor: Flavor::Podman,
            connection: None,
            api: None,
        };
        let old = "#!/bin/sh\nexec /usr/bin/runsc --ignore-cgroups --allow-suid \
                   --overlay2=none \"$@\"\n";
        let ours = paths("ours");
        std::fs::create_dir_all(&ours.data).unwrap();
        let wrapper = ours.data.join(shared::identity::RUNSC_WRAPPER);
        std::fs::write(&wrapper, old).unwrap();
        let at = wrapper.to_str().unwrap();
        super::current_wrapper(&ours, &local, at).unwrap();
        assert_eq!(
            std::fs::read_to_string(&wrapper).unwrap(),
            super::runsc_wrapper("/usr/bin/runsc")
        );
        assert_eq!(
            std::fs::read_to_string(super::wrapper_flags(&ours)).unwrap(),
            super::RUNSC_FLAGS
        );
        // Once its flags are recorded, the wrapper isn't read again.
        std::fs::write(&wrapper, old).unwrap();
        super::current_wrapper(&ours, &local, at).unwrap();
        assert_eq!(std::fs::read_to_string(&wrapper).unwrap(), old);

        let theirs = paths("theirs");
        let runsc = tmp.path().join("runsc");
        std::fs::write(&runsc, old).unwrap();
        for at in [runsc.to_str().unwrap(), &super::runsc_path()] {
            super::current_wrapper(&theirs, &local, at).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&runsc).unwrap(), old);
        assert!(!theirs.data.exists());
    }

    #[test]
    fn the_vm_gets_half_the_hosts_memory_from_4_to_16_gib() {
        let gib = |host: u64| super::half_memory_mib(host * 1024) / 1024;
        assert_eq!(gib(6), 4);
        assert_eq!(gib(8), 4);
        assert_eq!(gib(16), 8);
        assert_eq!(gib(24), 12);
        assert_eq!(gib(64), 16);
    }

    #[test]
    fn apple_needs_macos_26() {
        assert_eq!(super::macos_major("26.0"), Some(26));
        assert_eq!(super::macos_major("15.6.1\n"), Some(15));
        assert_eq!(super::macos_major(""), None);
        let status = "FIELD   VALUE\nstatus  running\nclient.version  1.7.1\n";
        assert!(super::apple_service_running(status));
        assert!(!super::apple_service_running("status  stopped\n"));
    }

    /// `launchctl list` while Apple's service waited on a network vmnet refused to create.
    const STUCK_JOBS: &str = "PID\tStatus\tLabel\n\
        79146\t0\tcom.apple.container.container-network-vmnet.default\n\
        -\t0\tcom.apple.container.container-core-images\n\
        79134\t0\tcom.apple.container.apiserver\n\
        687\t0\tcom.apple.containermanagerd\n\
        -\t1\tcom.apple.container.container-network-vmnet.umpio-dev-vault-out\n\
        -\t0\tcom.apple.ContainerMigrationService\n";

    #[test]
    fn a_network_launchd_shows_failing_is_the_one_the_service_waits_on() {
        assert_eq!(
            super::parse_failed_networks(STUCK_JOBS),
            ["umpio-dev-vault-out"]
        );
        // Respawned, or exited cleanly: not failing.
        let running = STUCK_JOBS.replace("-\t1\t", "80510\t1\t");
        assert!(super::parse_failed_networks(&running).is_empty());
        let clean = STUCK_JOBS.replace("-\t1\t", "-\t0\t");
        assert!(super::parse_failed_networks(&clean).is_empty());
        // Killed by a signal.
        let killed = STUCK_JOBS.replace("-\t1\t", "-\t-9\t");
        assert_eq!(
            super::parse_failed_networks(&killed),
            ["umpio-dev-vault-out"]
        );
        assert!(super::parse_failed_networks("").is_empty());
    }

    #[test]
    fn a_restart_unloads_only_the_services_own_jobs() {
        assert_eq!(
            super::parse_apple_jobs(STUCK_JOBS),
            [
                "com.apple.container.container-network-vmnet.default",
                "com.apple.container.container-core-images",
                "com.apple.container.apiserver",
                "com.apple.container.container-network-vmnet.umpio-dev-vault-out",
            ]
        );
    }

    #[test]
    fn a_listing_podman_could_not_give_names_no_machine_gone() {
        let listed = br#"[{"Name": "umpio*", "Running": true}, {"Name": "other"}]"#;
        assert_eq!(
            super::parse_machines(listed).unwrap(),
            [("umpio".to_string(), true), ("other".to_string(), false)]
        );
        assert_eq!(super::parse_machines(b"[]").unwrap(), []);
        assert!(super::parse_machines(b"").is_none());
        assert!(super::parse_machines(b"Error: cannot connect").is_none());
    }

    #[test]
    fn wsl_keeps_podmans_settings_and_gives_umpios_vm_none_of_windows() {
        let podman = "[user]\ndefault=user\n\n[automount]\noptions = \"metadata\"\n\
                      [Interop]\nenabled=true\n[boot]\nsystemd=true\n";
        let sealed = super::wsl_sealed(podman);
        assert_eq!(
            sealed,
            "[user]\ndefault=user\n\n[boot]\nsystemd=true\n\n\
             [automount]\nenabled = false\nmountFsTab = false\n\n\
             [interop]\nenabled = false\nappendWindowsPath = false\n\n\
             [gpu]\nenabled = false\n"
        );
        // Sealed once, it stays as it is: no restart on the next `setup`.
        assert_eq!(super::wsl_sealed(&sealed), sealed);
        assert!(super::wsl_sealed("").starts_with("[automount]\n"));
    }

    #[test]
    fn only_the_read_only_shares_folder_may_be_mounted() {
        let ro = format!("{} virtiofs ro,nosuid,nodev,noexec", super::SHARES_IN_VM);
        let rw = format!("{} virtiofs rw,nosuid", super::SHARES_IN_VM);
        let other = "/Users virtiofs ro";
        assert!(super::foreign_mounts(&format!("/ xfs rw\n{ro}")).is_empty());
        assert_eq!(super::foreign_mounts(&rw), [super::SHARES_IN_VM]);
        assert_eq!(super::foreign_mounts(other), ["/Users"]);
    }

    #[test]
    fn describes_the_machine_in_a_line_without_its_paths() {
        let v = serde_json::json!([{
            "Name": "umpio", "State": "running", "Rootful": false,
            "Resources": {"CPUs": 6, "Memory": 8192, "DiskSize": 100},
            "ConfigDir": {"Path": "/Users/someone/.config/containers/podman/machine"}
        }]);
        assert_eq!(
            super::describe(&v).unwrap(),
            "running, 6 CPUs, 8192 MiB memory, 100 GiB disk, rootless"
        );
        assert!(super::describe(&serde_json::json!([])).is_none());
    }

    #[test]
    fn the_disk_image_comes_from_podmans_machine_config() {
        // `<config dir>/umpio.json` as podman 5 writes it (trimmed).
        let config = serde_json::json!({
            "ConfigPath": {"Path": "/Users/someone/.config/containers/podman/machine/applehv/umpio.json"},
            "Created": "2026-10-01T09:12:40.123456+03:00",
            "ImagePath": {"Path": "/Users/someone/.local/share/containers/podman/machine/applehv/umpio-arm64.raw"},
            "Name": "umpio",
            "Resources": {"CPUs": 6, "DiskSize": 100, "Memory": 8192, "USBs": []},
            "AppleHypervisor": {"Vfkit": {"Endpoint": "http://localhost:51244"}}
        });
        assert_eq!(
            super::image_path(&config),
            Some("/Users/someone/.local/share/containers/podman/machine/applehv/umpio-arm64.raw")
        );
        assert_eq!(
            super::image_path(&serde_json::json!({"Name": "umpio"})),
            None
        );
    }
}
