//! What a test's thread read of an env and compiled from it: its file, its accepted
//! luoto.toml, its state and its config compiled, each counted as it happens. The handle
//! (`env::Env`) reads each once; tests hold it to that. Nothing is counted outside tests.

/// How often each was read (or compiled) on this thread since the last [`take`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reads {
    /// The env's file (`EnvConfig::load`, `EnvFile::load`).
    pub file: usize,
    /// Its accepted luoto.toml (`project::accepted`).
    pub accepted: usize,
    /// Its state (`EnvState::load`).
    pub state: usize,
    /// Its config compiled (`compile::compile`).
    pub compile: usize,
}

#[cfg(test)]
thread_local! {
    static READS: std::cell::Cell<Reads> = const {
        std::cell::Cell::new(Reads { file: 0, accepted: 0, state: 0, compile: 0 })
    };
}

/// One more of what `f` adds to.
#[inline]
pub fn add(f: impl FnOnce(&mut Reads)) {
    #[cfg(test)]
    READS.with(|r| {
        let mut now = r.get();
        f(&mut now);
        r.set(now);
    });
    #[cfg(not(test))]
    let _ = f;
}

/// What this thread read since the last look, and nothing after.
#[cfg(test)]
pub fn take() -> Reads {
    READS.with(|r| r.take())
}
