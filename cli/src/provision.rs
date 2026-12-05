//! Steps in a running dev container (`luoto_shared::provision`). A [`Batch`] of them runs on one
//! `sandbox provision` exec where each would take a round trip into luoto's VM of its own; a
//! step alone runs on its own exec ([`run`]), as the helper would run it, so a module builds its
//! step once for both.

use anyhow::{Result, bail};
use luoto_shared::provision::{Outcome, Step};
use zeroize::Zeroizing;

use crate::env::Ctx;
use crate::names;
use crate::runtime::{provision_args, step_args};

/// A step's place in its batch: what [`Step::after`] names and [`Ran::take`] takes.
pub type Ix = usize;

#[derive(Default)]
pub struct Batch {
    steps: Vec<Step>,
    /// One per step, empty for a step without stdin.
    inputs: Vec<Zeroizing<Vec<u8>>>,
}

impl Batch {
    pub fn add(&mut self, step: Step) -> Ix {
        self.push(step, None)
    }

    /// A step with `input` on its stdin, which may hold secrets: wiped once sent.
    pub fn add_input(&mut self, step: Step, input: Zeroizing<Vec<u8>>) -> Ix {
        self.push(step, Some(input))
    }

    #[cfg(test)]
    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    fn push(&mut self, mut step: Step, input: Option<Zeroizing<Vec<u8>>>) -> Ix {
        step.input = input.as_ref().map(|i| i.len());
        self.steps.push(step);
        self.inputs.push(input.unwrap_or_default());
        self.steps.len() - 1
    }

    /// Run the steps in env `env`'s dev container on one exec. A step the helper said nothing
    /// of (a helper older than this luoto, one cut short) runs on its own exec after it.
    pub fn run(self, ctx: &Ctx, env: &str) -> Ran {
        let n = self.steps.len();
        let mut got: Vec<Option<Outcome>> = vec![None; n];
        if n > 0 {
            let inputs: Vec<&[u8]> = self.inputs.iter().map(|i| i.as_slice()).collect();
            if let Ok(wire) = luoto_shared::provision::encode(&self.steps, &inputs)
                && let Ok(ended) = ctx.rt.call(provision_args(&names::dev(env)), Some(&wire))
            {
                for line in ended.stdout.lines() {
                    if let Ok(o) = serde_json::from_str::<Outcome>(line)
                        && o.step < n
                    {
                        let i = o.step;
                        got[i] = Some(o);
                    }
                }
            }
        }
        for i in 0..n {
            if got[i].is_some() {
                continue;
            }
            let step = &self.steps[i];
            let due = step
                .after
                .iter()
                .all(|&a| got.get(a).and_then(Option::as_ref).is_some_and(Outcome::ok));
            got[i] = Some(if due {
                let input = step.input.map(|_| self.inputs[i].as_slice());
                Outcome {
                    step: i,
                    ..run(ctx, env, step, input)
                }
            } else {
                Outcome::skipped(i)
            });
        }
        Ran {
            steps: self.steps,
            outcomes: got,
        }
    }
}

/// How a batch's steps ended.
pub struct Ran {
    steps: Vec<Step>,
    outcomes: Vec<Option<Outcome>>,
}

impl Ran {
    /// How step `ix` ended; each is taken once.
    pub fn take(&mut self, ix: Ix) -> Outcome {
        self.outcomes
            .get_mut(ix)
            .and_then(Option::take)
            .unwrap_or_else(|| Outcome::skipped(ix))
    }

    /// Steps `ixs`, read ahead of the code that needs them.
    pub fn ahead(&mut self, ixs: &[Ix]) -> Ahead {
        Ahead(
            ixs.iter()
                .filter_map(|&i| {
                    Some((
                        self.steps.get(i)?.clone(),
                        self.outcomes.get_mut(i)?.take()?,
                    ))
                })
                .collect(),
        )
    }
}

/// Reads a batch ran ahead of the code that needs them, each taken by the very step that code
/// builds; a step not here runs on its own exec. A write in the env that makes them stale
/// clears them.
#[derive(Default)]
pub struct Ahead(Vec<(Step, Outcome)>);

impl Ahead {
    /// How `step` ended in the batch, if it ran there and is still current.
    pub fn take(&mut self, step: &Step) -> Option<Outcome> {
        let at = self.0.iter().position(|(s, _)| s == step)?;
        Some(self.0.remove(at).1)
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// [`Ahead::take`], else `step` on its own exec.
    pub fn run(&mut self, ctx: &Ctx, env: &str, step: &Step) -> Outcome {
        self.take(step).unwrap_or_else(|| run(ctx, env, step, None))
    }
}

/// `step` on an exec of its own in env `env`'s dev container, `input` on its stdin.
pub fn run(ctx: &Ctx, env: &str, step: &Step, input: Option<&[u8]>) -> Outcome {
    let step = Step {
        input: input.map(<[u8]>::len),
        ..step.clone()
    };
    ctx.rt
        .call(step_args(&names::dev(env), &step), input)
        .unwrap_or_else(|e| Outcome {
            ran: true,
            stderr: format!("{e:#}"),
            ..Default::default()
        })
}

/// What a step printed when it succeeded, else why not: its stderr, or how it ended.
pub fn output(o: Outcome) -> Result<String> {
    if o.ok() {
        return Ok(o.stdout);
    }
    let why = o.stderr.trim();
    match (o.ran, o.code) {
        (false, _) => bail!("not run, as a step before it failed"),
        _ if !why.is_empty() => bail!("{why}"),
        (_, Some(code)) => bail!("exited with {code}"),
        (_, None) => bail!("ended by a signal"),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn ctx(dir: &std::path::Path, reply: &str) -> Ctx {
        Ctx {
            paths: crate::paths::Paths {
                config: dir.join("config"),
                data: dir.join("data"),
            },
            global: crate::config::GlobalConfig::default(),
            rt: crate::runtime::recording(dir, reply),
        }
    }

    fn line(o: &Outcome) -> String {
        format!("{}\n", serde_json::to_string(o).unwrap())
    }

    #[test]
    fn a_batch_is_one_exec_with_its_inputs_on_stdin_and_hands_back_each_outcome() {
        let dir = tempfile::tempdir().unwrap();
        let ok = |step, stdout: &str| Outcome {
            step,
            ran: true,
            code: Some(0),
            stdout: stdout.into(),
            ..Default::default()
        };
        let reply = line(&ok(0, "")) + &line(&ok(1, "dev\n"));
        let ctx = ctx(dir.path(), &reply);
        let mut b = Batch::default();
        let env = b.add_input(
            Step::root(["tar", "-x"]).stdin(),
            Zeroizing::new(b"s3cr3t".to_vec()),
        );
        let user = b.add(Step::root(["cat", "/run/luoto/user"]).after(env));
        let mut ran = b.run(&ctx, "web");

        assert_eq!(output(ran.take(user)).unwrap(), "dev\n");
        assert!(ran.take(env).ok());
        let argv = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        assert_eq!(
            argv.lines().collect::<Vec<_>>(),
            [
                "exec",
                "-i",
                "-u",
                "0",
                &names::dev("web"),
                luoto_shared::SANDBOX,
                "provision"
            ]
        );
        assert!(!argv.contains("s3cr3t"));
        let stdin = std::fs::read(dir.path().join("stdin.log")).unwrap();
        let (steps, inputs) = luoto_shared::provision::decode(stdin.as_slice()).unwrap();
        assert_eq!(steps[0].input, Some(6));
        assert_eq!(steps[1].after, [0]);
        assert_eq!(inputs[0].as_slice(), b"s3cr3t");
    }

    #[test]
    fn what_the_helper_says_nothing_of_runs_on_its_own_unless_what_it_runs_after_failed() {
        let dir = tempfile::tempdir().unwrap();
        // A helper without `provision` prints nothing; then each step is an exec of its own,
        // whose stub prints nothing and exits 0.
        let ctx = ctx(dir.path(), "");
        let mut b = Batch::default();
        let first = b.add_input(
            Step::user("1000", ["tar", "-x", "-C", "/home/dev"]).stdin(),
            Zeroizing::new(b"home".to_vec()),
        );
        b.add(Step::user("1000", ["true"]).cwd("/workspace").after(first));
        let mut ran = b.run(&ctx, "web");
        assert!(ran.take(first).ok() && ran.take(1).ok());
        let argv = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        let calls: Vec<&str> = argv.split(&format!("{}\n", "exec")).skip(1).collect();
        assert_eq!(calls.len(), 3, "{argv}");
        assert!(calls[0].ends_with("provision\n"), "{argv}");
        assert!(calls[1].starts_with("-i\n-u\n1000\n"), "{argv}");
        assert!(calls[2].starts_with("-u\n1000\n-w\n/workspace\n"), "{argv}");
        let stdin = std::fs::read_to_string(dir.path().join("stdin.log")).unwrap();
        assert!(
            stdin.ends_with("homehome"),
            "the request, then the step's own: {stdin}"
        );
    }

    #[test]
    fn a_read_ahead_is_taken_once_by_the_same_step_and_cleared_by_a_write() {
        let step = Step::user("1000", ["mise", "ls"]).cwd("/workspace");
        let o = Outcome {
            ran: true,
            code: Some(0),
            stdout: "{}".into(),
            ..Default::default()
        };
        let mut ahead = Ahead(vec![(step.clone(), o.clone())]);
        assert_eq!(ahead.take(&step.clone().cwd("/workspace/web")), None);
        assert_eq!(ahead.take(&step), Some(o.clone()));
        assert_eq!(ahead.take(&step), None);
        let mut ahead = Ahead(vec![(step.clone(), o)]);
        ahead.clear();
        assert_eq!(ahead.take(&step), None);
    }

    #[test]
    fn a_failed_step_says_why_in_its_own_words() {
        let failed = |code, stderr: &str| Outcome {
            ran: true,
            code,
            stderr: stderr.into(),
            ..Default::default()
        };
        let why = |o| output(o).unwrap_err().to_string();
        assert_eq!(why(failed(Some(1), "tar: denied\n")), "tar: denied");
        assert_eq!(why(failed(Some(3), "")), "exited with 3");
        assert_eq!(why(failed(None, "")), "ended by a signal");
        assert!(why(Outcome::skipped(0)).contains("not run"));
    }
}
