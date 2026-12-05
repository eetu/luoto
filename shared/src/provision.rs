//! `sandbox provision`: the steps `luoto up` takes in a running dev container (its runtime env,
//! the user's files, probes), run by one `exec` rather than one each. luoto writes the steps and
//! their stdin to the helper's stdin ([`encode`]); the helper runs them in order, each as its
//! identity ([`As`]), and prints one [`Outcome`] line per step as it ends.

use std::io::Read;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Who a step runs as.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum As {
    /// Root, as `sandbox root` runs it: root's own environment, in `/`.
    Root,
    /// A user of the container (a name or uid; never root), as `exec -u` runs it: the
    /// container's environment with the user's HOME, its groups, and the container's folder
    /// unless the step names one.
    User(String),
}

/// One command to run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub user: As,
    pub argv: Vec<String>,
    /// The folder a user's step runs in (root's runs in `/`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// `NAME=value` added to its environment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    /// How many bytes of the request's input are its stdin; none, it has no stdin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<usize>,
    /// Earlier steps, by index, that must have succeeded for this one to run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after: Vec<usize>,
}

impl Step {
    fn new<S: AsRef<str>>(user: As, argv: impl IntoIterator<Item = S>) -> Self {
        Step {
            user,
            argv: argv.into_iter().map(|a| a.as_ref().to_string()).collect(),
            cwd: None,
            env: Vec::new(),
            input: None,
            after: Vec::new(),
        }
    }

    pub fn root<S: AsRef<str>>(argv: impl IntoIterator<Item = S>) -> Self {
        Self::new(As::Root, argv)
    }

    pub fn user<S: AsRef<str>>(user: &str, argv: impl IntoIterator<Item = S>) -> Self {
        Self::new(As::User(user.to_string()), argv)
    }

    pub fn cwd(mut self, dir: &str) -> Self {
        self.cwd = Some(dir.to_string());
        self
    }

    pub fn env(mut self, var: &str) -> Self {
        self.env.push(var.to_string());
        self
    }

    /// It reads stdin, whose bytes go with it to a batch (or on its own exec).
    pub fn stdin(mut self) -> Self {
        self.input.get_or_insert(0);
        self
    }

    /// It runs only once step `index` has succeeded.
    pub fn after(mut self, index: usize) -> Self {
        self.after.push(index);
        self
    }
}

/// `script` in `sh -c`.
pub fn sh(script: &str) -> Vec<String> {
    vec!["sh".into(), "-c".into(), script.into()]
}

/// `script` in `sh -c`, `args` its `$1`, `$2`, … (`$0` is `sh`): values never pasted into the
/// script.
pub fn sh_with<S: AsRef<str>>(script: &str, args: impl IntoIterator<Item = S>) -> Vec<String> {
    let mut argv = sh(script);
    argv.push("sh".into());
    argv.extend(args.into_iter().map(|a| a.as_ref().to_string()));
    argv
}

/// `script` in a login `sh` (`sh -lc`: the login PATH, with mise shims and ~/.local/bin).
pub fn login_sh(script: &str) -> Vec<String> {
    vec!["sh".into(), "-lc".into(), script.into()]
}

#[derive(Debug, Serialize, Deserialize)]
struct Request {
    steps: Vec<Step>,
}

/// How a step ended, as the helper prints it: one JSON line.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    /// Its index in the request.
    pub step: usize,
    /// False when a step it runs after didn't succeed.
    pub ran: bool,
    /// Its exit code; none when a signal ended it.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Outcome {
    pub fn ok(&self) -> bool {
        self.ran && self.code == Some(0)
    }

    /// Step `step`, not run.
    pub fn skipped(step: usize) -> Self {
        Outcome {
            step,
            ..Default::default()
        }
    }
}

/// The most a request's JSON may take.
pub const MAX_REQUEST: usize = 1 << 20;
/// The most its steps' inputs may take in all.
pub const MAX_INPUT: usize = 256 << 20;

/// What the helper reads: the length of the request's JSON on a line, the JSON, then the input
/// of each step that has one, in order. `inputs` holds one per step (empty for a step without).
/// In one buffer of exactly its size, wiped on drop: an input may hold secrets (env.sh).
pub fn encode(steps: &[Step], inputs: &[&[u8]]) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let sized = steps.len() == inputs.len()
        && steps
            .iter()
            .zip(inputs)
            .all(|(s, i)| s.input.unwrap_or(0) == i.len());
    if !sized {
        return Err(invalid("each step's input must be its stated length"));
    }
    let head = serde_json::to_vec(&Request {
        steps: steps.to_vec(),
    })?;
    let len = format!("{}\n", head.len());
    let total = len.len() + head.len() + inputs.iter().map(|i| i.len()).sum::<usize>();
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    out.extend_from_slice(len.as_bytes());
    out.extend_from_slice(&head);
    for i in inputs {
        out.extend_from_slice(i);
    }
    Ok(out)
}

/// A step's input, wiped on drop.
pub type Input = Zeroizing<Vec<u8>>;

/// The steps and their inputs, read as [`encode`] writes them. Each input is read into a buffer
/// of exactly its length, wiped on drop, so no copy of it is left in freed memory.
pub fn decode(mut r: impl Read) -> std::io::Result<(Vec<Step>, Vec<Input>)> {
    let len = read_length(&mut r)?;
    if len > MAX_REQUEST {
        return Err(invalid("request too long"));
    }
    let mut head = vec![0u8; len];
    r.read_exact(&mut head)?;
    let req: Request = serde_json::from_slice(&head)?;
    let mut total = 0usize;
    for (i, s) in req.steps.iter().enumerate() {
        if s.after.iter().any(|&a| a >= i) {
            return Err(invalid("a step runs only after earlier ones"));
        }
        total = total.saturating_add(s.input.unwrap_or(0));
    }
    if total > MAX_INPUT {
        return Err(invalid("input too long"));
    }
    let mut inputs = Vec::with_capacity(req.steps.len());
    for s in &req.steps {
        let mut b = Zeroizing::new(vec![0u8; s.input.unwrap_or(0)]);
        r.read_exact(&mut b)?;
        inputs.push(b);
    }
    Ok((req.steps, inputs))
}

/// A decimal length and its newline, read a byte at a time: nothing after it is read.
fn read_length(r: &mut impl Read) -> std::io::Result<usize> {
    let mut digits = String::new();
    let mut b = [0u8; 1];
    loop {
        r.read_exact(&mut b)?;
        match b[0] {
            b'\n' if !digits.is_empty() => break,
            d @ b'0'..=b'9' if digits.len() < 20 => digits.push(d as char),
            _ => return Err(invalid("no request length")),
        }
    }
    digits.parse().map_err(|_| invalid("no request length"))
}

fn invalid(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_and_their_inputs_come_back_as_sent() {
        let steps = vec![
            Step::root(["tar", "-x", "-f", "-"]).stdin(),
            Step::user("1000", sh_with("echo \"$1\"", ["x"]))
                .cwd("/workspace")
                .env("HOME=/home/dev")
                .after(0),
            Step::user("dev", login_sh("command -v claude")).stdin(),
        ];
        let mut sized = steps.clone();
        sized[0].input = Some(6);
        sized[2].input = Some(0);
        let inputs: [&[u8]; 3] = [b"secret", b"", b""];
        let wire = encode(&sized, &inputs).unwrap();
        assert_eq!(wire.capacity(), wire.len(), "sized exactly");
        let (got, got_inputs) = decode(wire.as_slice()).unwrap();
        assert_eq!(got, sized);
        let got_inputs: Vec<&[u8]> = got_inputs.iter().map(|b| b.as_slice()).collect();
        assert_eq!(got_inputs, inputs);
        assert_eq!(got[1].argv, ["sh", "-c", "echo \"$1\"", "sh", "x"]);
    }

    #[test]
    fn an_input_not_its_stated_length_is_refused_both_ways() {
        let step = Step::root(["cat"]).stdin();
        assert!(encode(std::slice::from_ref(&step), &[b"x"]).is_err());
        let mut sized = step;
        sized.input = Some(4);
        let wire = encode(&[sized], &[b"abcd"]).unwrap();
        // Cut short: the helper runs nothing.
        assert!(decode(&wire[..wire.len() - 1]).is_err());
    }

    #[test]
    fn a_request_without_its_length_or_out_of_order_is_refused() {
        for bad in [&b"{}\n"[..], b"\n{}", b"99999999999999999999999\n", b"2"] {
            assert!(decode(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        let head = br#"{"steps":[{"user":"root","argv":["true"],"after":[0]}]}"#;
        let wire = [format!("{}\n", head.len()).as_bytes(), head].concat();
        assert!(decode(wire.as_slice()).is_err(), "a step after itself");
        let wire = format!("{}\n", MAX_REQUEST + 1);
        assert!(decode(wire.as_bytes()).is_err());
    }

    #[test]
    fn an_outcome_is_one_line_and_ok_only_when_it_ran_and_exited_zero() {
        let o = Outcome {
            step: 2,
            ran: true,
            code: Some(0),
            stdout: "a\nb\n".into(),
            stderr: String::new(),
        };
        let line = serde_json::to_string(&o).unwrap();
        assert!(!line.contains('\n'));
        assert_eq!(serde_json::from_str::<Outcome>(&line).unwrap(), o);
        assert!(o.ok());
        assert!(!Outcome::skipped(1).ok());
        assert!(
            !Outcome {
                code: None,
                ..o.clone()
            }
            .ok()
        );
        assert!(!Outcome { code: Some(3), ..o }.ok());
    }
}
