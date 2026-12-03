//! A terminal session of `luoto ui`, as frames: a kind (one byte), a length (u32, big-endian)
//! and the payload, both ways over an `exec`'s stdin and stdout (`sandbox pty attach`) and
//! between that and the session's holder in the env (`sandbox pty start`), which keeps the
//! shell, its pty and its screen past any one viewer.
//!
//! A viewer opens with [`Frame::Hello`]; the holder answers with [`Frame::Reset`] and the
//! screen as it is, then the output as it comes. It sends output only while less than
//! [`WINDOW`] waits to be acknowledged, so a slow browser holds up neither the shell nor a
//! write to this machine: past that the holder keeps the screen and sends it again once all is
//! acknowledged. An attach ends after [`HANGUP_AFTER`] without a frame from the host, whatever
//! the runtime does with an `exec` whose client is gone; the session lives on.

use std::time::Duration;

/// What a viewer and a holder must agree on: a holder started by another helper refuses.
pub const PROTOCOL: u16 = 1;
/// Output sent and not yet acknowledged that the holder lets out before it waits.
pub const WINDOW: u32 = 512 * 1024;
/// The largest input frame.
pub const MAX_INPUT: usize = 64 * 1024;
/// The largest output frame.
pub const MAX_OUTPUT: usize = 64 * 1024;
/// How often the host pings while nothing else is sent.
pub const PING_EVERY: Duration = Duration::from_secs(5);
/// Silence after which an attach ends.
pub const HANGUP_AFTER: Duration = Duration::from_secs(30);
/// A terminal's columns and rows lie within this.
pub const SIZES: std::ops::RangeInclusive<u16> = 1..=1000;

const INPUT: u8 = 0;
const RESIZE: u8 = 1;
const ACK: u8 = 2;
const PING: u8 = 3;
const HELLO: u8 = 4;
const CLOSE: u8 = 5;
const STATUS: u8 = 6;
const OUTPUT: u8 = 0x10;
const RESET: u8 = 0x11;
const EXIT: u8 = 0x12;
const DETACHED: u8 = 0x13;
const STATE: u8 = 0x14;
const HEADER: usize = 5;

/// Why the holder let a viewer go while the session lives on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detached {
    /// Another viewer attached.
    Elsewhere,
    /// The holder runs another helper's protocol: close the session to open another.
    Version,
}

/// A session as `sandbox pty list` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    /// A process runs in the shell's session besides the shell (an agent, a build).
    pub busy: bool,
    pub viewed: bool,
    /// The shell's exit status, once it has exited.
    pub exited: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// A viewer's first frame: its protocol and the terminal's size.
    Hello {
        protocol: u16,
        cols: u16,
        rows: u16,
    },
    /// Keystrokes and pastes, at most [`MAX_INPUT`] bytes.
    Input(Vec<u8>),
    /// The terminal's size, each within [`SIZES`].
    Resize {
        cols: u16,
        rows: u16,
    },
    /// This many more bytes of output reached the terminal.
    Ack(u32),
    /// The host is still there.
    Ping,
    /// End the session: hang up its shell.
    Close,
    /// Ask how the session is ([`Frame::State`]).
    Status,
    /// What the terminal printed, at most [`MAX_OUTPUT`] bytes.
    Output(Vec<u8>),
    /// Clear the terminal: the screen as it is follows, as output.
    Reset,
    /// The shell exited with this status.
    Exit(i32),
    Detached(Detached),
    State(State),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PtyError {
    #[error("unknown frame kind {0}")]
    Kind(u8),
    #[error("a frame of kind {kind} can't be {len} bytes")]
    Length { kind: u8, len: usize },
    #[error("a terminal of {cols}x{rows}")]
    Size { cols: u16, rows: u16 },
    #[error("a frame of kind {0} with a value out of range")]
    Value(u8),
}

fn size_bytes(cols: u16, rows: u16) -> Vec<u8> {
    let mut p = cols.to_be_bytes().to_vec();
    p.extend_from_slice(&rows.to_be_bytes());
    p
}

impl Frame {
    /// The frame as it goes on the wire. Input or output longer than its limit is the caller's
    /// to split ([`Frame::inputs`], [`Frame::outputs`]).
    pub fn encode(&self) -> Vec<u8> {
        let (kind, payload): (u8, Vec<u8>) = match self {
            Frame::Hello {
                protocol,
                cols,
                rows,
            } => {
                let mut p = protocol.to_be_bytes().to_vec();
                p.extend(size_bytes(*cols, *rows));
                (HELLO, p)
            }
            Frame::Input(b) => (INPUT, b.clone()),
            Frame::Resize { cols, rows } => (RESIZE, size_bytes(*cols, *rows)),
            Frame::Ack(n) => (ACK, n.to_be_bytes().to_vec()),
            Frame::Ping => (PING, Vec::new()),
            Frame::Close => (CLOSE, Vec::new()),
            Frame::Status => (STATUS, Vec::new()),
            Frame::Output(b) => (OUTPUT, b.clone()),
            Frame::Reset => (RESET, Vec::new()),
            Frame::Exit(code) => (EXIT, code.to_be_bytes().to_vec()),
            Frame::Detached(why) => (
                DETACHED,
                vec![match why {
                    Detached::Elsewhere => 0,
                    Detached::Version => 1,
                }],
            ),
            Frame::State(s) => {
                let flags =
                    u8::from(s.busy) | u8::from(s.viewed) << 1 | u8::from(s.exited.is_some()) << 2;
                let mut p = vec![flags];
                p.extend(s.exited.unwrap_or(0).to_be_bytes());
                (STATE, p)
            }
        };
        let mut out = Vec::with_capacity(HEADER + payload.len());
        out.push(kind);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&payload);
        out
    }

    /// `bytes` as input frames of at most [`MAX_INPUT`] each.
    pub fn inputs(bytes: &[u8]) -> impl Iterator<Item = Frame> + '_ {
        bytes.chunks(MAX_INPUT).map(|c| Frame::Input(c.to_vec()))
    }

    /// `bytes` as output frames of at most [`MAX_OUTPUT`] each.
    pub fn outputs(bytes: &[u8]) -> impl Iterator<Item = Frame> + '_ {
        bytes.chunks(MAX_OUTPUT).map(|c| Frame::Output(c.to_vec()))
    }
}

/// Frames back out of a byte stream, whatever the chunks it arrives in. An error means the
/// stream is out of step: the connection ends.
#[derive(Debug, Default)]
pub struct Decoder {
    buf: Vec<u8>,
}

impl Decoder {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// The next whole frame, if one has arrived.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, PtyError> {
        if self.buf.len() < HEADER {
            return Ok(None);
        }
        let kind = self.buf[0];
        let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
        let fits = match kind {
            INPUT => (1..=MAX_INPUT).contains(&len),
            OUTPUT => (1..=MAX_OUTPUT).contains(&len),
            RESIZE | ACK | EXIT => len == 4,
            HELLO => len == 6,
            STATE => len == 5,
            DETACHED => len == 1,
            PING | CLOSE | STATUS | RESET => len == 0,
            k => return Err(PtyError::Kind(k)),
        };
        if !fits {
            return Err(PtyError::Length { kind, len });
        }
        if self.buf.len() < HEADER + len {
            return Ok(None);
        }
        let p: Vec<u8> = self.buf.drain(..HEADER + len).skip(HEADER).collect();
        let word = |at: usize| u16::from_be_bytes([p[at], p[at + 1]]);
        let long = |at: usize| [p[at], p[at + 1], p[at + 2], p[at + 3]];
        let size = |cols: u16, rows: u16| {
            if SIZES.contains(&cols) && SIZES.contains(&rows) {
                Ok((cols, rows))
            } else {
                Err(PtyError::Size { cols, rows })
            }
        };
        Ok(Some(match kind {
            HELLO => {
                let (cols, rows) = size(word(2), word(4))?;
                Frame::Hello {
                    protocol: word(0),
                    cols,
                    rows,
                }
            }
            INPUT => Frame::Input(p),
            RESIZE => {
                let (cols, rows) = size(word(0), word(2))?;
                Frame::Resize { cols, rows }
            }
            ACK => Frame::Ack(u32::from_be_bytes(long(0))),
            PING => Frame::Ping,
            CLOSE => Frame::Close,
            STATUS => Frame::Status,
            OUTPUT => Frame::Output(p),
            RESET => Frame::Reset,
            EXIT => Frame::Exit(i32::from_be_bytes(long(0))),
            DETACHED => Frame::Detached(match p[0] {
                0 => Detached::Elsewhere,
                1 => Detached::Version,
                _ => return Err(PtyError::Value(kind)),
            }),
            _ => {
                if p[0] > 0b111 {
                    return Err(PtyError::Value(kind));
                }
                Frame::State(State {
                    busy: p[0] & 1 != 0,
                    viewed: p[0] & 2 != 0,
                    exited: (p[0] & 4 != 0).then(|| i32::from_be_bytes(long(1))),
                })
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(d: &mut Decoder) -> Vec<Frame> {
        std::iter::from_fn(|| d.next_frame().unwrap()).collect()
    }

    #[test]
    fn frames_come_back_whatever_the_chunks() {
        let sent = [
            Frame::Hello {
                protocol: PROTOCOL,
                cols: 80,
                rows: 24,
            },
            Frame::Input(b"ls -la\r".to_vec()),
            Frame::Resize {
                cols: 120,
                rows: 40,
            },
            Frame::Ack(4096),
            Frame::Ping,
            Frame::Close,
            Frame::Status,
            Frame::Reset,
            Frame::Output(b"\x1b[31mred".to_vec()),
            Frame::Exit(-1),
            Frame::Detached(Detached::Elsewhere),
            Frame::Detached(Detached::Version),
            Frame::State(State {
                busy: true,
                viewed: false,
                exited: Some(129),
            }),
            Frame::State(State {
                busy: false,
                viewed: true,
                exited: None,
            }),
        ];
        let wire: Vec<u8> = sent.iter().flat_map(Frame::encode).collect();
        for chunk in [1, 2, 5, 7, wire.len()] {
            let mut d = Decoder::default();
            let mut got = Vec::new();
            for c in wire.chunks(chunk) {
                d.push(c);
                got.extend(all(&mut d));
            }
            assert_eq!(got, sent, "chunks of {chunk}");
        }
    }

    #[test]
    fn a_paste_or_a_screen_goes_in_frames_of_at_most_the_limit() {
        let paste = vec![b'x'; MAX_INPUT * 2 + 3];
        let frames: Vec<Frame> = Frame::inputs(&paste).collect();
        assert_eq!(frames.len(), 3);
        let screen = vec![b'y'; MAX_OUTPUT + 1];
        let outputs: Vec<Frame> = Frame::outputs(&screen).collect();
        assert_eq!(outputs.len(), 2);
        let mut d = Decoder::default();
        for f in frames.iter().chain(&outputs) {
            d.push(&f.encode());
        }
        assert_eq!(all(&mut d), [frames, outputs].concat());
    }

    #[test]
    fn a_stream_out_of_step_is_refused() {
        let refused = |wire: &[u8]| {
            let mut d = Decoder::default();
            d.push(wire);
            d.next_frame().is_err()
        };
        assert!(refused(&[9, 0, 0, 0, 0]));
        assert!(refused(&[0, 0, 0, 0, 0]), "empty input");
        assert!(refused(&[0, 0, 1, 0, 1]), "input past the limit");
        assert!(refused(&[0x10, 0, 1, 0, 1]), "output past the limit");
        assert!(refused(&[1, 0, 0, 0, 3, 0, 0, 0]), "short resize");
        assert!(refused(&[3, 0, 0, 0, 1, 0]), "ping with a payload");
        assert!(refused(&[0x13, 0, 0, 0, 1, 7]), "an unknown reason");
        assert!(
            refused(&[0x14, 0, 0, 0, 5, 8, 0, 0, 0, 0]),
            "an unknown flag"
        );
        assert!(refused(&Frame::Resize { cols: 0, rows: 24 }.encode()));
        assert!(refused(
            &Frame::Hello {
                protocol: PROTOCOL,
                cols: 80,
                rows: 1001
            }
            .encode()
        ));
    }
}
