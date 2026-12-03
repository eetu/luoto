//! What `luoto ui`'s terminal sends `sandbox pty` over its `exec`'s stdin, framed: a kind
//! (one byte), a length (u32, big-endian) and the payload. Its stdout is the terminal's output,
//! unframed. The env reads its terminal's output only while less than [`WINDOW`] of it waits
//! to be acknowledged, so a slow browser holds up the shell in the env, never a write to this
//! machine; and it hangs up after [`HANGUP_AFTER`] without a frame, whatever the runtime does
//! with an `exec` whose client is gone.

use std::time::Duration;

/// Output sent and not yet acknowledged that `sandbox pty` lets out before it waits.
pub const WINDOW: u32 = 512 * 1024;
/// The largest input frame.
pub const MAX_INPUT: usize = 64 * 1024;
/// How often the host pings while nothing else is sent.
pub const PING_EVERY: Duration = Duration::from_secs(5);
/// Silence after which `sandbox pty` hangs up.
pub const HANGUP_AFTER: Duration = Duration::from_secs(30);
/// A terminal's columns and rows lie within this.
pub const SIZES: std::ops::RangeInclusive<u16> = 1..=1000;

const INPUT: u8 = 0;
const RESIZE: u8 = 1;
const ACK: u8 = 2;
const PING: u8 = 3;
const HEADER: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// Keystrokes and pastes, at most [`MAX_INPUT`] bytes.
    Input(Vec<u8>),
    /// The terminal's size, each within [`SIZES`].
    Resize { cols: u16, rows: u16 },
    /// This many more bytes of output reached the terminal.
    Ack(u32),
    /// The host is still there.
    Ping,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PtyError {
    #[error("unknown frame kind {0}")]
    Kind(u8),
    #[error("a frame of kind {kind} can't be {len} bytes")]
    Length { kind: u8, len: usize },
    #[error("a terminal of {cols}x{rows}")]
    Size { cols: u16, rows: u16 },
}

impl Frame {
    /// The frame as it goes on the wire. Input longer than [`MAX_INPUT`] is the caller's to
    /// split ([`Frame::inputs`]).
    pub fn encode(&self) -> Vec<u8> {
        let (kind, payload): (u8, Vec<u8>) = match self {
            Frame::Input(b) => (INPUT, b.clone()),
            Frame::Resize { cols, rows } => {
                let mut p = cols.to_be_bytes().to_vec();
                p.extend_from_slice(&rows.to_be_bytes());
                (RESIZE, p)
            }
            Frame::Ack(n) => (ACK, n.to_be_bytes().to_vec()),
            Frame::Ping => (PING, Vec::new()),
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
}

/// Frames back out of a byte stream, whatever the chunks it arrives in. An error means the
/// stream is out of step: the session ends.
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
            RESIZE => len == 4,
            ACK => len == 4,
            PING => len == 0,
            k => return Err(PtyError::Kind(k)),
        };
        if !fits {
            return Err(PtyError::Length { kind, len });
        }
        if self.buf.len() < HEADER + len {
            return Ok(None);
        }
        let payload: Vec<u8> = self.buf.drain(..HEADER + len).skip(HEADER).collect();
        let word = |at: usize| u16::from_be_bytes([payload[at], payload[at + 1]]);
        Ok(Some(match kind {
            INPUT => Frame::Input(payload),
            RESIZE => {
                let (cols, rows) = (word(0), word(2));
                if !SIZES.contains(&cols) || !SIZES.contains(&rows) {
                    return Err(PtyError::Size { cols, rows });
                }
                Frame::Resize { cols, rows }
            }
            ACK => Frame::Ack(u32::from_be_bytes([
                payload[0], payload[1], payload[2], payload[3],
            ])),
            _ => Frame::Ping,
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
            Frame::Input(b"ls -la\r".to_vec()),
            Frame::Resize {
                cols: 120,
                rows: 40,
            },
            Frame::Ack(4096),
            Frame::Ping,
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
    fn a_paste_goes_in_frames_of_at_most_the_limit() {
        let paste = vec![b'x'; MAX_INPUT * 2 + 3];
        let frames: Vec<Frame> = Frame::inputs(&paste).collect();
        assert_eq!(frames.len(), 3);
        let mut d = Decoder::default();
        for f in &frames {
            d.push(&f.encode());
        }
        assert_eq!(all(&mut d), frames);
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
        assert!(refused(&[1, 0, 0, 0, 3, 0, 0, 0]), "short resize");
        assert!(refused(&[3, 0, 0, 0, 1, 0]), "ping with a payload");
        assert!(refused(&Frame::Resize { cols: 0, rows: 24 }.encode()));
        assert!(refused(
            &Frame::Resize {
                cols: 80,
                rows: 1001
            }
            .encode()
        ));
    }
}
