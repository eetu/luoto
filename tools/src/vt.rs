//! libghostty-vt, the terminal emulator a `umpio ui` terminal session keeps its screen in, over
//! its stable C ABI (1.0), only as much as a session needs. An [`Emulator`] is fed what the
//! pty prints and gives back the escape sequences that draw the same state in a new terminal
//! (xterm.js, with its Unicode 11 widths): both screens and the primary's history, styles,
//! modes, the cursor and its shape. A cursor saved with DECSC isn't among them: libghostty
//! exposes none.
//!
//! Its types are neither `Send` nor `Sync`: one thread owns an emulator.

use std::ffi::c_void;
use std::ptr;

use anyhow::{Result, bail};

#[repr(C)]
struct Opaque {
    _private: [u8; 0],
}
type Terminal = *mut Opaque;
type Formatter = *mut Opaque;
type Decoder = *mut Opaque;
type RenderState = *mut Opaque;

const SUCCESS: i32 = 0;
const OPT_SCROLLBACK_MAX_BYTES: i32 = 28;
const OPT_CONTINUATION_MAX_BYTES: i32 = 32;
const DATA_ACTIVE_SCREEN: i32 = 6;
const SCREEN_ALTERNATE: i32 = 1;
const FORMATTER_EMIT: i32 = 1;
const FORMATTER_UNWRAP: i32 = 2;
const FORMATTER_TRIM: i32 = 3;
const FORMATTER_EXTRAS: i32 = 5;
#[cfg(test)]
const FORMAT_PLAIN: i32 = 0;
const FORMAT_VT: i32 = 1;
const EXTRA_CURSOR: u32 = 1 << 6;
const EXTRA_STYLE: u32 = 1 << 7;
const EXTRAS_ALL: u32 = 0xFFF;
const RENDER_CURSOR_VISUAL_STYLE: i32 = 10;
const RENDER_CURSOR_BLINKING: i32 = 12;
const CURSOR_BAR: i32 = 0;
const CURSOR_UNDERLINE: i32 = 2;

unsafe extern "C" {
    fn ghostty_terminal_new(alloc: *const c_void, t: *mut Terminal, cols: u16, rows: u16) -> i32;
    fn ghostty_terminal_free(t: Terminal);
    fn ghostty_terminal_set(t: Terminal, option: i32, value: *const c_void) -> i32;
    fn ghostty_terminal_vt_write(t: Terminal, data: *const u8, len: usize);
    fn ghostty_terminal_resize(t: Terminal, cols: u16, rows: u16, cell_w: u32, cell_h: u32) -> i32;
    fn ghostty_terminal_get(t: Terminal, data: i32, out: *mut c_void) -> i32;
    fn ghostty_formatter_terminal_new(alloc: *const c_void, f: *mut Formatter, t: Terminal) -> i32;
    fn ghostty_formatter_set(f: Formatter, option: i32, value: *const c_void) -> i32;
    fn ghostty_formatter_format_alloc(
        f: Formatter,
        alloc: *const c_void,
        out: *mut *mut u8,
        len: *mut usize,
    ) -> i32;
    fn ghostty_formatter_free(f: Formatter);
    fn ghostty_snapshot_encode_alloc(
        t: Terminal,
        alloc: *const c_void,
        out: *mut *mut u8,
        len: *mut usize,
    ) -> i32;
    fn ghostty_snapshot_decoder_new_buf(
        alloc: *const c_void,
        d: *mut Decoder,
        data: *const u8,
        len: usize,
    ) -> i32;
    fn ghostty_snapshot_decoder_decode(d: Decoder, t: *mut Terminal) -> i32;
    fn ghostty_snapshot_decoder_free(d: Decoder);
    fn ghostty_render_state_new(alloc: *const c_void, s: *mut RenderState) -> i32;
    fn ghostty_render_state_update(s: RenderState, t: Terminal) -> i32;
    fn ghostty_render_state_get(s: RenderState, data: i32, out: *mut c_void) -> i32;
    fn ghostty_render_state_free(s: RenderState);
    fn ghostty_free(alloc: *const c_void, ptr: *mut u8, len: usize);
}

fn check(what: &str, result: i32) -> Result<()> {
    if result != SUCCESS {
        bail!("libghostty-vt: {what} failed ({result})");
    }
    Ok(())
}

/// A buffer libghostty allocated, copied out and freed.
fn take(ptr: *mut u8, len: usize) -> Vec<u8> {
    if ptr.is_null() {
        return Vec::new();
    }
    // SAFETY: libghostty returned `len` bytes at `ptr`, ours until freed below.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
    // SAFETY: allocated by libghostty's default allocator, freed once.
    unsafe { ghostty_free(ptr::null(), ptr, len) };
    bytes
}

/// A terminal's screen and history, fed what a pty prints.
pub struct Emulator {
    t: Terminal,
}

impl Emulator {
    /// A terminal of `cols` by `rows` keeping up to `scrollback` bytes of history.
    pub fn new(cols: u16, rows: u16, scrollback: usize) -> Result<Emulator> {
        let mut t: Terminal = ptr::null_mut();
        // SAFETY: an out pointer that outlives the call.
        check("terminal_new", unsafe {
            ghostty_terminal_new(ptr::null(), &mut t, cols, rows)
        })?;
        let e = Emulator { t };
        // A sequence split across two reads stays whole in a snapshot.
        let continuation: usize = 1024;
        // SAFETY: each option takes a pointer to a `size_t`.
        unsafe {
            check(
                "scrollback",
                ghostty_terminal_set(
                    e.t,
                    OPT_SCROLLBACK_MAX_BYTES,
                    (&raw const scrollback).cast(),
                ),
            )?;
            check(
                "continuation",
                ghostty_terminal_set(
                    e.t,
                    OPT_CONTINUATION_MAX_BYTES,
                    (&raw const continuation).cast(),
                ),
            )?;
        }
        Ok(e)
    }

    /// What the pty printed, in any chunks.
    pub fn write(&mut self, bytes: &[u8]) {
        // SAFETY: a live terminal and a slice that outlives the call.
        unsafe { ghostty_terminal_vt_write(self.t, bytes.as_ptr(), bytes.len()) }
    }

    pub fn resize(&mut self, cols: u16, rows: u16) -> Result<()> {
        // SAFETY: a live terminal.
        check("resize", unsafe {
            ghostty_terminal_resize(self.t, cols, rows, 0, 0)
        })
    }

    /// The escape sequences that draw this state in a terminal of the same size after a reset.
    /// With the alternate screen in use, a copy switched back to the primary screen is drawn
    /// first, so the history under a full-screen program is there once it quits.
    pub fn replay(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        if self.alternate()? {
            let mut primary = self.copy()?;
            primary.write(b"\x1b[?1049l");
            out.extend(primary.format(FORMAT_VT, EXTRA_CURSOR | EXTRA_STYLE)?);
            out.extend_from_slice(b"\x1b[?1049h");
        }
        out.extend(self.format(FORMAT_VT, EXTRAS_ALL)?);
        out.extend(self.cursor_shape()?);
        Ok(out)
    }

    fn alternate(&self) -> Result<bool> {
        let mut screen: i32 = 0;
        // SAFETY: ACTIVE_SCREEN writes a `GhosttyTerminalScreen` (an int).
        check("active screen", unsafe {
            ghostty_terminal_get(self.t, DATA_ACTIVE_SCREEN, (&raw mut screen).cast())
        })?;
        Ok(screen == SCREEN_ALTERNATE)
    }

    /// The same state in a terminal of its own, through a snapshot.
    fn copy(&self) -> Result<Emulator> {
        let (mut ptr, mut len) = (ptr::null_mut(), 0);
        // SAFETY: a live terminal and out pointers that outlive the call.
        check("snapshot", unsafe {
            ghostty_snapshot_encode_alloc(self.t, ptr::null(), &mut ptr, &mut len)
        })?;
        let snapshot = take(ptr, len);
        let mut d: Decoder = ptr::null_mut();
        let mut t: Terminal = ptr::null_mut();
        // SAFETY: the snapshot outlives the decoder, which is freed once.
        unsafe {
            check(
                "decoder",
                ghostty_snapshot_decoder_new_buf(
                    ptr::null(),
                    &mut d,
                    snapshot.as_ptr(),
                    snapshot.len(),
                ),
            )?;
            let decoded = ghostty_snapshot_decoder_decode(d, &mut t);
            ghostty_snapshot_decoder_free(d);
            check("decode", decoded)?;
        }
        Ok(Emulator { t })
    }

    /// The active screen as `emit`, its lines whole as the program wrote them, so the other
    /// terminal wraps (and reflows) them itself.
    fn format(&self, emit: i32, extras: u32) -> Result<Vec<u8>> {
        let mut f: Formatter = ptr::null_mut();
        // SAFETY: a live terminal that outlives the formatter, freed below.
        check("formatter", unsafe {
            ghostty_formatter_terminal_new(ptr::null(), &mut f, self.t)
        })?;
        let (unwrap, trim) = (true, false);
        let (mut ptr, mut len) = (ptr::null_mut(), 0);
        // SAFETY: each option takes a pointer to its documented type.
        let formatted = unsafe {
            check(
                "emit",
                ghostty_formatter_set(f, FORMATTER_EMIT, (&raw const emit).cast()),
            )
            .and_then(|()| {
                check(
                    "unwrap",
                    ghostty_formatter_set(f, FORMATTER_UNWRAP, (&raw const unwrap).cast()),
                )
            })
            .and_then(|()| {
                check(
                    "trim",
                    ghostty_formatter_set(f, FORMATTER_TRIM, (&raw const trim).cast()),
                )
            })
            .and_then(|()| {
                check(
                    "extras",
                    ghostty_formatter_set(f, FORMATTER_EXTRAS, (&raw const extras).cast()),
                )
            })
            .and_then(|()| {
                check(
                    "format",
                    ghostty_formatter_format_alloc(f, ptr::null(), &mut ptr, &mut len),
                )
            })
        };
        // SAFETY: created above, freed once.
        unsafe { ghostty_formatter_free(f) };
        formatted?;
        Ok(take(ptr, len))
    }

    /// DECSCUSR for the cursor's shape and blinking, which the formatter leaves out.
    fn cursor_shape(&self) -> Result<Vec<u8>> {
        let mut s: RenderState = ptr::null_mut();
        // SAFETY: an out pointer that outlives the call.
        check("render state", unsafe {
            ghostty_render_state_new(ptr::null(), &mut s)
        })?;
        let (mut style, mut blinking) = (0i32, false);
        // SAFETY: a live render state of a live terminal, freed below; VISUAL_STYLE writes a
        // `GhosttyCursorStyle` (an int), BLINKING a `bool`.
        let got = unsafe {
            check("render update", ghostty_render_state_update(s, self.t))
                .and_then(|()| {
                    check(
                        "cursor style",
                        ghostty_render_state_get(
                            s,
                            RENDER_CURSOR_VISUAL_STYLE,
                            (&raw mut style).cast(),
                        ),
                    )
                })
                .and_then(|()| {
                    check(
                        "cursor blinking",
                        ghostty_render_state_get(
                            s,
                            RENDER_CURSOR_BLINKING,
                            (&raw mut blinking).cast(),
                        ),
                    )
                })
        };
        // SAFETY: created above, freed once.
        unsafe { ghostty_render_state_free(s) };
        got?;
        // DECSCUSR: 1-2 block, 3-4 underline, 5-6 bar; the odd one blinks.
        let steady = match style {
            CURSOR_BAR => 6,
            CURSOR_UNDERLINE => 4,
            _ => 2,
        };
        Ok(format!("\x1b[{} q", steady - u8::from(blinking)).into_bytes())
    }

    /// The active screen as plain text.
    #[cfg(test)]
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.format(FORMAT_PLAIN, 0).unwrap()).into_owned()
    }
}

impl Drop for Emulator {
    fn drop(&mut self) {
        // SAFETY: created in `new` or `copy`, freed once.
        unsafe { ghostty_terminal_free(self.t) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HISTORY: usize = 1 << 20;

    fn fed(stream: &[u8]) -> Emulator {
        let mut e = Emulator::new(40, 6, HISTORY).unwrap();
        e.write(stream);
        e
    }

    /// The replay drawn in a new terminal is the same state: replayed again, the same bytes.
    fn same_after_replay(stream: &[u8]) -> (Emulator, Emulator) {
        let a = fed(stream);
        let b = fed(&a.replay().unwrap());
        assert_eq!(
            String::from_utf8_lossy(&a.replay().unwrap()),
            String::from_utf8_lossy(&b.replay().unwrap())
        );
        (a, b)
    }

    #[test]
    fn history_styles_and_a_long_line_come_back() {
        let mut stream = Vec::new();
        for i in 0..50 {
            stream.extend(format!("line {i}\r\n").bytes());
        }
        stream.extend(b"\x1b[1;31mred\x1b[0m ");
        stream.extend("日本語 😀 ".bytes());
        stream.extend([b'x'; 90]);
        let (a, b) = same_after_replay(&stream);
        assert!(b.text().contains("line 0\n"), "{}", b.text());
        assert_eq!(a.text(), b.text());
    }

    #[test]
    fn the_shell_under_a_full_screen_program_is_there_once_it_quits() {
        let stream =
            b"$ ls\r\nfile\r\n$ vim\x1b[?1049h\x1b[H\x1b[2Jediting\x1b[?1h\x1b[?2004h\x1b[3;5H";
        let (mut a, mut b) = same_after_replay(stream);
        assert!(b.text().contains("editing"));
        for e in [&mut a, &mut b] {
            e.write(b"\x1b[?1049l");
        }
        assert!(b.text().contains("$ ls\nfile\n$ vim"), "{}", b.text());
        assert_eq!(a.text(), b.text());
        assert_eq!(a.replay().unwrap(), b.replay().unwrap());
    }

    #[test]
    fn the_cursor_shape_comes_back() {
        let a = fed(b"\x1b[5 q> ");
        assert!(a.replay().unwrap().ends_with(b"\x1b[5 q"));
        let a = fed(b"\x1b[4 q");
        assert!(a.replay().unwrap().ends_with(b"\x1b[4 q"));
    }

    #[test]
    fn a_resize_keeps_the_screen() {
        let mut a = fed(b"one\r\ntwo\r\n");
        a.resize(20, 4).unwrap();
        assert!(a.text().contains("one\ntwo"), "{}", a.text());
    }
}
