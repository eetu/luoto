//! The picture that starts `umpio setup`: the logo in half blocks (a jar, its glass in the
//! terminal's own foreground, a firefly in it in the accent) over the tagline. On a terminal
//! with colors it draws itself once: the firefly comes in over the open neck and drops through
//! it, the lid goes on, and it wanders until it lands where the glyph's dot sits and stays
//! lit. Each flash lights the glass and the glint on it, and its light stays on its side
//! of the glass. Without colors it is the still picture, without a UTF-8 locale an ASCII one,
//! and where stdout is no terminal there is none.
//!
//! The animation holds nothing up: what setup finds meanwhile is printed under the picture,
//! which keeps redrawing its own rows, and any key ends it at its last frame. It hides no
//! cursor, and every frame is one write that puts the cursor back and ends with all styles
//! reset. Keys are read in raw mode, where Ctrl-C is a key: it ends the command as it would.

use std::io::{IsTerminal, Write};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use crate::style::Style;

/// The animation's last frame is the still picture.
const FRAMES: usize = 35;
const TICK: Duration = Duration::from_millis(48);
/// Columns before the art, which stands over the tagline's middle.
const INDENT: usize = 9;
/// Columns before the tagline.
const TAG_INDENT: usize = 2;
/// The widest line: a narrower terminal would wrap it.
const WIDTH: usize = 40;
/// What the CLI's lines are written to fit. The animation needs as many columns: a line under
/// it that wrapped would be more rows than the redraw counts.
const LINE: usize = 80;
/// Lines the animation lets be printed under it.
const UNDER: usize = 4;
/// The rows the animation needs to stay on screen: a blank line, the picture, another, the
/// tagline, another, the lines under it and the row the cursor rests on.
const TALL: usize = 1 + H / 2 + 2 + 1 + UNDER + 1;

/// Pixels, two to a row of text.
const W: usize = 22;
const H: usize = 30;
/// The jar without its lid, whose rows are the firefly's way in, and its glint (`g`): three
/// pixels from the glass all the way, shown in color while the glass is lit.
const JAR: [&str; H] = [
    "......................",
    "......................",
    "......................",
    "......................",
    "......................",
    ".....OO........OO.....",
    ".....OO........OO.....",
    "....OO..........OO....",
    "...OO............OO...",
    "..OO...g..........OO..",
    ".OO...g............OO.",
    ".OO..g.............OO.",
    "OO...g..............OO",
    "OO..g...............OO",
    "OO..g...............OO",
    "OO..g...............OO",
    "OO..g...............OO",
    "OO..g...............OO",
    "OO..g...............OO",
    "OO..g...............OO",
    "OO..g...............OO",
    "OO..g...............OO",
    "OO..g...............OO",
    "OO..g...............OO",
    "OO..................OO",
    ".OO................OO.",
    ".OOO..............OOO.",
    "..OOOOOOOOOOOOOOOOOO..",
    "....OOOOOOOOOOOOOO....",
    "......................",
];
/// The lid's two bands, once it is on.
const LID_ROWS: [usize; 4] = [0, 1, 3, 4];
const LID_FROM: usize = 4;
const LID_TO: usize = 17;

/// When it flashes (frames, from and to), lighting the glass: as it comes in, as it wanders,
/// and as the lid seals once it is in. Lit from two frames before it lands, it stays lit.
const FLASHES: [(usize, usize); 3] = [(4, 6), (15, 18), (21, 24)];
const LID: usize = 15;
const LAND: usize = 28;
const LANDED: usize = 33;
/// Where it lands: where the glyph's dot sits.
const REST: (f64, f64) = (10.5, 19.0);

const TAGLINE: [(&str, Ink); 3] = [
    ("what happens in umpio stays in ", Ink::Dim),
    ("umpio", Ink::Bold),
    (".", Ink::Accent),
];

/// What a cell is drawn in. Where a cell's two pixels differ, the later one wins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Ink {
    None,
    Dim,
    Fg,
    Bold,
    /// The accent, faint: the terminal blends it toward its own background.
    Faint,
    Accent,
}

type Line = Vec<(char, Ink)>;

fn put(line: &mut Line, at: usize, text: &str, ink: Ink) {
    line.resize(line.len().max(at), (' ', Ink::None));
    line.extend(
        text.chars()
            .map(|c| (c, if c == ' ' { Ink::None } else { ink })),
    );
}

/// The tagline's first `shown` characters.
fn tagline(shown: usize) -> Line {
    let mut line = Line::new();
    for (text, ink) in TAGLINE {
        put(&mut line, TAG_INDENT, text, ink);
    }
    line.truncate(TAG_INDENT + shown);
    line
}

fn tagline_len() -> usize {
    TAGLINE.iter().map(|(t, _)| t.chars().count()).sum()
}

/// How far `t` (0..=1000 of the animation) is through `from..to`, 0..=1000.
fn part(t: usize, from: usize, to: usize) -> usize {
    (t.saturating_sub(from) * 1000 / (to - from)).min(1000)
}

/// `p` (0..=1000) of `len`, rounded.
fn of(p: usize, len: usize) -> usize {
    (p * len + 500) / 1000
}

/// Whether pixel `(x, y)` is inside the shut jar: glass on its row on either side of it.
fn inside(x: i64, y: i64) -> bool {
    let (Ok(x), Ok(y)) = (usize::try_from(x), usize::try_from(y)) else {
        return false;
    };
    let Some(row) = JAR.get(y).map(|r| r.as_bytes()) else {
        return false;
    };
    x < W && row[x] != b'O' && row[..x].contains(&b'O') && row[x + 1..].contains(&b'O')
}

/// Whether the glass is lit at `frame`.
fn lit(frame: usize) -> bool {
    frame + 2 >= LANDED || FLASHES.iter().any(|&(a, b)| (a..b).contains(&frame))
}

/// Where the firefly wanders at `g`.
fn wander(g: f64) -> (f64, f64) {
    (
        10.5 + 5.5 * (0.21 * g + 0.6).sin() + 1.5 * (0.53 * g).sin(),
        17.0 + 5.0 * (0.13 * g + 2.0).sin() + 1.5 * (0.41 * g).cos(),
    )
}

/// Where the firefly is at `frame`: in from the right over the open neck, down through it, then
/// wandering until it lands at [`REST`].
fn firefly(frame: usize) -> (f64, f64) {
    let f = frame as f64;
    let smooth = |p: f64| p * p * (3.0 - 2.0 * p);
    let mix = |a: (f64, f64), b: (f64, f64), s: f64| (a.0 + (b.0 - a.0) * s, a.1 + (b.1 - a.1) * s);
    let neck = (10.5, 1.5);
    let down = (10.5, 12.0);
    if f < 8.0 {
        let (t, u) = (f / 8.0, 1.0 - f / 8.0);
        return (
            u * u * 21.0 + 2.0 * u * t * 14.0 + t * t * neck.0,
            u * u * 3.0 - 2.0 * u * t * 0.5 + t * t * neck.1,
        );
    }
    if f < 12.0 {
        return mix(neck, down, smooth((f - 8.0) / 4.0));
    }
    if f < 16.0 {
        return mix(down, wander(f), smooth((f - 12.0) / 4.0));
    }
    if frame <= LAND {
        return wander(f);
    }
    let landing = ((f - LAND as f64) / (LANDED - LAND) as f64).min(1.0);
    mix(wander(LAND as f64), REST, smooth(landing))
}

/// The picture at `frame` of [`FRAMES`]; `color` adds what only reads in color: the glint and
/// the faint light around the firefly.
fn pixels(frame: usize, color: bool) -> [[Ink; W]; H] {
    let lit = lit(frame);
    let glass = if lit { Ink::Fg } else { Ink::Dim };
    let mut px = [[Ink::None; W]; H];
    for (y, row) in JAR.iter().enumerate() {
        for (x, c) in row.bytes().enumerate() {
            match c {
                b'O' => px[y][x] = glass,
                b'g' if lit && color => px[y][x] = Ink::Dim,
                _ => {}
            }
        }
    }
    if frame >= LID {
        for y in LID_ROWS {
            px[y][LID_FROM..=LID_TO].fill(glass);
        }
    }
    // Once landed it grows to the dot's size.
    let grow = ((frame as f64 - LANDED as f64) / 2.0).clamp(0.0, 1.0);
    let core = 1.0 + 2.2 * grow;
    let halo = if lit && color { 2.6 + 2.2 * grow } else { 0.0 };
    let (fx, fy) = firefly(frame);
    let within = inside(fx.round() as i64, fy.round() as i64);
    for (y, row) in px.iter_mut().enumerate() {
        for (x, p) in row.iter_mut().enumerate() {
            if *p != Ink::None || inside(x as i64, y as i64) != within {
                continue;
            }
            let d = (x as f64 - fx).hypot(y as f64 - fy);
            if d <= core {
                *p = if lit { Ink::Accent } else { Ink::Faint };
            } else if d <= halo {
                *p = Ink::Faint;
            }
        }
    }
    px
}

/// The picture and the tagline at `frame`, as lines; as many at every frame.
fn blocks(frame: usize, color: bool) -> Vec<Line> {
    let px = pixels(frame, color);
    let mut lines: Vec<Line> = (0..H / 2)
        .map(|r| {
            let mut line = vec![(' ', Ink::None); INDENT];
            line.extend((0..W).map(|x| match (px[2 * r][x], px[2 * r + 1][x]) {
                (Ink::None, Ink::None) => (' ', Ink::None),
                (upper, Ink::None) => ('▀', upper),
                (Ink::None, lower) => ('▄', lower),
                (upper, lower) => ('█', upper.max(lower)),
            }));
            line
        })
        .collect();
    lines.push(Line::new());
    // Typed while the firefly finds its place, done as it lands.
    let t = frame * 1000 / FRAMES;
    lines.push(tagline(of(part(t, 0, 800), tagline_len())));
    lines
}

/// The picture where half blocks may not render.
fn ascii() -> Vec<Line> {
    let at = INDENT + 5;
    let mut lines = vec![Line::new(); 8];
    put(&mut lines[0], at + 2, "._______.", Ink::Fg);
    put(&mut lines[1], at + 2, "|_______|", Ink::Fg);
    put(&mut lines[2], at + 3, "|     |", Ink::Fg);
    put(&mut lines[3], at + 1, ".'       '.", Ink::Fg);
    put(&mut lines[4], at, "|           |", Ink::Fg);
    put(&mut lines[5], at, "|", Ink::Fg);
    put(&mut lines[5], at + 6, "@", Ink::Accent);
    put(&mut lines[5], at + 12, "|", Ink::Fg);
    put(&mut lines[6], at, "|           |", Ink::Fg);
    put(&mut lines[7], at + 1, "'---------'", Ink::Fg);
    lines.push(Line::new());
    lines.push(tagline(tagline_len()));
    lines
}

/// `lines` as text, each without trailing spaces.
fn render(lines: &[Line], style: Style) -> Vec<String> {
    lines
        .iter()
        .map(|line| {
            let end = line.iter().rposition(|c| c.0 != ' ').map_or(0, |i| i + 1);
            let mut out = String::new();
            for run in line[..end].chunk_by(|a, b| a.1 == b.1) {
                let text: String = run.iter().map(|c| c.0).collect();
                out.push_str(&match run[0].1 {
                    Ink::None | Ink::Fg => text,
                    Ink::Dim => style.dim(&text),
                    Ink::Bold => style.head(&text),
                    Ink::Faint => style.dim(&style.marker(&text)),
                    Ink::Accent => style.marker(&text),
                });
            }
            out
        })
        .collect()
}

#[derive(Debug, PartialEq)]
enum Show {
    Nothing,
    Still,
    Moving,
}

/// What stdout gets: nothing unless it is a terminal wide enough for the picture; movement
/// only where colors and half blocks show and the terminal has the columns for the lines
/// printed under the picture and the rows to keep it on screen meanwhile.
fn plan(terminal: bool, styled: bool, unicode: bool, columns: usize, rows: usize) -> Show {
    if !terminal || columns <= WIDTH {
        Show::Nothing
    } else if styled && unicode && columns >= LINE && rows >= TALL {
        Show::Moving
    } else {
        Show::Still
    }
}

/// The still picture as `style` shows it.
fn still(style: Style) -> Vec<String> {
    if style.unicode() {
        render(&blocks(FRAMES, style.styled()), style)
    } else {
        render(&ascii(), style)
    }
}

/// Runs `work`, which prints and asks nothing, then prints `lines` of what it returned. Where
/// stdout is a terminal the picture comes first, between blank lines. An animation plays
/// while `work` runs and the lines are printed under it as soon as they are known; it has
/// ended, or a key has ended it, when this returns. Whatever is left of `work` after the
/// picture is a [`crate::progress::wait`] named `label`, as all of it is where nothing
/// moves.
pub fn during<T: Send>(
    label: &str,
    work: impl FnOnce() -> T + Send,
    lines: impl FnOnce(&T) -> Vec<String> + Send,
) -> T {
    let style = crate::style::out();
    let (columns, rows) =
        crossterm::terminal::size().map_or((80, 24), |(w, h)| (usize::from(w), usize::from(h)));
    let terminal = std::io::stdout().is_terminal();
    let show = plan(terminal, style.styled(), style.unicode(), columns, rows);
    if show != Show::Moving {
        if show == Show::Still {
            let mut stage = Stage::new(std::io::stdout(), columns, still(style));
            stage.open(&stage.last.clone());
        }
        let found = crate::progress::wait(label, work);
        for line in lines(&found) {
            println!("{line}");
        }
        return found;
    }
    let frames: Vec<_> = (0..=FRAMES)
        .map(|f| render(&blocks(f, true), style))
        .collect();
    let stage = Mutex::new(Stage::new(
        std::io::stdout(),
        columns,
        frames[FRAMES].clone(),
    ));
    let (found, unsaid) = beside(
        || {
            let keys = Keys::read();
            animate(&stage, &frames, |tick| keys.pressed(tick));
        },
        || {
            let found = work();
            let lines = lines(&found);
            let said = lock(&stage).say(&lines);
            (found, (!said).then_some(lines))
        },
        |done| crate::progress::wait(label, done),
    );
    // The work outlasted the picture.
    for line in unsaid.into_iter().flatten() {
        println!("{line}");
    }
    found
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The terminal while the picture is on it: the one way both its frames and the lines under
/// it are written, each in one write. Lines end in a carriage return too, for raw mode.
struct Stage<W> {
    out: W,
    columns: usize,
    /// The animation's last frame.
    last: Vec<String>,
    /// Lines printed under the picture.
    below: usize,
    /// The picture still moves.
    live: bool,
}

impl<W: Write> Stage<W> {
    fn new(out: W, columns: usize, last: Vec<String>) -> Self {
        Stage {
            out,
            columns,
            last,
            below: 0,
            live: true,
        }
    }

    /// A terminal that went away mid-picture is no error of setup's.
    fn write(&mut self, text: &str) {
        let _ = self
            .out
            .write_all(text.as_bytes())
            .and_then(|()| self.out.flush());
    }

    /// The first frame, between blank lines.
    fn open(&mut self, frame: &[String]) {
        let mut text = String::from("\r\n");
        for line in frame {
            text.push_str(line);
            text.push_str("\r\n");
        }
        text.push_str("\r\n");
        self.write(&text);
    }

    /// `frame` over the one before it: the cursor is saved, moved up to the picture's rows
    /// and put back, so what stands under the picture stays.
    fn redraw(&mut self, frame: &[String]) {
        let mut text = format!("\x1b7\x1b[{}A", frame.len() + 1 + self.below);
        for line in frame {
            text.push_str("\r\x1b[2K");
            text.push_str(line);
            text.push_str("\r\n");
        }
        text.push_str("\x1b8");
        self.write(&text);
    }

    /// The last frame; nothing redraws after it.
    fn end(&mut self) {
        if self.live {
            self.live = false;
            self.redraw(&self.last.clone());
        }
    }

    /// `lines` under the picture while it moves; false once it has ended, when printing is
    /// the caller's. Lines the redraw couldn't count on (one that would wrap, more than
    /// [`UNDER`]) end the animation first.
    fn say(&mut self, lines: &[String]) -> bool {
        if !self.live {
            return false;
        }
        let fits = lines.iter().all(|l| l.chars().count() < self.columns);
        if !fits || self.below + lines.len() > UNDER {
            self.end();
        }
        let mut text = String::new();
        for line in lines {
            text.push_str(line);
            text.push_str("\r\n");
        }
        self.write(&text);
        self.below += lines.len();
        true
    }
}

/// `frames` on `stage`, a tick apart, until the last or until `skip` (which waits the tick)
/// says a key was pressed. The stage is free between frames.
fn animate<W: Write>(
    stage: &Mutex<Stage<W>>,
    frames: &[Vec<String>],
    mut skip: impl FnMut(Duration) -> bool,
) {
    lock(stage).open(&frames[0]);
    for frame in &frames[1..frames.len() - 1] {
        if skip(TICK) || !lock(stage).live {
            break;
        }
        lock(stage).redraw(frame);
    }
    lock(stage).end();
}

/// Keys read without echo while the animation plays; the terminal's mode comes back when
/// this drops. `None` inside where raw mode can't be had: the animation then can't be
/// skipped.
struct Keys(bool);

impl Keys {
    fn read() -> Self {
        Keys(std::io::stdin().is_terminal() && crossterm::terminal::enable_raw_mode().is_ok())
    }

    /// Waits `tick`; true when a key was pressed in it. Ctrl-C, a key in raw mode, ends
    /// the command as the signal would.
    fn pressed(&self, tick: Duration) -> bool {
        use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers, poll, read};
        if !self.0 {
            std::thread::sleep(tick);
            return false;
        }
        if !poll(tick).unwrap_or(false) {
            return false;
        }
        match read() {
            Ok(Event::Key(k)) if k.kind != KeyEventKind::Release => {
                if k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) {
                    let _ = crossterm::terminal::disable_raw_mode();
                    std::process::exit(130);
                }
                true
            }
            _ => false,
        }
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        if self.0 {
            let _ = crossterm::terminal::disable_raw_mode();
        }
    }
}

/// `work` on a thread of its own while `draw` runs on this one. `rest` gets what waits for
/// `work` only once `draw` has ended, so no spinner draws during it.
fn beside<T: Send>(
    draw: impl FnOnce(),
    work: impl FnOnce() -> T + Send,
    rest: impl for<'a> FnOnce(Box<dyn FnOnce() -> T + 'a>) -> T,
) -> T {
    std::thread::scope(|s| {
        let worker = s.spawn(work);
        draw();
        rest(Box::new(move || {
            worker
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn widest(lines: &[String]) -> usize {
        lines.iter().map(|l| l.chars().count()).max().unwrap_or(0)
    }

    #[test]
    fn the_plain_picture_is_the_jar_and_the_tagline_without_escapes() {
        let lines = still(Style::PLAIN);
        assert_eq!(lines.len(), 17, "fifteen of art, a blank one, the tagline");
        assert!(lines.iter().all(|l| !l.contains('\x1b')));
        assert!(widest(&lines) <= WIDTH);
        assert_eq!(
            lines.last().unwrap(),
            "  what happens in umpio stays in umpio."
        );
        // The lid on, the firefly landed where the glyph's dot sits.
        assert_eq!(
            lines[0],
            format!("{}{}", " ".repeat(INDENT + 4), "█".repeat(14))
        );
        assert!(lines[9].contains("██████"));
    }

    #[test]
    fn the_ascii_picture_is_ascii() {
        let lines = render(&ascii(), Style::PLAIN);
        assert!(lines.iter().all(|l| l.is_ascii()));
        assert!(widest(&lines) <= WIDTH);
        assert_eq!(lines[5], format!("{}|     @     |", " ".repeat(INDENT + 5)));
        assert_eq!(lines.last(), still(Style::PLAIN).last());
    }

    #[test]
    fn every_frame_has_the_same_rows_within_the_width() {
        let rows = blocks(FRAMES, true).len();
        for f in 0..=FRAMES {
            let lines = render(&blocks(f, true), Style::PLAIN);
            assert_eq!(lines.len(), rows, "frame {f}");
            assert!(widest(&lines) <= WIDTH, "frame {f}");
        }
    }

    #[test]
    fn the_firefly_is_in_before_the_lid_goes_on_and_its_light_stays_on_its_side() {
        for f in 0..=FRAMES {
            let (x, y) = firefly(f);
            let within = inside(x.round() as i64, y.round() as i64);
            if f >= LID {
                assert!(
                    within,
                    "frame {f}: the lid shuts it out at ({x:.1}, {y:.1})"
                );
            }
            let px = pixels(f, true);
            for (py, row) in px.iter().enumerate() {
                for (px_, p) in row.iter().enumerate() {
                    if matches!(p, Ink::Faint | Ink::Accent) {
                        assert_eq!(inside(px_ as i64, py as i64), within, "frame {f}");
                    }
                }
            }
        }
    }

    fn glint() -> Vec<(usize, usize)> {
        let mut at = Vec::new();
        for (y, row) in JAR.iter().enumerate() {
            for (x, c) in row.bytes().enumerate() {
                if c == b'g' {
                    at.push((x, y));
                }
            }
        }
        at
    }

    #[test]
    fn the_glint_shows_while_the_glass_is_lit() {
        let shown = |f: usize| {
            let px = pixels(f, true);
            glint()
                .iter()
                .filter(|&&(x, y)| px[y][x] == Ink::Dim)
                .count()
        };
        assert_eq!(shown(0), 0);
        assert_eq!(shown(FLASHES[0].0), glint().len());
        assert_eq!(shown(FRAMES), glint().len());
    }

    #[test]
    fn the_glint_keeps_its_distance_from_the_glass_all_the_way() {
        let px = pixels(FRAMES, true);
        let glass: Vec<(f64, f64)> = (0..H)
            .flat_map(|y| (0..W).map(move |x| (x, y)))
            .filter(|&(x, y)| px[y][x] == Ink::Fg)
            .map(|(x, y)| (x as f64, y as f64))
            .collect();
        for (x, y) in glint() {
            let d = glass
                .iter()
                .map(|&(gx, gy)| (gx - x as f64).hypot(gy - y as f64))
                .fold(f64::INFINITY, f64::min);
            assert!(
                (2.8..=3.2).contains(&d),
                "({x}, {y}) is {d:.1} from the glass"
            );
        }
    }

    #[test]
    fn work_runs_while_the_picture_draws_and_is_waited_for_after_it() {
        let (tx, rx) = std::sync::mpsc::channel();
        let log = std::sync::Mutex::new(Vec::new());
        let got = beside(
            || {
                let worked = rx.recv_timeout(Duration::from_secs(10));
                assert!(worked.is_ok(), "the work starts before the picture ends");
                log.lock().unwrap().push("drawn");
            },
            move || {
                tx.send(()).unwrap();
                7
            },
            |done| {
                log.lock().unwrap().push("waited");
                done()
            },
        );
        assert_eq!(got, 7);
        assert_eq!(*log.lock().unwrap(), ["drawn", "waited"]);
    }

    #[test]
    fn only_a_terminal_gets_a_picture_and_only_one_with_room_and_colors_moves() {
        assert_eq!(plan(false, false, true, 80, 24), Show::Nothing);
        assert_eq!(plan(true, true, true, 80, 24), Show::Moving);
        assert_eq!(plan(true, false, true, 80, 24), Show::Still);
        assert_eq!(plan(true, true, false, 80, 24), Show::Still);
        // Too narrow for the lines under it, or too short to stay on screen: still.
        assert_eq!(plan(true, true, true, LINE - 1, 24), Show::Still);
        assert_eq!(plan(true, true, true, WIDTH + 1, 50), Show::Still);
        assert_eq!(plan(true, true, true, 120, TALL - 1), Show::Still);
        assert_eq!(plan(true, true, true, 120, TALL), Show::Moving);
        // Too narrow for the picture: none.
        assert_eq!(plan(true, true, true, WIDTH, 50), Show::Nothing);
    }

    /// What a terminal of `columns` shows after `bytes`: the few sequences a frame uses.
    fn screen(bytes: &[u8]) -> Vec<String> {
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let mut rows: Vec<Vec<char>> = vec![Vec::new()];
        let (mut y, mut x, mut saved) = (0usize, 0usize, (0usize, 0usize));
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\r' => x = 0,
                '\n' => {
                    y += 1;
                    if y == rows.len() {
                        rows.push(Vec::new());
                    }
                }
                '\x1b' => match chars.next().unwrap() {
                    '7' => saved = (y, x),
                    '8' => (y, x) = saved,
                    '[' => {
                        let mut n = String::new();
                        while chars.peek().unwrap().is_ascii_digit() {
                            n.push(chars.next().unwrap());
                        }
                        match chars.next().unwrap() {
                            'A' => y -= n.parse::<usize>().unwrap(),
                            'K' => rows[y].clear(),
                            other => panic!("CSI {n}{other}"),
                        }
                    }
                    other => panic!("ESC {other}"),
                },
                c => {
                    let wide = rows[y].len().max(x + 1);
                    rows[y].resize(wide, ' ');
                    rows[y][x] = c;
                    x += 1;
                }
            }
        }
        rows.into_iter().map(|r| r.into_iter().collect()).collect()
    }

    fn plain_frames() -> Vec<Vec<String>> {
        (0..=FRAMES)
            .map(|f| render(&blocks(f, true), Style::PLAIN))
            .collect()
    }

    fn lines(text: &[&str]) -> Vec<String> {
        text.iter().map(|l| l.to_string()).collect()
    }

    #[test]
    fn lines_said_during_the_animation_stand_under_the_finished_picture() {
        let frames = plain_frames();
        let stage = Mutex::new(Stage::new(Vec::new(), 80, frames[FRAMES].clone()));
        let said = lines(&["host: macos aarch64", "  podman    6.2.0 podman"]);
        let mut tick = 0;
        animate(&stage, &frames, |_| {
            tick += 1;
            // Found a few frames in; one more line later.
            if tick == 5 {
                assert!(lock(&stage).say(&said[..1]));
            }
            if tick == 20 {
                assert!(lock(&stage).say(&said[1..]));
            }
            false
        });
        let stage = stage.into_inner().unwrap();
        assert!(!stage.live && stage.below == 2);
        let mut want = vec![String::new()];
        want.extend(frames[FRAMES].iter().cloned());
        want.push(String::new());
        want.extend(said);
        // The cursor rests on the line after them.
        want.push(String::new());
        assert_eq!(screen(&stage.out), want);
    }

    #[test]
    fn a_key_ends_the_animation_at_its_last_frame() {
        let frames = plain_frames();
        let stage = Mutex::new(Stage::new(Vec::new(), 80, frames[FRAMES].clone()));
        let mut ticks = 0;
        animate(&stage, &frames, |_| {
            ticks += 1;
            ticks == 3
        });
        assert_eq!(ticks, 3);
        let mut stage = stage.into_inner().unwrap();
        // Once ended, lines are the caller's to print.
        assert!(!stage.say(&lines(&["host"])));
        let shown = screen(&stage.out);
        assert_eq!(shown[1..=frames[FRAMES].len()], frames[FRAMES][..]);
    }

    #[test]
    fn a_line_that_would_wrap_or_one_too_many_ends_the_animation_before_it_prints() {
        let frames = plain_frames();
        for said in [lines(&[&"x".repeat(80)]), lines(&["1", "2", "3", "4", "5"])] {
            let mut stage = Stage::new(Vec::new(), 80, frames[FRAMES].clone());
            stage.open(&frames[0]);
            assert!(stage.say(&said));
            assert!(!stage.live);
            let shown = screen(&stage.out);
            assert_eq!(shown[1..=frames[FRAMES].len()], frames[FRAMES][..]);
            assert_eq!(shown[frames[FRAMES].len() + 2], said[0]);
        }
    }

    /// The animation on the terminal the test runs in, with lines found half a second in
    /// and a line after it where setup's question would come:
    /// `cargo test -p cli splash::tests::on_this_terminal -- --ignored --nocapture`.
    #[test]
    #[ignore = "draws on the terminal, to be looked at"]
    fn on_this_terminal() {
        during(
            "looking at this machine's container runtimes",
            || std::thread::sleep(Duration::from_millis(500)),
            |()| {
                lines(&[
                    "host: macos aarch64",
                    "  container 1.7.1 Apple's container, service running",
                    "  podman    6.2.0 podman (umpio runs envs in its own VM)",
                    "  docker    29.10.0 docker CLI installed but the engine is not running",
                ])
            },
        );
        println!("? Run envs on: (setup's question comes here, after the picture)");
    }
}
