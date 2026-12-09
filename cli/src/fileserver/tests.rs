//! The server's conformance suite: what each request does to a folder, through [`Op`] and
//! [`Reply`] alone, on every system CI runs. What only one system has (a FIFO) is that
//! system's test.

use super::*;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

struct Fixture {
    _home: tempfile::TempDir,
    root: std::path::PathBuf,
    outside: std::path::PathBuf,
    server: Server,
}

/// A served folder holding `a.txt` and `sub/b.txt`, beside a folder it must never reach.
fn fixture(read_only: bool) -> Fixture {
    let home = tempfile::tempdir().unwrap();
    let base = home.path().canonicalize().unwrap();
    let root = base.join("served");
    let outside = base.join("outside");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(root.join("a.txt"), "hello").unwrap();
    std::fs::write(root.join("sub/b.txt"), "b").unwrap();
    std::fs::write(outside.join("secret"), "keep out").unwrap();
    let server = Server::open(&root, read_only).unwrap();
    Fixture {
        _home: home,
        root,
        outside,
        server,
    }
}

fn ask(s: &Server, op: Op) -> Reply {
    s.answer(&op, &[]).0
}

fn failed(s: &Server, op: Op) -> Errno {
    match ask(s, op.clone()) {
        Reply::Failed { e } => e,
        other => panic!("{op:?} answered {other:?}"),
    }
}

fn attr(s: &Server, path: &str) -> Attr {
    match ask(s, Op::Stat { path: path.into() }) {
        Reply::Attr { attr } => attr,
        other => panic!("{path}: {other:?}"),
    }
}

/// A link at `at` to `target`, as this system makes one.
fn link(target: &Path, at: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, at).unwrap();
    #[cfg(windows)]
    if target.is_dir() {
        std::os::windows::fs::symlink_dir(target, at).unwrap();
    } else {
        std::os::windows::fs::symlink_file(target, at).unwrap();
    }
}

fn opened(reply: Reply) -> u64 {
    match reply {
        Reply::Opened { h, .. } => h,
        other => panic!("not opened: {other:?}"),
    }
}

fn read_all(s: &Server, path: &str) -> Vec<u8> {
    let h = opened(ask(
        s,
        Op::Open {
            path: path.into(),
            access: Access::Read,
            append: false,
            truncate: false,
        },
    ));
    let (reply, bytes) = s.answer(
        &Op::Read {
            h,
            offset: 0,
            len: IO_MAX,
        },
        &[],
    );
    assert_eq!(reply, Reply::Data);
    assert_eq!(ask(s, Op::Close { h }), Reply::Done);
    bytes
}

fn list(s: &Server, path: &str) -> Vec<String> {
    let h = opened(ask(s, Op::OpenDir { path: path.into() }));
    let Reply::Entries { entries, end } = ask(s, Op::ReadDir { h, from: 0 }) else {
        panic!("no entries");
    };
    assert!(end);
    ask(s, Op::Close { h });
    let mut names: Vec<String> = entries.into_iter().map(|e| e.name).collect();
    names.sort();
    names
}

/// What folder `dir` of this machine holds, as read here.
fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn files_are_read_written_made_and_moved_as_on_disk() {
    let f = fixture(false);
    let s = &f.server;
    assert_eq!(read_all(s, "a.txt"), b"hello");
    assert_eq!(list(s, ""), ["a.txt", "sub"]);
    let h = opened(ask(
        s,
        Op::Create {
            path: "sub/new.txt".into(),
            mode: 0o640,
            access: Access::ReadWrite,
            exclusive: true,
            append: false,
            truncate: false,
        },
    ));
    let (reply, _) = s.answer(&Op::Write { h, offset: 2 }, b"xy");
    assert_eq!(reply, Reply::Written { n: 2 });
    ask(s, Op::Close { h });
    assert_eq!(
        std::fs::read(f.root.join("sub/new.txt")).unwrap(),
        b"\0\0xy"
    );
    assert_eq!(attr(s, "sub/new.txt").perm, 0o640);
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(f.root.join("sub/new.txt"))
            .unwrap()
            .mode()
            & 0o777,
        0o640
    );
    assert_eq!(
        failed(
            s,
            Op::Create {
                path: "sub/new.txt".into(),
                mode: 0o600,
                access: Access::Write,
                exclusive: true,
                append: false,
                truncate: false,
            }
        ),
        Errno::Exist
    );
    assert_eq!(
        ask(
            s,
            Op::Rename {
                from: "sub/new.txt".into(),
                to: "moved.txt".into(),
                noreplace: true,
            }
        ),
        Reply::Done
    );
    assert_eq!(
        failed(
            s,
            Op::Rename {
                from: "moved.txt".into(),
                to: "a.txt".into(),
                noreplace: true,
            }
        ),
        Errno::Exist
    );
    assert!(matches!(
        ask(
            s,
            Op::Mkdir {
                path: "d".into(),
                mode: 0o755
            }
        ),
        Reply::Attr { attr } if attr.kind == Kind::Dir
    ));
    assert_eq!(failed(s, Op::Rmdir { path: "sub".into() }), Errno::NotEmpty);
    assert_eq!(ask(s, Op::Rmdir { path: "d".into() }), Reply::Done);
    assert_eq!(
        ask(
            s,
            Op::Unlink {
                path: "moved.txt".into()
            }
        ),
        Reply::Done
    );
    assert_eq!(
        failed(
            s,
            Op::Stat {
                path: "moved.txt".into()
            }
        ),
        Errno::NoEnt
    );
    assert!(matches!(ask(s, Op::StatFs), Reply::StatFs { fs } if fs.blocks > 0));
}

#[test]
fn a_link_is_text_and_never_a_way_out() {
    let f = fixture(false);
    let s = &f.server;
    std::fs::create_dir(f.outside.join("d")).unwrap();
    link(&f.outside, &f.root.join("out"));
    link(&f.outside.join("secret"), &f.root.join("secret"));
    assert_eq!(attr(s, "out").kind, Kind::Link);
    assert_eq!(attr(s, "secret").kind, Kind::Link);
    let Reply::Target { target } = ask(
        s,
        Op::Readlink {
            path: "secret".into(),
        },
    ) else {
        panic!("no target");
    };
    // Windows keeps an absolute link's target as it prints it, `\` between names.
    let named = f
        .outside
        .join("secret")
        .to_string_lossy()
        .replace('\\', "/");
    assert!(
        named.ends_with(target.trim_start_matches("//?/")),
        "{target}"
    );
    // Through a link, nothing is read, listed, written, made or removed.
    for op in [
        Op::Stat {
            path: "out/secret".into(),
        },
        Op::OpenDir { path: "out".into() },
        Op::Open {
            path: "secret".into(),
            access: Access::Read,
            append: false,
            truncate: false,
        },
        Op::Open {
            path: "out/secret".into(),
            access: Access::Write,
            append: false,
            truncate: true,
        },
        Op::Create {
            path: "out/planted".into(),
            mode: 0o644,
            access: Access::Write,
            exclusive: false,
            append: false,
            truncate: false,
        },
        Op::Create {
            path: "secret".into(),
            mode: 0o644,
            access: Access::Write,
            exclusive: false,
            append: false,
            truncate: true,
        },
        Op::Unlink {
            path: "out/secret".into(),
        },
        Op::SetAttr {
            path: "secret".into(),
            h: None,
            mode: None,
            size: Some(0),
            atime: None,
            mtime: None,
        },
        Op::Mkdir {
            path: "out/made".into(),
            mode: 0o755,
        },
        Op::Symlink {
            path: "out/made".into(),
            target: "a.txt".into(),
        },
        Op::Rmdir {
            path: "out/d".into(),
        },
        Op::Rename {
            from: "a.txt".into(),
            to: "out/x".into(),
            noreplace: false,
        },
        Op::Rename {
            from: "out/secret".into(),
            to: "x".into(),
            noreplace: false,
        },
        Op::Link {
            from: "a.txt".into(),
            to: "out/x".into(),
        },
        Op::Link {
            from: "out/secret".into(),
            to: "x".into(),
        },
    ] {
        let reply = ask(s, op.clone());
        assert!(matches!(reply, Reply::Failed { .. }), "{op:?}: {reply:?}");
    }
    assert_eq!(
        std::fs::read(f.outside.join("secret")).unwrap(),
        b"keep out"
    );
    assert_eq!(names_in(&f.outside), ["d", "secret"]);
    assert_eq!(list(s, ""), ["a.txt", "out", "secret", "sub"]);
    // A hard link of a link is another link, never another name for what it names.
    match ask(
        s,
        Op::Link {
            from: "secret".into(),
            to: "copy".into(),
        },
    ) {
        Reply::Failed { .. } => assert!(std::fs::symlink_metadata(f.root.join("copy")).is_err()),
        reply => {
            assert!(matches!(reply, Reply::Attr { attr } if attr.kind == Kind::Link));
            assert_eq!(attr(s, "copy").kind, Kind::Link);
        }
    }
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(f.outside.join("secret")).unwrap().nlink(),
        1
    );
    // The link itself goes, not what it names.
    assert_eq!(
        ask(
            s,
            Op::Unlink {
                path: "secret".into()
            }
        ),
        Reply::Done
    );
    assert!(f.outside.join("secret").exists());
    // A link made in the env is text too, whatever it names; Windows makes none.
    let make = Op::Symlink {
        path: "etc".into(),
        target: "/etc/hosts".into(),
    };
    if cfg!(windows) {
        assert_eq!(failed(s, make), Errno::Perm);
        return;
    }
    assert!(matches!(
        ask(
            s,
            Op::Symlink {
                path: "etc".into(),
                target: "/etc/hosts".into()
            }
        ),
        Reply::Attr { attr } if attr.kind == Kind::Link
    ));
    assert_eq!(
        std::fs::read_link(f.root.join("etc")).unwrap(),
        Path::new("/etc/hosts")
    );
}

/// `ops` answered on a thread of their own, or a panic once `what` took longer than an
/// answer could.
#[cfg(unix)]
fn within(what: &str, ops: impl FnOnce() + Send + 'static) {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        ops();
        let _ = tx.send(());
    });
    match rx.recv_timeout(Duration::from_secs(10)) {
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("{what}: blocked"),
        Err(mpsc::RecvTimeoutError::Disconnected) => panic!("{what}: failed"),
        Ok(()) => {}
    }
}

#[cfg(unix)]
#[test]
fn a_fifo_is_listed_and_never_opened() {
    let f = fixture(false);
    let pipe = std::ffi::CString::new(f.root.join("pipe").to_string_lossy().as_bytes()).unwrap();
    // SAFETY: a valid C string.
    assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o644) }, 0);
    let s = Arc::new(f.server);
    within("a FIFO with nobody at its other end", move || {
        assert_eq!(attr(&s, "pipe").kind, Kind::Fifo);
        assert!(list(&s, "").contains(&"pipe".to_string()));
        for access in [Access::Read, Access::Write] {
            let open = Op::Open {
                path: "pipe".into(),
                access,
                append: false,
                truncate: false,
            };
            assert_eq!(failed(&s, open), Errno::Access);
        }
        let create = Op::Create {
            path: "pipe".into(),
            mode: 0o644,
            access: Access::Read,
            exclusive: false,
            append: false,
            truncate: false,
        };
        assert_eq!(failed(&s, create), Errno::Access);
        let cut = Op::SetAttr {
            path: "pipe".into(),
            h: None,
            mode: None,
            size: Some(0),
            atime: None,
            mtime: None,
        };
        assert_eq!(failed(&s, cut), Errno::Inval);
        let into = Op::Stat {
            path: "pipe/x".into(),
        };
        assert_eq!(failed(&s, into), Errno::NotDir);
    });
}

/// A folder on the path swapped for a link to outside, again and again while the server
/// answers through it: each answer is the folder's or a failure, never what is outside.
/// Windows won't move a folder while a file in it is open, which the swap needs.
#[cfg(unix)]
#[test]
fn a_folder_swapped_for_a_link_mid_walk_never_leads_out() {
    let f = fixture(false);
    std::fs::write(f.outside.join("b.txt"), "keep out").unwrap();
    link(&f.outside, &f.root.join("sub.link"));
    let root = f.root.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let swapper = std::thread::spawn({
        let stop = stop.clone();
        move || {
            let (sub, dir, link) = (
                root.join("sub"),
                root.join("sub.dir"),
                root.join("sub.link"),
            );
            while !stop.load(Ordering::SeqCst) {
                for (out, into) in [(&dir, &link), (&link, &dir)] {
                    std::fs::rename(&sub, out).unwrap();
                    std::fs::rename(into, &sub).unwrap();
                }
            }
        }
    });
    let s = &f.server;
    let until = Instant::now() + Duration::from_secs(1);
    while Instant::now() < until {
        let read = Op::Open {
            path: "sub/b.txt".into(),
            access: Access::Read,
            append: false,
            truncate: false,
        };
        if let Reply::Opened { h, .. } = ask(s, read) {
            let (_, bytes) = s.answer(
                &Op::Read {
                    h,
                    offset: 0,
                    len: 64,
                },
                &[],
            );
            assert_eq!(bytes, b"b");
            ask(s, Op::Close { h });
        }
        if let Reply::Opened { h, .. } = ask(s, Op::OpenDir { path: "sub".into() })
            && let Reply::Entries { entries, .. } = ask(s, Op::ReadDir { h, from: 0 })
        {
            assert!(entries.iter().all(|e| e.name != "secret"), "{entries:?}");
        }
        let plant = Op::Create {
            path: "sub/planted".into(),
            mode: 0o644,
            access: Access::Write,
            exclusive: true,
            append: false,
            truncate: false,
        };
        if let Reply::Opened { h, .. } = ask(s, plant) {
            ask(s, Op::Close { h });
        }
        assert!(!f.outside.join("planted").exists());
    }
    stop.store(true, Ordering::SeqCst);
    swapper.join().unwrap();
    assert_eq!(std::fs::read(f.outside.join("b.txt")).unwrap(), b"keep out");
}

/// A request of each kind, each path it names `a.txt`.
fn one_of_each() -> Vec<Op> {
    let p = || "a.txt".to_string();
    vec![
        Op::Hello { v: 1 },
        Op::Stat { path: p() },
        Op::FStat { h: 1 },
        Op::OpenDir { path: p() },
        Op::ReadDir { h: 1, from: 0 },
        Op::Open {
            path: p(),
            access: Access::ReadWrite,
            append: false,
            truncate: true,
        },
        Op::Create {
            path: p(),
            mode: 0o644,
            access: Access::Write,
            exclusive: false,
            append: false,
            truncate: true,
        },
        Op::Read {
            h: 1,
            offset: 0,
            len: 1,
        },
        Op::Write { h: 1, offset: 0 },
        Op::Sync { h: 1 },
        Op::Close { h: 1 },
        Op::SetAttr {
            path: p(),
            h: None,
            mode: Some(0o600),
            size: Some(0),
            atime: Some(SetTime::Now),
            mtime: None,
        },
        Op::Mkdir {
            path: p(),
            mode: 0o755,
        },
        Op::Unlink { path: p() },
        Op::Rmdir { path: p() },
        Op::Rename {
            from: p(),
            to: p(),
            noreplace: false,
        },
        Op::Symlink {
            path: p(),
            target: p(),
        },
        Op::Readlink { path: p() },
        Op::Link { from: p(), to: p() },
        Op::StatFs,
    ]
}

/// Each path `op` names, to be set. A kind of request added needs its arm here, and its
/// request in [`one_of_each`].
fn paths_in(op: &mut Op) -> Vec<&mut String> {
    match op {
        Op::Stat { path }
        | Op::OpenDir { path }
        | Op::Open { path, .. }
        | Op::Create { path, .. }
        | Op::SetAttr { path, .. }
        | Op::Mkdir { path, .. }
        | Op::Unlink { path }
        | Op::Rmdir { path }
        | Op::Symlink { path, .. }
        | Op::Readlink { path } => vec![path],
        Op::Rename { from, to, .. } | Op::Link { from, to } => vec![from, to],
        Op::Hello { .. }
        | Op::FStat { .. }
        | Op::ReadDir { .. }
        | Op::Read { .. }
        | Op::Write { .. }
        | Op::Sync { .. }
        | Op::Close { .. }
        | Op::StatFs => Vec::new(),
    }
}

#[test]
fn a_path_names_only_what_is_under_the_folder() {
    let f = fixture(false);
    let s = &f.server;
    let long = "x".repeat(mount::NAME_MAX + 1);
    let bad = [
        ".",
        "..",
        "../outside/planted",
        "sub/../../outside/planted",
        "sub/./b.txt",
        "/etc/hosts",
        "a//b",
        "sub/",
        "a.txt/..namedfork/rsrc",
        "a\0b",
        &long,
    ];
    for op in one_of_each() {
        for i in 0..paths_in(&mut op.clone()).len() {
            for path in bad {
                let mut asked = op.clone();
                *paths_in(&mut asked).swap_remove(i) = path.to_string();
                assert!(asked.paths().contains(&path), "{asked:?}");
                assert_eq!(failed(s, asked.clone()), Errno::Inval, "{asked:?}");
            }
        }
    }
    assert_eq!(names_in(&f.outside), ["secret"]);
    assert_eq!(
        std::fs::read(f.outside.join("secret")).unwrap(),
        b"keep out"
    );
    assert_eq!(list(s, ""), ["a.txt", "sub"]);
    assert_eq!(read_all(s, "a.txt"), b"hello");
    assert_eq!(
        failed(
            s,
            Op::Unlink {
                path: String::new()
            }
        ),
        Errno::Busy
    );
    assert_eq!(attr(s, "").kind, Kind::Dir);
}

#[test]
fn times_keep_their_nanoseconds_and_inodes_stay() {
    let f = fixture(false);
    let s = &f.server;
    // Windows keeps a time to its 100 ns.
    let at = Time {
        s: 1_700_000_000,
        ns: 123_456_700,
    };
    let Reply::Attr { attr: set } = ask(
        s,
        Op::SetAttr {
            path: "a.txt".into(),
            h: None,
            mode: Some(0o755),
            size: None,
            atime: None,
            mtime: Some(SetTime::At(at)),
        },
    ) else {
        panic!("no attr");
    };
    assert_eq!(set.mtime, at);
    assert_eq!(set.perm, 0o755);
    assert_eq!(attr(s, "a.txt").ino, set.ino);
    assert_eq!(attr(s, "a.txt").mtime, at);
    #[cfg(unix)]
    {
        let meta = std::fs::symlink_metadata(f.root.join("a.txt")).unwrap();
        assert_eq!(meta.mtime_nsec(), 123_456_700);
        assert_eq!(set.ino, meta.ino());
    }
    let Reply::Attr { attr: cut } = ask(
        s,
        Op::SetAttr {
            path: "a.txt".into(),
            h: None,
            mode: None,
            size: Some(2),
            atime: None,
            mtime: None,
        },
    ) else {
        panic!("no attr");
    };
    assert_eq!(cut.size, 2);
    assert_eq!(read_all(s, "a.txt"), b"he");
}

#[test]
fn setuid_setgid_and_sticky_never_reach_this_machine() {
    let f = fixture(false);
    let s = &f.server;
    let h = opened(ask(
        s,
        Op::Create {
            path: "run".into(),
            mode: 0o4755,
            access: Access::Write,
            exclusive: true,
            append: false,
            truncate: false,
        },
    ));
    assert_eq!(attr(s, "run").perm, 0o755);
    let by_handle = Op::SetAttr {
        path: "run".into(),
        h: Some(h),
        mode: Some(0o2755),
        size: None,
        atime: None,
        mtime: None,
    };
    assert!(matches!(ask(s, by_handle), Reply::Attr { attr } if attr.perm == 0o755));
    ask(s, Op::Close { h });
    let by_name = Op::SetAttr {
        path: "a.txt".into(),
        h: None,
        mode: Some(0o6755),
        size: None,
        atime: None,
        mtime: None,
    };
    assert!(matches!(ask(s, by_name), Reply::Attr { attr } if attr.perm == 0o755));
    assert_eq!(attr(s, "a.txt").perm, 0o755);
    let mkdir = Op::Mkdir {
        path: "tmp".into(),
        mode: 0o1777,
    };
    assert!(matches!(ask(s, mkdir), Reply::Attr { attr } if attr.perm & 0o7000 == 0));
    #[cfg(unix)]
    for name in ["run", "a.txt", "tmp"] {
        let mode = std::fs::metadata(f.root.join(name)).unwrap().mode();
        assert_eq!(mode & 0o7000, 0, "{name}");
    }
}

#[test]
fn an_open_file_answers_once_no_name_leads_to_it() {
    let f = fixture(false);
    let s = &f.server;
    let h = opened(ask(
        s,
        Op::Open {
            path: "a.txt".into(),
            access: Access::Read,
            append: false,
            truncate: false,
        },
    ));
    assert_eq!(
        ask(
            s,
            Op::Unlink {
                path: "a.txt".into()
            }
        ),
        Reply::Done
    );
    assert!(matches!(ask(s, Op::FStat { h }), Reply::Attr { attr } if attr.size == 5));
    let (_, bytes) = s.answer(
        &Op::Read {
            h,
            offset: 1,
            len: 2,
        },
        &[],
    );
    assert_eq!(bytes, b"el");
}

#[test]
fn descriptors_stay_within_budget_and_open_again_where_the_file_went() {
    let f = fixture(false);
    let s = &f.server;
    let n = FD_BUDGET + 50;
    for i in 0..n {
        std::fs::write(f.root.join(format!("sub/f{i}")), i.to_string()).unwrap();
    }
    let hs: Vec<u64> = (0..n)
        .map(|i| {
            opened(ask(
                s,
                Op::Open {
                    path: format!("sub/f{i}"),
                    access: Access::Read,
                    append: false,
                    truncate: false,
                },
            ))
        })
        .collect();
    assert!(s.handles().fds <= FD_BUDGET);
    let read = |h: u64| {
        let (reply, bytes) = s.answer(
            &Op::Read {
                h,
                offset: 0,
                len: 16,
            },
            &[],
        );
        assert_eq!(reply, Reply::Data, "{h}");
        String::from_utf8(bytes).unwrap()
    };
    // The first ones were closed to keep within the budget: each opens again.
    assert_eq!(read(hs[0]), "0");
    let rename = Op::Rename {
        from: "sub".into(),
        to: "moved".into(),
        noreplace: false,
    };
    assert_eq!(ask(s, rename), Reply::Done);
    assert_eq!(read(hs[1]), "1");
    assert_eq!(
        ask(
            s,
            Op::Unlink {
                path: "moved/f2".into()
            }
        ),
        Reply::Done
    );
    assert_eq!(read(hs[2]), "2");
    // Another file put where one was is never taken for it.
    std::fs::remove_file(f.root.join("moved/f3")).unwrap();
    std::fs::write(f.root.join("moved/f3"), "planted").unwrap();
    let (reply, _) = s.answer(
        &Op::Read {
            h: hs[3],
            offset: 0,
            len: 16,
        },
        &[],
    );
    assert_eq!(reply, Errno::Stale.into());
    assert!(s.handles().fds <= FD_BUDGET);
}

#[test]
fn a_read_only_folder_answers_reads_and_refuses_the_rest() {
    let f = fixture(true);
    let s = &f.server;
    assert_eq!(read_all(s, "a.txt"), b"hello");
    assert_eq!(list(s, "sub"), ["b.txt"]);
    for op in [
        Op::Open {
            path: "a.txt".into(),
            access: Access::ReadWrite,
            append: false,
            truncate: false,
        },
        Op::Unlink {
            path: "a.txt".into(),
        },
        Op::Mkdir {
            path: "d".into(),
            mode: 0o755,
        },
    ] {
        assert_eq!(failed(s, op), Errno::RoFs);
    }
    assert_eq!(std::fs::read(f.root.join("a.txt")).unwrap(), b"hello");
}

#[test]
fn a_long_listing_comes_in_pages() {
    let f = fixture(false);
    for i in 0..PAGE_MAX + 5 {
        std::fs::write(f.root.join(format!("sub/{i}")), "").unwrap();
    }
    let s = &f.server;
    let h = opened(ask(s, Op::OpenDir { path: "sub".into() }));
    let Reply::Entries { entries, end } = ask(s, Op::ReadDir { h, from: 0 }) else {
        panic!()
    };
    assert_eq!((entries.len(), end), (PAGE_MAX, false));
    let Reply::Entries { entries, end } = ask(
        s,
        Op::ReadDir {
            h,
            from: PAGE_MAX as u64,
        },
    ) else {
        panic!()
    };
    assert_eq!((entries.len(), end), (6, true));
    ask(s, Op::Close { h });
    assert_eq!(failed(s, Op::ReadDir { h, from: 0 }), Errno::BadF);
}

#[test]
fn the_stream_answers_each_request_by_id_and_ends_with_the_client() {
    let f = fixture(false);
    let mut asked = Vec::new();
    mount::write_frame(
        &mut asked,
        &Request {
            id: 1,
            op: Op::Hello { v: 7 },
        },
        &[],
    )
    .unwrap();
    for id in 2..20 {
        let op = Op::Stat {
            path: if id % 2 == 0 { "a.txt" } else { "nope" }.into(),
        };
        mount::write_frame(&mut asked, &Request { id, op }, &[]).unwrap();
    }
    let answered = Arc::new(Mutex::new(Vec::new()));
    struct Out(Arc<Mutex<Vec<u8>>>);
    impl Write for Out {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serve(&f.server, &asked[..], Out(answered.clone())).unwrap();
    let out = answered.lock().unwrap().clone();
    let mut r = &out[..];
    let mut buf = Vec::new();
    let mut got = HashMap::new();
    while let Some(frame) = mount::read_frame(&mut r, &mut buf).unwrap() {
        let resp = frame.response().unwrap();
        got.insert(resp.id, resp.reply);
    }
    assert!(matches!(got[&1], Reply::Hello { v, .. } if v == mount::VERSION));
    for id in 2..20 {
        let ok = matches!(got[&id], Reply::Attr { .. });
        assert_eq!(ok, id % 2 == 0, "{id}");
    }
}

#[test]
fn a_change_made_here_is_told_to_the_client() {
    let f = fixture(false);
    let (from, mut asked) = std::io::pipe().unwrap();
    let (mut answers, to) = std::io::pipe().unwrap();
    let (done, quit) = mpsc::channel::<()>();
    std::thread::scope(|s| {
        s.spawn(|| serve(&f.server, from, to).unwrap());
        let hello = Request {
            id: 1,
            op: Op::Hello { v: 1 },
        };
        mount::write_frame(&mut asked, &hello, &[]).unwrap();
        // The client leaves when the notice came, or after long enough without it.
        s.spawn(move || {
            let _ = quit.recv_timeout(Duration::from_secs(20));
            drop(asked);
        });
        let mut buf = Vec::new();
        let mut next = || {
            let frame = mount::read_frame(&mut answers, &mut buf).unwrap()?;
            Some(frame.response().unwrap())
        };
        let first = next().unwrap();
        assert_eq!(
            first.reply,
            Reply::Hello {
                v: 1,
                watching: true
            }
        );
        std::fs::write(f.root.join("sub/new.txt"), "n").unwrap();
        let told = std::iter::from_fn(&mut next).find(|r| {
            matches!(&r.reply, Reply::Changed { paths } if paths.iter().any(|p| p == "sub/new.txt"))
        });
        done.send(()).unwrap();
        let told = told.expect("the change was told");
        assert_eq!(told.id, mount::NOTICE);
        while next().is_some() {}
    });
}

#[test]
fn what_the_env_changes_is_not_told_back_to_it_but_a_change_here_after_is() {
    let f = fixture(false);
    let (from, mut asked) = std::io::pipe().unwrap();
    let (mut answers, to) = std::io::pipe().unwrap();
    std::thread::scope(|s| {
        s.spawn(|| serve(&f.server, from, to).unwrap());
        let mut buf = Vec::new();
        let mut told: Vec<String> = Vec::new();
        let mut id = 0;
        // The answer to `op`, every notice before it kept in `told`.
        let mut ask = |op: Op, data: &[u8], told: &mut Vec<String>| -> Reply {
            id += 1;
            mount::write_frame(&mut asked, &Request { id, op }, data).unwrap();
            loop {
                let frame = mount::read_frame(&mut answers, &mut buf).unwrap().unwrap();
                let r = frame.response().unwrap();
                match r.reply {
                    Reply::Changed { paths } if r.id == mount::NOTICE => told.extend(paths),
                    _ if r.id == mount::NOTICE => {}
                    reply => break reply,
                }
            }
        };
        let hello = ask(Op::Hello { v: 1 }, &[], &mut told);
        assert!(matches!(hello, Reply::Hello { watching: true, .. }));
        let create = Op::Create {
            path: "sub/mine.txt".into(),
            mode: 0o644,
            access: Access::Write,
            exclusive: true,
            append: false,
            truncate: false,
        };
        let h = opened(ask(create, &[], &mut told));
        ask(Op::Write { h, offset: 0 }, b"abc", &mut told);
        ask(Op::Close { h }, &[], &mut told);
        let mkdir = Op::Mkdir {
            path: "sub/mine-dir".into(),
            mode: 0o755,
        };
        ask(mkdir, &[], &mut told);
        std::thread::sleep(Duration::from_millis(300));
        // Until `path` is told, a stat a time so notices are read.
        let mut until_told = |path: &str, told: &mut Vec<String>| {
            let start = Instant::now();
            while !told.iter().any(|p| p == path) {
                assert!(start.elapsed() < Duration::from_secs(20), "{path} untold");
                ask(Op::Stat { path: "".into() }, &[], told);
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        std::fs::write(f.root.join("sub/theirs.txt"), "t").unwrap();
        until_told("sub/theirs.txt", &mut told);
        assert!(
            !told
                .iter()
                .any(|p| p == "sub/mine.txt" || p == "sub/mine-dir"),
            "{told:?}"
        );
        // FSEvents tells of a write as the file closes.
        std::fs::OpenOptions::new()
            .append(true)
            .open(f.root.join("sub/mine.txt"))
            .unwrap()
            .write_all(b"d")
            .unwrap();
        until_told("sub/mine.txt", &mut told);
        drop(asked);
    });
}

#[test]
fn once_a_folder_goes_unwatched_the_client_is_told_it_lost_track_every_second() {
    let at = Path::new("/served");
    let (tx, seen) = mpsc::channel();
    let ended = AtomicBool::new(false);
    let told = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        let (ended, told) = (&ended, &told);
        s.spawn(move || {
            tell(
                at,
                &seen,
                ended,
                |_| true,
                |r| {
                    told.lock().unwrap().push((Instant::now(), r));
                    Ok(())
                },
            );
        });
        tx.send(Seen::Changed(at.join("a.txt"))).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        tx.send(Seen::Blind).unwrap();
        std::thread::sleep(Duration::from_millis(2600));
        ended.store(true, Ordering::SeqCst);
    });
    let told = told.into_inner().unwrap();
    assert_eq!(
        told[0].1,
        Reply::Changed {
            paths: vec!["a.txt".into()]
        }
    );
    let lost: Vec<Instant> = told[1..]
        .iter()
        .map(|(t, r)| {
            assert_eq!(*r, Reply::LostTrack);
            *t
        })
        .collect();
    assert!(lost.len() >= 3, "{lost:?}");
    assert!(
        lost.windows(2)
            .all(|w| w[1] - w[0] < Duration::from_millis(1400))
    );
}

#[test]
fn a_path_seen_is_told_only_as_one_under_the_folder() {
    let at = Path::new("/home/u/served");
    let rel = |p: &str| relative(at, Path::new(p));
    assert_eq!(rel("/home/u/served/a/b.txt").as_deref(), Some("a/b.txt"));
    assert_eq!(rel("/home/u/served").as_deref(), Some(""));
    assert_eq!(rel("/home/u/other/a"), None);
    assert_eq!(rel("/home/u/served/a/..namedfork/rsrc"), None);
}
