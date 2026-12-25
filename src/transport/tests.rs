use std::io::{BufRead, BufReader};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixListener;
use std::thread::{self, JoinHandle};

use serde_json::json;
use tempfile::TempDir;

use super::*;

const MOMENT: Duration = Duration::from_millis(30);
/// Longer than any of this takes.
const LONG: Duration = Duration::from_secs(20);

fn request(id: u64) -> Request<'static> {
    Request {
        v: crate::proto::PROTO_V,
        id,
        cmd: "ping",
        args: None,
        tok: None,
        prog: None,
        from: None,
    }
}

/// A connection, and a bridge that does `serve` with its end of it.
fn served(serve: impl FnOnce(UnixStream) + Send + 'static) -> (Conn, TempDir, JoinHandle<()>) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("s");
    let listener = UnixListener::bind(&socket).unwrap();
    let conn = Conn::connect(&socket, Duration::ZERO).unwrap();
    let bridge = thread::spawn(move || serve(listener.accept().unwrap().0));
    (conn, dir, bridge)
}

/// The next request's id.
fn asked(from: &mut impl BufRead) -> u64 {
    let mut line = String::new();
    from.read_line(&mut line).unwrap();
    let r: serde_json::Value = serde_json::from_str(&line).unwrap();
    r["id"].as_u64().unwrap()
}

fn said(r: Result<Response>) -> String {
    match r {
        Err(Error::Bridge(m)) => m,
        other => panic!("no error of the bridge's: {other:?}"),
    }
}

#[test]
fn an_endpoint_is_whole_or_none() {
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("endpoint");
    assert!(EndpointFile::read(&file).is_none());
    let whole =
        json!({"pid": 7, "api": 11, "build": "b", "bridge": "gd-bridge/1", "socket": "/r/s",
                       "token": "t0", "started": 5, "gui": true})
        .to_string();
    std::fs::write(&file, &whole).unwrap();
    let e = EndpointFile::read(&file).unwrap();
    assert_eq!((e.pid, e.api, e.started, e.gui), (7, 11, 5, true));
    assert_eq!(
        (e.bridge.as_str(), e.socket.as_path()),
        ("gd-bridge/1", Path::new("/r/s"))
    );
    assert_eq!(e.token.as_deref(), Some("t0"));
    for cut in [
        "",
        "{",
        &whole[..whole.len() - 1],
        "{\"pid\": 7}",
        "{\"pid\": -7, \"api\": 11, \"socket\": \"/r/s\"}",
    ] {
        std::fs::write(&file, cut).unwrap();
        assert!(EndpointFile::read(&file).is_none(), "{cut}");
    }
    std::fs::write(&file, r#"{"pid": 7, "api": 11, "socket": "/r/s"}"#).unwrap();
    let e = EndpointFile::read(&file).unwrap();
    assert!(!e.gui && e.token.is_none() && e.bridge.is_empty());
}

#[test]
fn bytes_past_a_reply_are_the_next_ones() {
    let (mut conn, _dir, bridge) = served(|s| {
        let mut lines = BufReader::new(&s);
        assert_eq!(asked(&mut lines), 1);
        // the second reply before its request, and in two parts
        (&s).write_all(b"{\"id\":1,\"ok\":true}\n{\"id\":2,\"ok\":true,\"da")
            .unwrap();
        assert_eq!(asked(&mut lines), 2);
        (&s).write_all(b"ta\":\"two\"}\n").unwrap();
    });
    for id in [1, 2] {
        let r = conn.round_trip(&request(id), Some(LONG)).unwrap();
        assert_eq!(r.id, id);
        let data = r.into_data().unwrap();
        assert_eq!(data, if id == 1 { json!({}) } else { json!("two") });
    }
    bridge.join().unwrap();
}

#[test]
fn the_time_is_for_the_whole_reply() {
    // each part comes in time, the end never does
    let (mut conn, _dir, bridge) = served(|mut s| {
        while s.write_all(b" ").is_ok() {
            thread::sleep(MOMENT / 10);
        }
    });
    let t = Instant::now();
    match conn.round_trip(&request(1), Some(MOMENT)) {
        Err(Error::Timeout(m)) => assert_eq!(
            m,
            "no reply in 30ms: the job may still be running in the bridge"
        ),
        other => panic!("{other:?}"),
    }
    assert!(t.elapsed() >= MOMENT && t.elapsed() < LONG);
    drop(conn);
    bridge.join().unwrap();
}

#[test]
fn a_request_nobody_reads_takes_no_longer() {
    let (mut conn, _dir, bridge) = served(|s| {
        // only gd's hanging up ends this
        assert!(wait::ready(s.as_fd(), 0, Deadline::after(Some(LONG))).unwrap());
    });
    let big = json!("x".repeat(8 << 20));
    let mut r = request(1);
    r.args = Some(&big);
    let e = conn.round_trip(&r, Some(MOMENT));
    assert!(matches!(e, Err(Error::Timeout(_))), "{e:?}");
    drop(conn);
    bridge.join().unwrap();
}

#[test]
fn a_reply_cut_off_is_a_closed_connection() {
    for part in ["", "{\"id\":1,\"ok\":tr", "{\"id\":1,\"ok\":true}"] {
        let (mut conn, _dir, bridge) = served(move |mut s| {
            asked(&mut BufReader::new(&s));
            s.write_all(part.as_bytes()).unwrap();
        });
        let m = said(conn.round_trip(&request(1), None));
        assert!(
            m.contains("without a reply") && m.contains("gd status"),
            "{part}: {m}"
        );
        bridge.join().unwrap();
        // and it stays closed
        said(conn.round_trip(&request(2), None));
    }
}

#[test]
fn an_answer_counts_though_the_bridge_closes() {
    // with a request unread, which the system says before the end
    let (mut conn, _dir, bridge) = served(|mut s| {
        s.write_all(b"{\"id\":0,\"ok\":false}\n").unwrap();
        let sent = wait::ready(s.as_fd(), libc::POLLIN, Deadline::after(Some(LONG)));
        assert!(sent.unwrap());
    });
    assert_eq!(conn.round_trip(&request(1), Some(LONG)).unwrap().id, 0);
    bridge.join().unwrap();
}

#[test]
fn an_answer_to_half_a_request_counts() {
    // more than the socket holds, so the rest meets a closed connection
    let (mut conn, _dir, bridge) = served(|mut s| {
        s.read_exact(&mut [0; 64]).unwrap();
        s.write_all(b"{\"id\":0,\"ok\":false}\n").unwrap();
    });
    let big = json!("x".repeat(8 << 20));
    let mut r = request(1);
    r.args = Some(&big);
    assert_eq!(conn.round_trip(&r, Some(LONG)).unwrap().id, 0);
    bridge.join().unwrap();
}

#[test]
fn what_is_no_reply_is_malformed() {
    let (mut conn, _dir, bridge) = served(|mut s| {
        asked(&mut BufReader::new(&s));
        s.write_all(b"BRIDGE_READY\n").unwrap();
    });
    let m = said(conn.round_trip(&request(1), Some(LONG)));
    assert!(m.starts_with("malformed bridge response: "), "{m}");
    bridge.join().unwrap();
}

#[test]
fn a_big_reply_comes_whole() {
    const SIZE: usize = 20 << 20;
    let (mut conn, _dir, bridge) = served(|mut s| {
        asked(&mut BufReader::new(&s));
        let text = "x".repeat(SIZE);
        s.write_all(format!("{{\"id\":1,\"ok\":true,\"data\":\"{text}\"}}\n").as_bytes())
            .unwrap();
    });
    let r = conn.round_trip(&request(1), Some(LONG)).unwrap();
    assert_eq!(r.into_data().unwrap().as_str().map(str::len), Some(SIZE));
    assert!(conn.buf.is_empty() && conn.buf.capacity() <= CHUNK);
    bridge.join().unwrap();
}

#[test]
fn no_socket_fails_at_once() {
    let d = tempfile::tempdir().unwrap();
    let t = Instant::now();
    let long = "x".repeat(200);
    for name in ["none", &long, ""] {
        let path = if name.is_empty() {
            PathBuf::new()
        } else {
            d.path().join(name)
        };
        match Conn::connect(&path, LONG).err() {
            Some(Error::Bridge(m)) => assert!(!m.contains("tried"), "{m}"),
            other => panic!("{other:?}"),
        }
    }
    assert!(t.elapsed() < LONG);
}

#[test]
fn a_bridge_that_does_not_listen_is_tried_again() {
    let d = tempfile::tempdir().unwrap();
    let (socket, next) = (d.path().join("s"), d.path().join("next"));
    drop(UnixListener::bind(&socket).unwrap());
    let t = Instant::now();
    match Conn::connect(&socket, MOMENT).err() {
        Some(Error::Bridge(m)) => assert!(
            m.contains("refused") && m.contains("(tried for 0.0 s)"),
            "{m}"
        ),
        other => panic!("{other:?}"),
    }
    assert!(t.elapsed() >= MOMENT && t.elapsed() < LONG);
    // it starts meanwhile
    let bridge = thread::spawn({
        let socket = socket.clone();
        move || {
            thread::sleep(MOMENT);
            let l = UnixListener::bind(&next).unwrap();
            std::fs::rename(&next, &socket).unwrap();
            l.accept().unwrap();
        }
    });
    Conn::connect(&socket, LONG).unwrap();
    bridge.join().unwrap();
}

#[test]
fn a_full_queue_is_waited_for_up_to_the_deadline() {
    let d = tempfile::tempdir().unwrap();
    let socket = d.path().join("s");
    let listener = UnixListener::bind(&socket).unwrap();
    // SAFETY: a listening socket's queue made shorter.
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
    let _first = Conn::connect(&socket, Duration::ZERO).unwrap();
    let t = Instant::now();
    assert!(Conn::connect(&socket, MOMENT).is_err());
    assert!(t.elapsed() >= MOMENT && t.elapsed() < LONG);
    let bridge = thread::spawn(move || {
        thread::sleep(MOMENT);
        let _one = listener.accept().unwrap();
        listener.accept().unwrap();
    });
    Conn::connect(&socket, LONG).unwrap();
    bridge.join().unwrap();
}
