//! The wire protocol: a line of JSON each way, a request and its reply. The
//! other side is `bridge/Server.java`, `Json.java` and `Err.java`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};

use crate::error::{Code, Error, Result, WireError};

/// The shape of a request and a reply.
pub const PROTO_V: u32 = 1;

/// The commands, their arguments and what they answer, as `bridge.Main.API_V`
/// has it: a bridge of another level is restarted.
pub const API_V: u32 = 11;

/// What is asked. Only what there is goes on the wire.
#[derive(Debug, Serialize)]
pub struct Request<'a> {
    pub v: u32,
    pub id: u64,
    pub cmd: &'a str,
    /// An object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args: Option<&'a Json>,
    /// The endpoint's token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tok: Option<&'a str>,
    /// The program it is about; none: the bridge's current one, which no
    /// request changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prog: Option<&'a str>,
    /// Who asks: `jobs` shows it, so a client finds its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<&'a str>,
}

/// What comes back: `data`, or `err`.
#[derive(Debug, Deserialize)]
pub struct Response {
    /// The request's; 0 where the bridge couldn't read one.
    pub id: u64,
    pub ok: bool,
    #[serde(default)]
    data: Option<Json>,
    #[serde(default)]
    err: Option<Failure>,
}

/// An error as the bridge writes it. Its JSON drops what is null, so an
/// exception without a message has no `msg`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Failure {
    code: String,
    msg: Option<String>,
    hints: Vec<String>,
    output: Option<String>,
    at: Vec<ErrAt>,
}

/// A wrong line of the user's code.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ErrAt {
    /// From 1.
    pub line: usize,
    #[serde(default)]
    pub msg: String,
}

impl Response {
    /// Its data (an empty object where it has none), or its error.
    pub fn into_data(self) -> Result<Json> {
        if self.ok {
            return Ok(self.data.unwrap_or_else(|| Json::Object(Map::new())));
        }
        let e = self.err.unwrap_or_default();
        Err(Error::Wire(WireError {
            code: Code::parse(&e.code).unwrap_or(Code::Internal),
            msg: e
                .msg
                .unwrap_or_else(|| "the bridge failed, and didn't say why".into()),
            hints: e.hints,
            output: e.output,
            at: e.at,
            from_bridge: true,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_request_has_only_what_there_is() {
        let mut r = Request {
            v: PROTO_V,
            id: 7,
            cmd: "ping",
            args: None,
            tok: None,
            prog: None,
            from: None,
        };
        let wire = |r: &Request| serde_json::to_value(r).unwrap();
        assert_eq!(wire(&r), json!({"v": 1, "id": 7, "cmd": "ping"}));
        let args = json!({"filter": "crc", "limit": 50});
        r.args = Some(&args);
        r.tok = Some("t0");
        r.prog = Some("kext");
        r.from = Some("gd-1");
        assert_eq!(
            wire(&r),
            json!({"v": 1, "id": 7, "cmd": "ping", "args": args, "tok": "t0",
                   "prog": "kext", "from": "gd-1"})
        );
    }

    fn reply(wire: Json) -> Result<Json> {
        serde_json::from_value::<Response>(wire)
            .unwrap()
            .into_data()
    }

    fn error(wire: Json) -> WireError {
        match reply(wire) {
            Err(Error::Wire(w)) => w,
            other => panic!("no error of the bridge's: {other:?}"),
        }
    }

    #[test]
    fn a_reply_is_its_data() {
        let d = json!({"rows": [1, 2], "count": 2});
        let r = json!({"v": 1, "id": 7, "ok": true, "data": d});
        assert_eq!(reply(r).unwrap(), d);
        let r = json!({"v": 1, "id": 7, "ok": true});
        assert_eq!(reply(r).unwrap(), json!({}));
    }

    #[test]
    fn a_failure_keeps_all_it_says() {
        let e = error(json!({"v": 1, "id": 7, "ok": false, "err": {
            "code": "bad_args", "msg": "no", "hints": ["a", "b"], "output": "1\n",
            "at": [{"line": 3, "msg": "cannot find symbol"}, {"line": 4}]}}));
        assert_eq!((e.code, e.msg.as_str()), (Code::BadArgs, "no"));
        assert_eq!(e.hints, ["a", "b"]);
        assert_eq!(e.output.as_deref(), Some("1\n"));
        assert_eq!((e.at[0].line, e.at[1].line), (3, 4));
        assert_eq!(e.at[0].msg, "cannot find symbol");
        assert!(e.from_bridge);
    }

    #[test]
    fn a_failure_may_say_little() {
        let e = error(json!({"id": 0, "ok": false, "err": {"code": "melted", "msg": "m"}}));
        assert_eq!((e.code, e.msg.as_str()), (Code::Internal, "m"));
        assert!(e.hints.is_empty() && e.at.is_empty() && e.output.is_none());
        for r in [
            json!({"id": 7, "ok": false}),
            json!({"id": 7, "ok": false, "err": {}}),
        ] {
            let e = error(r);
            assert!(e.code == Code::Internal && !e.msg.is_empty() && e.from_bridge);
        }
    }

    #[test]
    fn what_has_no_outcome_is_no_reply() {
        for text in ["{}", "[]", "{\"ok\": true}", "{\"id\": 7}"] {
            assert!(serde_json::from_str::<Response>(text).is_err(), "{text}");
        }
    }
}
