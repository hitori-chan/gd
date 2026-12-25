use super::rows::check_fields;
use super::*;
use serde_json::json;

/// List options as written: `PATTERN -f 'size > 10' --limit 5`.
fn opts(line: &str) -> QueryArgs {
    let mut a = QueryArgs::default();
    let mut w = crate::cmds::tools::batch_tokens(line).unwrap().into_iter();
    while let Some(k) = w.next() {
        if k == "--count" {
            a.count = true;
            continue;
        }
        if !k.starts_with('-') {
            a.pattern = Some(k);
            continue;
        }
        let v = w.next().unwrap();
        match k.as_str() {
            "-f" => a.filter.push(v),
            "--fields" => a.fields = Some(v),
            "--sort" => a.sort = Some(v),
            "--limit" => a.limit = Some(v.parse().unwrap()),
            "--start" => a.start = Some(v),
            _ => panic!("{k}"),
        }
    }
    a
}

/// A plan in one line, with a default cap of 1000: what the bridge is
/// asked for | what is left to do here (`cap`: the default cap, a cut
/// list says so).
fn shape(line: &str, field: Option<&str>) -> String {
    let p = Plan::build(&opts(line), Some(1000), field).unwrap();
    let fetch = fetch_to_value(&p.fetch, serde_json::Map::new());
    let mut s: Vec<String> = (fetch.as_object().unwrap().iter())
        .map(|(k, v)| match v {
            Json::Bool(true) => k.clone(),
            Json::String(s) => format!("{k}={s}"),
            v => format!("{k}={v}"),
        })
        .collect();
    s.push("|".into());
    let q = p.post;
    if q.filter.is_some() {
        s.push("filter".into());
    }
    if q.sort.is_some() {
        s.push("sort".into());
    }
    if let Some(l) = q.limit {
        s.push(format!("{}={l}", if q.hint { "cap" } else { "limit" }));
    }
    if q.count_only {
        s.push("count".into());
    }
    s.join(" ")
}

#[test]
fn what_is_fetched_and_what_is_left() {
    let check = |field: Option<&str>, cases: &[(&str, &str)]| -> Vec<String> {
        cases
            .iter()
            .map(|(line, want)| (line, shape(line, field), want))
            .filter(|(_, got, want)| got != *want)
            .map(|(line, got, _)| format!("{line}: {got}"))
            .collect()
    };
    // no field the bridge filters on
    let mut wrong = check(
        None,
        &[
            // the default cap; 0 = all
            ("", "limit=1000 | cap=1000"),
            ("--limit 0", "limit=0 |"),
            ("--limit 25", "limit=25 | limit=25"),
            // a sort sees every row, and never lifts the cap
            ("--sort size --limit 5", "limit=0 | sort limit=5"),
            ("--sort -size --limit 0", "limit=0 | sort"),
            // a count: the bridge's total when nothing here changes
            // which rows there are
            ("--count", "limit=0 count_only | count"),
            ("--count --limit 5", "limit=0 count_only | limit=5 count"),
            ("--start 401000 --limit 2", "limit=2 start=401000 | limit=2"),
        ],
    );
    wrong.extend(check(
        Some("name"),
        &[
            // a filter the bridge's substring match answers exactly:
            // capped there
            ("-f name~PK", "limit=1000 filter=PK | filter cap=1000"),
            (
                "-f name~PK --limit 20",
                "limit=20 filter=PK | filter limit=20",
            ),
            // a superset of the rows: every row of it, the filter here
            (
                "-f name^PK_ --limit 10",
                "limit=0 filter=PK_ | filter limit=10",
            ),
            (
                "-f 'name$PK_' --limit 10",
                "limit=0 filter=PK_ | filter limit=10",
            ),
            (
                "-f 'name~PK AND size>10'",
                "limit=0 filter=PK | filter cap=1000",
            ),
            (
                "-f name~PK -f size>10",
                "limit=0 filter=PK | filter cap=1000",
            ),
            // ls PATTERN: the bridge's field contains it, ANDed with -f
            ("init", "limit=1000 filter=init | filter cap=1000"),
            (
                "init -f 'size > 10'",
                "limit=0 filter=init | filter cap=1000",
            ),
            // a name's `*`: any text; its longest part goes to the bridge
            ("'*hrottl*'", "limit=1000 filter=hrottl | filter cap=1000"),
            ("'AGX*Queue'", "limit=0 filter=Queue | filter cap=1000"),
            ("'*'", "limit=1000 | cap=1000"),
            // nothing to push: every row, unfiltered
            ("-f size>100", "limit=0 | filter cap=1000"),
            ("-f name!=PK", "limit=0 | filter cap=1000"),
            ("-f 'name =~ ^x'", "limit=0 | filter cap=1000"),
            ("'main|init'", "limit=0 | filter cap=1000"),
            ("-f 'NOT name~x'", "limit=0 | filter cap=1000"),
            ("-f comment~x", "limit=0 | filter cap=1000"),
            // the kinds of row a filter can keep
            (
                "-f 'kind = data'",
                r#"limit=0 kinds=["data"] | filter cap=1000"#,
            ),
            (
                "-f 'size > 1' -f 'kind IN [Data, case] OR kind = built'",
                r#"limit=0 kinds=["data","case","built"] | filter cap=1000"#,
            ),
            ("-f 'kind = data OR size > 1'", "limit=0 | filter cap=1000"),
            ("--sort -size", "limit=0 | sort cap=1000"),
            ("--count", "limit=0 count_only | count"),
            (
                "--count -f name~main",
                "limit=0 count_only filter=main | filter count",
            ),
            ("--count -f size>10", "limit=0 | filter count"),
        ],
    ));
    // a string's text holds `*` as itself
    wrong.extend(check(
        Some("value"),
        &[("'*'", "limit=1000 filter=* | filter cap=1000")],
    ));
    assert!(wrong.is_empty(), "{wrong:#?}");
    // an invalid regex fails before anything is fetched
    assert!(Plan::build(&opts(r#"-f 'name=~"foo(bar"'"#), Some(1000), None).is_err());
}

#[test]
fn an_empty_alternative_is_an_error() {
    for p in ["'a|'", "'|a'", "'a||b'", "'(a|)'"] {
        let e = Plan::build(&opts(p), Some(1000), Some("name")).unwrap_err();
        assert!(e.to_string().contains("an empty alternative"), "{p}: {e}");
    }
}

#[test]
fn patterns_that_read_as_regexes() {
    for p in [
        "main|init",
        "^init",
        "start$",
        "(?i)ave",
        "f[0-9]+",
        "a.*b",
        "Ring<.+>",
    ] {
        assert!(is_regex(p), "{p}");
    }
    for p in [
        "-[BKCatacomb writeData:]",
        "+[NSObject new]",
        "operator||",
        "_objc_msgSend$save:",
        "OSObject::release(int)",
        "AGX*Queue",
        "*foo|bar",
        "init",
    ] {
        assert!(!is_regex(p), "{p}");
    }
}

#[test]
fn rows_here_filter_sort_limit_fields() {
    let rows: Vec<Json> = (0..10)
        .map(|i| json!({"id": i, "name": format!("f{i:02}")}))
        .collect();
    let run = |line: &str| {
        let post = Plan::local(&opts(line), None).unwrap();
        Json::from(post.kept(rows.clone(), false, true).unwrap()).to_string()
    };
    // in that order
    assert_eq!(
        run("-f 'id>=5' --sort -id --limit 3 --fields name"),
        r#"[{"name":"f09"},{"name":"f08"},{"name":"f07"}]"#
    );
    // ls PATTERN and -f: both
    let keep = |line: &str| Plan::build(&opts(line), None, Some("name")).unwrap().post;
    let f = keep("init -f 'size > 10'").filter.unwrap();
    for (row, keep) in [
        (json!({"name": "_init", "size": 27}), true),
        (json!({"name": "_init", "size": 5}), false),
        (json!({"name": "main", "size": 50}), false),
    ] {
        assert_eq!(f.keeps(&row).unwrap(), keep, "{row}");
    }
    // `*` in a name: any text, in any case, anywhere in it
    let f = keep("'agx*queue'").filter.unwrap();
    for (name, keep) in [
        ("AGXCommandQueue::submit", true),
        ("IOAGXQueue", true),
        ("QueueAGX", false),
    ] {
        assert_eq!(f.keeps(&json!({"name": name})).unwrap(), keep, "{name}");
    }
    // a count from the bridge's total: the limit applied to it
    let post = keep("--count --limit 5");
    let counts = [1137, 3].map(|t| post.count_from_total(t));
    assert_eq!(counts, ["5\n", "3\n"]);
}

#[test]
fn a_cut_list_says_how_to_go_on() {
    let rows = |n: usize| (0..n).map(|i| json!({ "n": i })).collect::<Vec<_>>();
    // (options, the bridge's field, its rows, it had more, the note)
    for (line, field, n, more, want) in [
        ("", None, 10, false, None),
        ("", None, 25, false, Some("10 of 25 rows: --limit 0 ")),
        ("", None, 10, true, Some("10 rows: --limit 0 ")),
        // cut in the bridge
        ("", Some("name"), 10, true, Some("10 rows: --limit 0 ")),
        // as many as the caller asked for
        ("--limit 5", None, 25, false, None),
        ("--count", None, 25, false, None),
    ] {
        let post = Plan::build(&opts(line), Some(10), field).unwrap().post;
        post.kept(rows(n), more, true).unwrap();
        let said = crate::notes::take();
        match want {
            None => assert!(said.is_empty(), "{line} {n}: {said:?}"),
            Some(w) => assert!(
                said.len() == 1 && said[0].starts_with(w),
                "{line} {n}: {said:?}"
            ),
        }
    }
}

#[test]
fn fields_naming_nothing_is_an_error() {
    let rows = [
        json!({"name": "a", "size": 1}),
        json!({"name": "b", "tags": []}),
    ];
    let check = |f: &[&str]| {
        let f: Vec<String> = f.iter().map(ToString::to_string).collect();
        check_fields(&rows, &f).map_err(|e| e.to_string())
    };
    assert!(check(&["name", "nosuch"]).is_ok() && check(&["tags"]).is_ok());
    assert!(check_fields(&[], &["nosuch".into()]).is_ok());
    let e = check(&["nosuch"]).unwrap_err();
    assert!(e.contains("fields here: name, size, tags"), "{e}");
    let e = check(&["count"]).unwrap_err();
    assert!(e.ends_with("; --count prints the row count"), "{e}");
}

#[test]
fn a_loc_names_its_function_once() {
    let mut rows = vec![
        json!({"from": "1", "function": "main", "loc": "main+0x12"}),
        json!({"to": "2", "function": "msg", "loc": "msg"}),
        json!({"from": "3", "function": "main", "loc": "mainloop+0x4"}),
        json!({"address": "4", "function": "f"}),
    ];
    drop_repeats(&mut rows);
    assert_eq!(rows[0], json!({"from": "1", "loc": "main+0x12"}));
    assert_eq!(rows[1], json!({"to": "2", "loc": "msg"}));
    assert_eq!(rows[2]["function"], "main");
    assert_eq!(rows[3]["function"], "f");
}

#[test]
fn sort_is_total_over_mixed_and_missing_fields() {
    let rows = [
        json!({"v": "zeta"}),
        json!({"v": 3}),
        json!({}),
        json!({"v": "0x10"}),
        json!({"v": true}),
        json!({"v": "0x9"}),
        json!({"v": null}),
        json!({"v": 1.5}),
    ];
    let order = |keys: &str| {
        let r = Order::parse(keys).sort(rows.to_vec());
        Json::from(r.iter().map(|x| x["v"].clone()).collect::<Vec<_>>()).to_string()
    };
    assert_eq!(order("v"), r#"[1.5,3,"0x9","0x10","zeta",true,null,null]"#);
    // descending reverses within a kind; missing stays last
    assert_eq!(order("-v"), r#"[3,1.5,"0x10","0x9","zeta",true,null,null]"#);
    // ties keep the order they came in; a second key breaks them
    let ties: Vec<Json> = [(1, "b"), (0, "x"), (1, "a"), (0, "x")]
        .iter()
        .enumerate()
        .map(|(i, (k, s))| json!({"k": k, "s": s, "i": i}))
        .collect();
    let ids = |keys: &str| -> Vec<u64> {
        (Order::parse(keys).sort(ties.clone()))
            .iter()
            .map(|r| r["i"].as_u64().unwrap())
            .collect()
    };
    assert_eq!(ids("k"), [1, 3, 0, 2]);
    assert_eq!(ids("-k,s"), [2, 0, 1, 3]);
}

#[test]
fn a_sort_between_kinds_and_within_them() {
    let order = |keys: &str, values: Json| {
        let rows = values.as_array().unwrap().iter().map(|v| json!({"v": v}));
        let sorted = Order::parse(keys).sort(rows.collect());
        Json::from(sorted.iter().map(|r| r["v"].clone()).collect::<Vec<_>>()).to_string()
    };
    let mixed =
        json!([null, [2], "b", "00401000", 7, false, "0x9", "B", -1, {"a": 1}, "deadbeef", 7.5]);
    assert_eq!(
        order("v", mixed.clone()),
        r#"[-1,7,7.5,"0x9","00401000","B","b","deadbeef",[2],false,{"a":1},null]"#
    );
    assert_eq!(
        order("-v", mixed),
        r#"[7.5,7,-1,"00401000","0x9","deadbeef","b","B",{"a":1},false,[2],null]"#
    );
    // as doubles these are equal
    let big = json!([
        9_007_199_254_740_993_u64,
        9_007_199_254_740_992_u64,
        u64::MAX,
        i64::MIN
    ]);
    assert_eq!(
        order(" v ,", big),
        "[-9223372036854775808,9007199254740992,9007199254740993,18446744073709551615]"
    );
}

#[test]
fn columns_kept_and_dropped() {
    let row = || json!({"a": 1, "b": 2, "c": 3});
    for (fields, want) in [
        ("c, a,,nosuch,c", r#"{"c":3,"a":1}"#),
        ("-a, c", r#"{"b":2}"#),
        ("-a,-c", r#"{"b":2}"#),
        ("-nosuch", r#"{"a":1,"b":2,"c":3}"#),
    ] {
        assert_eq!(
            project_object(row(), fields).unwrap().to_string(),
            want,
            "{fields}"
        );
    }
    assert_eq!(project_object(json!([1]), "a").unwrap(), json!([1]));
    for fields in ["nosuch", "", " , ", "-"] {
        assert!(
            matches!(project_object(row(), fields), Err(Error::Usage(_))),
            "{fields:?}"
        );
    }
}
