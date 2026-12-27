//! The bridge: its commands, its socket, batches, interrupts.

use std::path::Path;
use std::process::Stdio;

use serde_json::Value as Json;

use crate::harness::*;

#[test]
fn bridge() {
    subject(
        "bridge",
        &["hello"],
        phases![
            wire_contract,
            security,
            batch_and_formats,
            interrupts,
            a_start_goes_on,
            a_killed_bridge_names_its_writes
        ],
    );
}

/// Every bridge command the client sends: the bridge's `help` lists these
/// and no others.
const ENVELOPES: &[&str] = &[
    "addr_info",
    "analyze",
    "annotations",
    "cancel",
    "class_fields",
    "class_slots",
    "classes",
    "comment_delete",
    "comment_set",
    "comments",
    "decompile",
    "decompile_multi",
    "defined_data",
    "delete_program",
    "disasm",
    "external_methods",
    "find_bytes",
    "find_c",
    "find_calls",
    "find_constant",
    "find_crypto",
    "find_instruction",
    "find_string",
    "fingerprints",
    "function",
    "function_create",
    "function_delete",
    "function_noret",
    "function_set_signature",
    "functions",
    "gaps",
    "graph_callees",
    "graph_callers",
    "graph_calls",
    "help",
    "import",
    "java",
    "jobs",
    "memory_map",
    "memory_read",
    "memory_refs",
    "patch_asm",
    "patch_bytes",
    "patch_export",
    "patch_nop",
    "patch_revert",
    "patches",
    "ping",
    "placed",
    "places",
    "program_info",
    "revision",
    "save",
    "script_compile",
    "script_run",
    "shutdown",
    "status",
    "strings",
    "symbol_copy",
    "symbol_delete",
    "symbol_names",
    "symbol_outside",
    "symbol_rename",
    "symbols",
    "tag_add",
    "tag_remove",
    "tags",
    "type_apply",
    "type_create",
    "type_delete",
    "type_field",
    "type_get",
    "types",
    "undo",
    "var_comment",
    "var_rename",
    "var_retype",
    "variables",
    "xrefs_from",
    "xrefs_to",
];

fn wire_contract() {
    // `gd raw` without a command lists the bridge's commands.
    let help = rows(&gd_ok(&["raw"]));
    let bridge: std::collections::BTreeSet<&str> =
        help.iter().filter_map(|r| r["cmd"].as_str()).collect();
    let client: std::collections::BTreeSet<&str> = ENVELOPES.iter().copied().collect();
    assert_eq!(
        bridge, client,
        "the bridge's commands are the client's (a stale bridge, or one side changed alone)"
    );
    let undescribed: Vec<&Json> = help
        .iter()
        .filter(|r| r["desc"].as_str().is_none_or(str::is_empty))
        .collect();
    assert!(
        undescribed.is_empty(),
        "help rows without desc: {undescribed:?}"
    );
    let out = gd_ok(&["raw", "-f", "cmd^find_", "--count"]);
    assert!(
        out.trim().parse::<u32>().is_ok_and(|n| n >= 5),
        "raw -f: {out}"
    );

    // A page that isn't the last says so, whatever fills it.
    for f in ["main", "compute"] {
        gd_ok(&["cmt", "set", f, "of a page"]);
    }
    for cmd in ["comments", "functions", "symbols", "strings"] {
        let page = |limit: usize| {
            let args = format!("{{\"limit\":{limit},\"all\":true}}");
            json_obj(cmd, &gd_ok(&["raw", cmd, &args, "-o", "json"]))
        };
        assert_eq!(page(1)["truncated"], true, "{cmd} --limit 1");
        assert!(page(0)["truncated"].is_null(), "{cmd}, all of it");
    }

    // Help needs no bridge: the menu, a command, a topic.
    let out = gd_ok(&["--help"]);
    assert!(
        out.contains("Program:") && out.contains("\n  fn "),
        "menu: {out}"
    );
    let out = gd_ok(&["help", "xref", "to"]);
    assert!(
        out.contains("Usage: gd xref to") && out.contains("Global options:"),
        "help xref to: {out}"
    );
    assert!(gd_ok(&["help", "filter"]).contains("Operators:"));

    // An unknown command is a usage error; the bridge keeps running.
    let pid = || {
        let ef: Json =
            serde_json::from_str(&std::fs::read_to_string(endpoint_file()).unwrap()).unwrap();
        ef["pid"].as_u64().unwrap()
    };
    let before = pid();
    let (code, _) = gd_err(&["raw", "no_such_cmd", "{}"]);
    assert_eq!(code, Some(2), "unknown command exit status");
    assert_eq!(pid(), before, "an unknown command keeps the bridge");
    // Memory that runs out: said, with how to have more; and it goes on.
    let fill = "var l = new ArrayList<long[]>(); while (true) l.add(new long[1 << 24]);";
    let (_, err) = gd_err(&["java", fill]);
    assert!(
        err.contains("OutOfMemoryError") && err.contains("tip: ") && err.contains("MAXMEM=2G"),
        "{err}"
    );
    assert_eq!(gd_ok(&["java", "1 + 1"]).trim(), "2");
    assert_eq!(pid(), before);

    // Sorting on a field some (or all) rows lack never fails.
    gd_ok(&["fn", "ls", "--sort", "no_such_field"]);
    gd_ok(&["fn", "ls", "--sort", "-signature,name"]);
}

fn security() {
    // Owner-only endpoint; a request without the token is refused.
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    let epf = endpoint_file();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&epf), 0o600, "endpoint file");
    assert_eq!(mode(epf.parent().unwrap()), 0o700, "state dir");
    let ef_text = std::fs::read_to_string(&epf).unwrap();
    let ef: Json = serde_json::from_str(&ef_text).unwrap();
    assert!(
        ef["token"].as_str().is_some_and(|t| t.len() >= 32),
        "token: {ef}"
    );
    assert_eq!(ef["api"], gd::proto::API_V, "endpoint api: {ef}");
    assert!(ef["port"].is_null(), "no TCP listener: {ef}");
    let mut s = std::os::unix::net::UnixStream::connect(ef["socket"].as_str().unwrap()).unwrap();
    s.write_all(b"{\"v\":1,\"id\":7,\"cmd\":\"ping\"}\n")
        .unwrap();
    let mut line = String::new();
    BufReader::new(&s).read_line(&mut line).unwrap();
    let r: Json = serde_json::from_str(&line).unwrap();
    assert!(
        r["ok"] == false && r["err"]["code"] == "unauthorized" && r["id"] == 7,
        "a token-less request: {line}"
    );
    // Many connections at once are no reason to start a second bridge.
    let idle: Vec<_> = (0..100)
        .map(|_| std::os::unix::net::UnixStream::connect(ef["socket"].as_str().unwrap()).unwrap())
        .collect();
    gd_ok(&["info"]);
    assert_eq!(
        std::fs::read_to_string(&epf).unwrap(),
        ef_text,
        "the same bridge"
    );
    drop(idle);
}

fn batch_and_formats() {
    let batch = base().join("batch.txt");
    std::fs::write(
        &batch,
        "# a batch\nfn ls -f name=compute\ngd info --fields program # pasted\n\
         fn ls -f name=compute -o csv\n\
         cmt set main \"batch quoted words\" --kind post\n",
    )
    .unwrap();
    let out = gd_ok(&["batch", batch.to_str().unwrap()]);
    // Each command's output under `# command` (comments are not echoed).
    assert!(
        out.starts_with("# fn ls -f name=compute\n{") && !out.contains("# a batch"),
        "batch headers:\n{out}"
    );
    assert!(out.contains("{\"program\":\"hello\"}"), "batch:\n{out}");
    assert!(
        out.lines()
            .any(|l| l.starts_with("address,") || l.starts_with("name,")),
        "a line's -o csv applies to it:\n{out}"
    );
    let r = first_row(&gd_ok(&["cmt", "ls", "batch quoted words"]));
    assert_eq!(r["kind"], "post", "quoted batch arg: {r}");
    // A failing line stops the batch, said as main says errors.
    std::fs::write(&batch, "fn get no_such_fn_xyz\ninfo\n").unwrap();
    let (_, err) = gd_err(&["batch", batch.to_str().unwrap()]);
    assert!(
        err.contains("error: line 1: ")
            && err.contains("batch stopped at line 1")
            && err.contains("tip: --keep-going"),
        "batch error: {err}"
    );
    let out = gd(&["batch", batch.to_str().unwrap(), "--keep-going"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("\"program\"")
            && err.contains("1 of 2 commands failed: line 1"),
        "batch --keep-going: {err}"
    );

    // The piped default: compact rows, the address and name first.
    let out = ok(
        &["fn", "ls"],
        gd_in(
            &ws(),
            &["fn", "ls", "-f", "name=compute"],
            &[("GD_FORMAT", "auto")],
        ),
    );
    assert_eq!(
        out.split_whitespace().nth(1),
        Some("compute"),
        "compact row: {out}"
    );
    let out = gd_ok(&["fn", "ls", "-o", "csv", "--limit", "3"]);
    assert!(
        out.lines().next().unwrap().contains("address"),
        "csv:\n{out}"
    );
    let out = gd_ok(&["fn", "ls", "--count"]);
    assert!(out.trim().parse::<u64>().is_ok(), "count: {out}");
    assert!(
        !gd_ok(&["fn", "ls", "-o", "ids", "--limit", "3"])
            .trim()
            .is_empty()
    );
}

fn interrupts() {
    // Ctrl-C cancels gd's own job, not another client's running the same
    // command, and gd exits as an interrupted command does. The script
    // never looks at its monitor.
    let script = base().join("E2eWait.java");
    std::fs::write(
        &script,
        "import ghidra.app.script.GhidraScript;\n\
         public class E2eWait extends GhidraScript {\n\
           @Override public void run() throws Exception {\n\
             long end = System.currentTimeMillis() + Long.parseLong(getScriptArgs()[0]);\n\
             while (System.currentTimeMillis() < end) Thread.sleep(20);\n\
             println(\"waited\");\n\
           }\n\
         }\n",
    )
    .unwrap();
    let script = script.to_str().unwrap();
    let wait = |ms: &str| {
        let args = ["script", "run", script, "--", ms];
        spawn(&ws(), &args, &[], Stdio::null())
    };
    // Compiled now, so that each run is one job.
    let args = ["script", "run", script, "--", "0"];
    assert!(gd_ok(&args).contains("waited"));
    let theirs = wait("3000");
    wait_for_jobs(1);
    let ours = wait("60000");
    wait_for_jobs(2);
    let st = first_row(&gd_ok(&["status"]));
    assert!(
        st["client"] == theirs.id() && st["busy"].is_string() && st["queued"] == 1,
        "status says whose job runs: {st}"
    );
    interrupt(ours);
    wait_for_jobs(1);
    let out = theirs.wait_with_output().unwrap();
    assert!(
        ok(&["script", "run"], out).contains("waited"),
        "the other client's job goes on"
    );
    let ours = wait("60000");
    wait_for_jobs(1);
    interrupt(ours);
    wait_for_jobs(0);
}

/// The gd that started a Ghidra is killed: the next one waits for that.
fn a_start_goes_on() {
    let dir = base().join("starts");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(ws().join("hello"), dir.join("hello")).unwrap();
    let run = |args: &[&str]| ok(args, gd_in(&dir, args, &[]));
    run(&["open", "hello", "--no-analyze"]);
    run(&["close"]);
    let mut killed = spawn(&dir, &["info"], &[], Stdio::null());
    let bridges = base().join("state/gd/bridge");
    let started = std::time::Instant::now();
    let pid = loop {
        let all = std::fs::read_dir(&bridges).unwrap().flatten();
        let pid = all
            .filter_map(|b| std::fs::read_to_string(b.path().join("starting")).ok())
            .find(|pid| !pid.is_empty());
        if let Some(pid) = pid {
            break pid;
        }
        assert!(started.elapsed().as_secs() < 60, "no Ghidra starts");
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    killed.kill().unwrap();
    killed.wait().unwrap();
    let out = gd_in(&dir, &["info"], &[]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    ok(&["info"], out);
    assert!(
        err.contains("waiting for the bridge of starts, which is starting"),
        "{err}"
    );
    let all = rows(&run(&["status", "-o", "jsonl"]));
    let its = all.iter().find(|r| r["project"] == "starts");
    assert_eq!(its.unwrap()["pid"].to_string(), pid, "{all:?}");
    run(&["proj", "rm", "starts", "--force"]);
}

/// What no save has when a bridge is killed: named once, by the next gd.
fn a_killed_bridge_names_its_writes() {
    let next = |args: &[&str]| {
        let out = gd(args);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        (ok(args, out), err)
    };
    gd_ok(&["cmt", "set", "compute", "kept"]);
    gd_ok(&["save"]);
    gd_ok(&["cmt", "set", "main", "taken back"]);
    gd_ok(&["undo"]);
    gd_ok(&["sym", "rename", "compute", "lost_one"]);
    gd_ok(&["cmt", "set", "lost_one", "lost too"]);
    let pid = first_row(&gd_ok(&["status"]))["pid"].as_i64().unwrap();
    // SAFETY: a signal to the bridge this subject started.
    unsafe { libc::kill(i32::try_from(pid).unwrap(), libc::SIGKILL) };
    let (out, err) = next(&["cmt", "ls"]);
    assert!(out.contains("kept") && !out.contains("lost too"), "{out}");
    let told = err.lines().find(|l| l.contains("died without saving"));
    let told = told.unwrap_or_else(|| panic!("{err}"));
    let (first, then) = (told.find("lost_one`"), told.find("`Set comment at "));
    assert!(
        told.contains(": 2 writes to make again: `") && first.is_some() && first < then,
        "{told}"
    );
    // one that ends in order leaves nothing to say, saved or not
    gd_ok(&["cmt", "set", "main", "unwanted"]);
    gd_ok(&["close", "--no-save"]);
    let (out, err) = next(&["cmt", "ls"]);
    assert!(!out.contains("unwanted"), "{out}");
    assert!(!err.contains("died"), "{err}");
}
