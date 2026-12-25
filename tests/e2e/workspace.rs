//! Where a command finds its program: .gd.toml, aliases, settings.

use std::os::unix::fs::PermissionsExt;

use crate::harness::*;

#[test]
fn workspace() {
    subject(
        "workspace",
        &["hello"],
        phases![
            aliases_and_settings,
            a_file_changes,
            dot_paths,
            from_elsewhere,
            fail_fast,
            prune
        ],
    );
}

fn aliases_and_settings() {
    gd_ok(&["open", "hello", "--name", "hello2", "--no-analyze"]);
    // A subdirectory finds the workspace.
    let sub = ws().join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let in_sub = |args: &[&str], env: &[(&str, &str)]| ok(args, gd_in(&sub, args, env));
    let d = json_obj("info", &in_sub(&["info", "--fields", "program"], &[]));
    assert_eq!(d["program"], "hello", "from a subdirectory: {d}");
    let row = rows(&in_sub(&["cfg"], &[]))
        .into_iter()
        .find(|r| r["key"] == "project")
        .expect("a project row");
    assert!(
        row["value"] == project()
            && row["source"]
                .as_str()
                .is_some_and(|s| s.ends_with(".gd.toml")),
        "the project's setting: {row}"
    );
    // A local setting keeps the file's [db]; env wins; no unknown settings.
    in_sub(&["cfg", "set", "limit", "2", "--local"], &[]);
    let toml = std::fs::read_to_string(ws().join(".gd.toml")).unwrap();
    assert!(
        toml.contains("limit = 2") && toml.contains("hello = \"hello\""),
        ".gd.toml: {toml}"
    );
    assert_eq!(in_sub(&["cfg", "get", "limit"], &[]).trim(), "2");
    assert_eq!(
        in_sub(&["cfg", "get", "limit"], &[("GD_LIMIT", "9")]).trim(),
        "9"
    );
    // A page cut at the limit says so.
    let out = gd(&["fn", "ls"]);
    assert!(
        rows(&String::from_utf8_lossy(&out.stdout)).len() == 2
            && String::from_utf8_lossy(&out.stderr).contains("[gd] 2 rows: --limit 0 for all"),
        "the default cap"
    );
    in_sub(&["cfg", "unset", "limit", "--local"], &[]);
    let nope = gd_in(&sub, &["cfg", "set", "nope", "1"], &[]);
    assert_eq!(nope.status.code(), Some(2));

    // -d: a file an alias names; a file none does.
    let d = json_obj(
        "info",
        &gd_ok(&["-d", "./hello", "info", "--fields", "program"]),
    );
    assert_eq!(d["program"], "hello", "-d FILE: {d}");
    std::fs::write(ws().join("other.bin"), b"\x7fELF").unwrap();
    let (_, err) = gd_err(&["-d", "other.bin", "info"]);
    assert!(
        err.contains("other.bin is not open in this workspace")
            && err.contains("tip: `gd open other.bin` imports it"),
        "{err}"
    );
    // An alias whose program is gone (a workspace file from elsewhere):
    // opened, it is imported again, under that alias.
    let file = ws().join(".gd.toml");
    let toml = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, format!("{toml}gone = \"hello\"\n")).unwrap();
    let r = rows(&gd_ok(&["ls", "-f", "missing"]));
    assert!(r.len() == 1 && r[0]["name"] == "gone", "ls: {r:?}");
    let d = json_obj("gone", &gd_ok(&["open", "gone", "--no-analyze"]));
    assert!(d["program"] == "gone" && d["analyzed"] == false, "{d}");
    assert!(gd_ok(&["-d", "gone", "fn", "ls"]).contains("main"));
    gd_ok(&["rm", "gone"]);

    // A bad setting is refused, and names what it takes.
    let (code, err) = gd_err(&["cfg", "set", "format", "bogus"]);
    assert!(
        code == Some(2) && err.contains("unknown output format 'bogus'"),
        "{err}"
    );
    // A project reached through a link is the same one: no second bridge.
    let link = base().join("linked");
    std::os::unix::fs::symlink(base().join("projects"), &link).unwrap();
    let args = ["info", "--fields", "program"];
    let out = gd_in(&ws(), &args, &[("GD_PROJECTS_DIR", link.to_str().unwrap())]);
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("starting the bridge"),
        "the running bridge serves it"
    );
    ok(&args, out);

    // Aliases: `default` is [db]'s, one alias one file, no name Ghidra or
    // -d can't take.
    for name in ["", "../z", "p:q"] {
        let (code, err) = gd_err(&["open", "shapes", "--name", name]);
        assert!(
            code == Some(2) && err.contains("can't name a program"),
            "--name {name:?}: {err}"
        );
    }
    let (_, err) = gd_err(&["open", "shapes", "--name", "default"]);
    assert!(err.contains("`default` names the default program"), "{err}");
    let (_, err) = gd_err(&["open", "shapes", "--name", "hello"]);
    assert!(
        err.contains("hello already names hello in this workspace") && err.contains("--name ALIAS"),
        "{err}"
    );

    // use: the default program.
    assert_eq!(
        msg("use", &gd_ok(&["use", "hello2"])),
        "default = hello2 in .gd.toml"
    );
    let d = json_obj("info", &gd_ok(&["info", "--fields", "program"]));
    assert_eq!(d["program"], "hello2", "after use: {d}");
    gd_ok(&["use", "hello"]);

    // close --no-save drops what was not saved.
    gd_ok(&["cmt", "set", "main", "dropped"]);
    assert_eq!(
        msg("close", &gd_ok(&["close", "--no-save"])),
        format!("closed {} (unsaved changes dropped)", project())
    );
    assert!(
        gd_ok(&["cmt", "ls", "dropped"]).trim().is_empty(),
        "dropped"
    );

    // rm: the programs out of the project, their aliases out of the
    // workspace; all of them or none.
    let third = gd_ok(&["open", "hello2", "--name", "third", "--no-analyze"]);
    let named = || rows(&gd_ok(&["ls"])).len();
    let (_, err) = gd_err(&["rm", "hello2", "third", "nosuch"]);
    assert!(err.contains("nosuch") && named() == 3, "{err}{third}");
    assert_eq!(
        msg("rm", &gd_ok(&["rm", "hello2", "third"])),
        "deleted hello2, third"
    );
    let toml = std::fs::read_to_string(ws().join(".gd.toml")).unwrap();
    assert!(!toml.contains("hello2"), ".gd.toml: {toml}");
    assert!(
        !rows(&gd_ok(&["ls"])).iter().any(|r| r["name"] == "hello2"),
        "ls after rm"
    );

    // One's own file beside it takes what is recorded, and the shared one
    // stays as it is.
    let own = ws().join(".gd.local.toml");
    std::fs::write(&own, "").unwrap();
    gd_ok(&["open", "hello", "--name", "mine", "--no-analyze"]);
    assert_eq!(
        msg("use", &gd_ok(&["use", "mine"])),
        "default = mine in .gd.local.toml"
    );
    let said = std::fs::read_to_string(&own).unwrap();
    assert_eq!(said, "[db]\nmine = \"hello\"\ndefault = \"mine\"\n");
    let shared = || std::fs::read_to_string(ws().join(".gd.toml")).unwrap();
    assert_eq!(shared(), toml);
    assert_eq!(json_obj("info", &gd_ok(&["info"]))["program"], "mine");
    assert_eq!(msg("rm", &gd_ok(&["rm", "mine"])), "deleted mine");
    std::fs::remove_file(&own).unwrap();
    assert_eq!(shared(), toml);
    let p = rows(&gd_ok(&["proj", "ls"]));
    assert!(
        p.len() == 1 && p[0]["name"] == project() && p[0]["programs"] == 1,
        "proj ls: {p:?}"
    );
}

/// A program is of its file as that was; two gds that open one at once have
/// one program.
fn a_file_changes() {
    let file = ws().join("built");
    std::fs::copy(ws().join("hello"), &file).unwrap();
    let args = ["open", "built", "--no-analyze"];
    let both = [(); 2].map(|()| spawn(&ws(), &args, &[], std::process::Stdio::null()));
    for gd in both {
        ok(&args, gd.wait_with_output().unwrap());
    }
    let notes = || {
        let out = gd(&["open", "built"]);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        ok(&["open", "built"], out);
        err
    };
    assert_eq!(notes(), "");
    // written again, or without a mark, its hash tells
    let bytes = std::fs::read(&file).unwrap();
    std::fs::write(&file, &bytes).unwrap();
    assert_eq!(notes(), "");
    let mark = format!("projects/{}.rep/gd/used/built", project());
    std::fs::remove_file(base().join(&mark)).unwrap();
    assert_eq!(notes(), "");
    std::fs::write(&file, [&bytes[..], b"more"].concat()).unwrap();
    let said = notes();
    assert!(
        said.contains("built has changed since built was imported")
            && said.contains("/built --fresh` imports it again"),
        "{said}"
    );
    gd_ok(&["open", "built", "--fresh", "--no-analyze"]);
    assert_eq!(notes(), "");
    gd_ok(&["rm", "built"]);
}

/// A folder somebody else made, unpacked here: git would run the programs
/// its settings name.
fn from_elsewhere() {
    let dir = base().join("unpacked");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(ws().join("hello"), dir.join("hello")).unwrap();
    std::fs::write(dir.join(".gd.toml"), "").unwrap();
    let git = |args: &[&str]| {
        let mut git = std::process::Command::new("git");
        let done = git.current_dir(&dir).args(args).output().unwrap();
        assert!(done.status.success(), "{args:?}: {done:?}");
    };
    git(&["init", "-q"]);
    git(&["add", ".gd.toml"]);
    let program = dir.join("run.sh");
    std::fs::write(&program, "#!/bin/sh\necho 1 >> \"$0.ran\"\n").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    for key in ["core.fsmonitor", "core.sshCommand", "core.pager"] {
        git(&["config", key, program.to_str().unwrap()]);
    }
    let run = |args: &[&str]| ok(args, gd_in(&dir, args, &[]));
    run(&["open", "hello", "--no-analyze"]);
    run(&["use", "hello"]);
    run(&["fn", "ls", "--count"]);
    assert!(!dir.join("run.sh.ran").exists());
    // git does, asked what gd has to know
    git(&["ls-files"]);
    assert!(dir.join("run.sh.ran").exists());
    // tracked, so it stays as it is
    let file = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
    assert_eq!(file(".gd.toml"), "");
    assert!(file(".gd.local.toml").contains("hello = "));
    run(&["proj", "rm", "unpacked", "--force"]);
}

fn dot_paths() {
    // Ghidra refuses dot-prefixed project paths: said before any JVM.
    let dir = base().join("dot");
    std::fs::create_dir_all(&dir).unwrap();
    let file = ws().join("hello");
    let out = gd_in(
        &dir,
        &["open", file.to_str().unwrap()],
        &[("GD_PROJECTS_DIR", base().join(".hidden").to_str().unwrap())],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("starting with '.'") && err.contains("projects_dir"),
        "dot path: {err}"
    );
    assert!(!dir.join(".gd.toml").exists(), "nothing recorded");

    let out = gd_ok(&["cg", "dot"]);
    assert!(
        out.starts_with("digraph") && out.contains("compute"),
        "cg dot: {out}"
    );
    assert!(gd_ok(&["cg", "dot", "-o", "json"]).contains("\"edges\""));
}

fn fail_fast() {
    // Without a Ghidra, doctor's report ends in the exit status that says so.
    let args = ["doctor", "-o", "jsonl"];
    let out = gd_in(&ws(), &args, &[("GD_INSTALL_DIR", "/nonexistent")]);
    let checks = rows(&String::from_utf8_lossy(&out.stdout));
    let ghidra = checks.iter().find(|r| r["check"] == "ghidra");
    assert!(
        out.status.code() == Some(4) && ghidra.is_some_and(|r| r["ok"] == "FAIL"),
        "{checks:?}"
    );

    // A bad filter, a missing project, no workspace: no JVM starts.
    let t = std::time::Instant::now();
    let (code, _) = gd_err(&["fn", "ls", "-f", "name~\"oops"]);
    assert_eq!(code, Some(2), "a bad filter is a usage error");
    let (_, err) = gd_err(&["-d", "no-such-project:", "fn", "ls"]);
    assert!(
        err.contains("error: no project no-such-project") && err.contains("tip: `gd open FILE"),
        "missing project: {err}"
    );
    let empty = base().join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let out = gd_in(&empty, &["fn", "ls"], &[]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success()
            && err.contains("error: no project here")
            && err.contains("tip: `gd open FILE"),
        "no workspace: {err}"
    );
    // A settings file with a key gd doesn't know: refused, until it is out.
    std::fs::write(empty.join(".gd.toml"), "limit = 3\n[old]\nkey = 1\n").unwrap();
    let get = &["cfg", "get", "limit"];
    let out = gd_in(&empty, get, &[]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.code() == Some(2)
            && err.contains("unknown setting old.key")
            && err.contains("tip: `gd cfg unset old.key --local` takes it out"),
        "an unknown setting: {err}"
    );
    let unset = &["cfg", "unset", "old.key", "--local"];
    ok(unset, gd_in(&empty, unset, &[]));
    assert_eq!(ok(get, gd_in(&empty, get, &[])).trim(), "3");
    assert!(t.elapsed().as_secs() < 5, "fail-fast paths start no Ghidra");
}

/// Programs whose file is gone, in a projects_dir of their own: listed,
/// deleted only when told to, but for one that holds what was set; logged.
fn prune() {
    let dir = base().join("prune");
    std::fs::create_dir_all(dir.join("projects")).unwrap();
    let projects = dir.join("projects");
    let env = &[("GD_PROJECTS_DIR", projects.to_str().unwrap())];
    let there = |args: &[&str]| gd_in(&dir, args, env);
    let run = |args: &[&str]| ok(args, there(args));
    for name in ["stays", "goes", "work"] {
        std::fs::copy(ws().join("hello"), dir.join(name)).unwrap();
        run(&["open", name, "--no-analyze"]);
    }
    run(&["-d", "work", "cmt", "set", "main", "mine"]);
    // Open in a bridge: kept, whatever is asked.
    std::fs::remove_file(dir.join("goes")).unwrap();
    std::fs::remove_file(dir.join("work")).unwrap();
    let all = &["prune", "--gone", "--unused", "0", "--force", "--yes"];
    let out = there(all);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("3 programs open in Ghidra: kept"),
        "{out:?}"
    );
    run(&["close"]);
    let named = |out: &str| -> Vec<String> {
        let name = |r: &serde_json::Value| r["name"].as_str().unwrap_or_default().to_string();
        rows(out).iter().map(name).collect()
    };
    let r = rows(&run(&["ls", "--all"]));
    assert!(
        r.len() == 3
            && r.iter().all(|r| r["used"] == "today"
                && r["size"].as_u64() > Some(100_000)
                && r["file"].as_str().is_some_and(|f| f.contains("prune/"))),
        "{r:?}"
    );
    // Listed; without a terminal to ask on, no more than that.
    for args in [&["prune", "--gone", "-n"][..], &["prune", "--gone"]] {
        let out = there(args);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(named(&ok(args, out)), ["goes", "work"]);
        assert!(err.contains("nothing was deleted"), "{err}");
    }
    assert!(run(&["prune", "--unused", "30d"]).trim().is_empty());
    let (code, _) = gd_err(&["prune"]);
    assert_eq!(code, Some(2), "of what, it has to be told");
    // What the list options leave out stays, as it isn't shown.
    let goes = ["prune", "--gone", "--unused", "0", "--yes"];
    let none = [&goes[..], &["-f", "name = nosuch"]].concat();
    assert!(run(&none).trim().is_empty());
    let one = [&goes[..], &["--sort", "name", "--limit", "1", "-n"]].concat();
    let one: Vec<_> = one.into_iter().filter(|a| *a != "--yes").collect();
    assert_eq!(named(&run(&one)), ["goes"]);
    let one = [&goes[..], &["-f", "name = goes"]].concat();
    assert_eq!(named(&run(&one)), ["goes"]);
    assert_eq!(named(&run(&["ls"])), ["stays", "work"], "its alias too");
    let out = there(&["prune", "--gone", "--yes"]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(named(&ok(&["prune"], out)), [""; 0]);
    assert!(
        err.contains("holds 1 setting") && err.contains("mine"),
        "what stays, and why: {err}"
    );
    // A program is in use too where a batch's line or a comparison turns
    // to it.
    let mark = projects.join("prune.rep/gd/used/stays");
    std::fs::write(dir.join("turn.gd"), "-d stays fn ls --count\n").unwrap();
    let long_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(90 * 86400);
    for turn in [
        &["batch", "turn.gd"][..],
        &["diff", "fn", "main", "--vs", "stays"],
    ] {
        let f = std::fs::File::options().append(true).open(&mark).unwrap();
        f.set_modified(long_ago).unwrap();
        run(&[&["-d", "work"], turn].concat());
        let at = std::fs::metadata(&mark).unwrap().modified().unwrap();
        assert!(at > long_ago, "{turn:?}");
    }
    // A project that holds more than programs stays.
    run(&[
        "-d",
        "work",
        "java",
        "var own = new Object(); // in the folder it is made with
         new ghidra.program.database.DataTypeArchiveDB(p.getDomainFile().getParent(), \"types\", own)
             .release(own);",
    ]);
    run(&["close"]);
    run(all);
    assert_eq!(rows(&run(&["proj", "ls"]))[0]["programs"], 0);
    let rm = ["proj", "rm", "prune"];
    let out = there(&rm);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!out.status.success() && err.contains("/types"), "{err}");
    run(&[&rm[..], &["--force"]].concat());
    assert!(run(&["proj", "ls"]).trim().is_empty());
    assert!(
        named(&run(&["ls"])).contains(&"stays".to_string()),
        "a file still there keeps its alias"
    );
    let log = std::fs::read_to_string(base().join("state/gd/deleted.jsonl")).unwrap();
    let r: Vec<_> = rows(&log)
        .into_iter()
        .filter(|r| r["project"].as_str().is_some_and(|p| p.contains("/prune/")))
        .collect();
    assert!(
        r.len() == 3
            && r[0]["program"] == "goes"
            && r[0]["why"] == "its file is gone"
            && r[0]["file"]
                .as_str()
                .is_some_and(|f| f.ends_with("prune/goes")),
        "{r:?}"
    );
}
