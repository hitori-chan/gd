use super::*;

fn write(p: &Path, text: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn load(cwd: &Path, global: &Path, env: &[(&str, &str)]) -> Result<Config> {
    let env: Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    Config::load_with(cwd, global, |k| {
        env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    })
}

#[test]
fn a_decompile_limit_the_bridge_can_count() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("config.toml");
    for (set, secs) in [("30", 30), ("4000000000", MAX_SECS)] {
        std::fs::write(&f, format!("[timeout]\ndecompile = {set}\n")).unwrap();
        let c = load(d.path(), &f, &[]).unwrap();
        assert_eq!(c.decompile_timeout_secs(), secs);
    }
}

#[test]
fn defaults_without_files() {
    let d = tempfile::tempdir().unwrap();
    let c = load(d.path(), &d.path().join("none/config.toml"), &[]).unwrap();
    assert_eq!(c.limit(), Some(100));
    assert_eq!(c.format(), "auto");
    assert_eq!(c.read_timeout(), Some(Duration::from_secs(300)));
    assert_eq!(c.long_read_timeout(), None);
    assert_eq!(c.decompile_timeout_secs(), 0);
    assert_eq!(c.project(), None);
    assert_eq!(
        c.scripts_dir(),
        dirs::home_dir().unwrap().join("ghidra_scripts")
    );
}

#[test]
fn a_shared_directorys_file_sets_nothing_below_it() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let (tmp, work) = (d.path().join("tmp"), d.path().join("tmp/work"));
    std::fs::create_dir_all(&work).unwrap();
    write(&tmp.join(FILE), "project = \"/planted\"\n");
    let get = |at: &Path| {
        let c = load(at, &d.path().join("none.toml"), &[]).unwrap();
        c.effective("project").map(|(v, _)| v)
    };
    assert_eq!(get(&work).as_deref(), Some("/planted"));
    std::fs::set_permissions(&tmp, PermissionsExt::from_mode(0o1777)).unwrap();
    assert_eq!(get(&work), None);
}

#[test]
fn precedence_env_local_global() {
    let d = tempfile::tempdir().unwrap();
    let global = d.path().join("cfg/config.toml");
    write(&global, "project = \"g\"\nlimit = 5\n");
    let ws = d.path().join("ws");
    write(&ws.join(FILE), "project = \"w\"\n");
    let deep = ws.join("a/b");
    std::fs::create_dir_all(&deep).unwrap();

    let c = load(&deep, &global, &[]).unwrap();
    assert_eq!(c.project().as_deref(), Some("w"));
    assert_eq!(c.limit(), Some(5));
    assert_eq!(c.lookup("project").unwrap().1, Source::File(ws.join(FILE)));

    let c = load(&deep, &global, &[("GD_PROJECT", "e")]).unwrap();
    assert_eq!(c.project().as_deref(), Some("e"));
    assert_eq!(
        c.lookup("project").unwrap().1,
        Source::Env("GD_PROJECT".into())
    );
}

#[test]
fn paths_expand_relative_to_their_file() {
    let d = tempfile::tempdir().unwrap();
    let ws = d.path().join("ws");
    write(
        &ws.join(FILE),
        "projects_dir = \"store\"\nproject = \"re/agx.gpr\"\n",
    );
    let c = load(&ws.join("sub"), &d.path().join("none/config.toml"), &[]).unwrap();
    assert_eq!(c.projects_dir(), ws.join("store"));
    let p = c.project().unwrap();
    assert_eq!(Path::new(&p), ws.join("re/agx.gpr"));
    // A bare project name stays a name.
    write(&ws.join(FILE), "project = \"agx\"\n");
    let c = load(&ws, &d.path().join("none/config.toml"), &[]).unwrap();
    assert_eq!(c.project().as_deref(), Some("agx"));
}

/// A workspace's file may come with an archive: it names no program gd runs.
#[test]
fn a_workspace_names_no_program() {
    let d = tempfile::tempdir().unwrap();
    let global = d.path().join("none/config.toml");
    for file in [FILE, crate::workspace::LOCAL] {
        for key in ["install_dir", "scripts_dir"] {
            let path = d.path().join(file);
            write(&path, &format!("{key} = \"x\"\n"));
            let e = load(d.path(), &global, &[]).unwrap_err();
            assert!(e.to_string().contains("not from a workspace"), "{e}");
            assert_eq!(
                e.hints(),
                [format!("`gd cfg unset {key} --local` takes it out")]
            );
            std::fs::remove_file(&path).unwrap();
            let c = load(d.path(), &global, &[]).unwrap();
            assert!(c.writable(true).set(key, "/x").is_err() && !path.exists());
            assert!(c.writable(false).set(key, "/x").is_ok());
            std::fs::remove_file(&global).unwrap();
        }
    }
}

#[test]
fn bad_keys_and_values_rejected() {
    let d = tempfile::tempdir().unwrap();
    let global = d.path().join("config.toml");
    write(&global, "bogus = 1\n");
    let e = load(d.path(), &global, &[]).unwrap_err().to_string();
    assert!(e.contains("unknown setting bogus"), "{e}");
    write(&global, "\"timeout.call\" = 9\n");
    let e = load(d.path(), &global, &[]).unwrap_err();
    assert!(
        e.to_string().contains("unknown setting \"timeout.call\""),
        "{e}"
    );
    assert_eq!(e.hints(), ["a setting's name has no quotes: timeout.call"]);
    // It can be taken out: a key, not a table of them or an alias.
    write(
        &global,
        "limit = 3\n[old]\nkey = 1\n[timeout]\ncall = 9\n[db]\none = \"x\"\n",
    );
    let e = load(d.path(), &global, &[]).unwrap_err();
    assert_eq!(e.hints(), ["`gd cfg unset old.key` takes it out"]);
    let l = Layer {
        path: global.clone(),
        values: BTreeMap::new(),
    };
    for no in ["old", "timeout", "db.one", "old.other", "limit.x"] {
        assert!(!l.unset(no).unwrap(), "{no}");
    }
    assert!(!l.unset("project").unwrap());
    assert!(l.unset("old.key").unwrap());
    let c = load(d.path(), &global, &[]).unwrap();
    assert_eq!(c.limit(), Some(3));
    assert_eq!(c.read_timeout(), Some(Duration::from_secs(9)));
    assert!(
        std::fs::read_to_string(&global)
            .unwrap()
            .contains("one = \"x\"")
    );
    write(&global, "limit = \"many\"\n");
    assert!(load(d.path(), &global, &[]).is_err());
    write(&global, "format = \"bogus\"\n");
    let e = load(d.path(), &global, &[]).unwrap_err().to_string();
    assert!(e.contains("unknown output format 'bogus'"), "{e}");
    write(&global, "");
    assert!(load(d.path(), &global, &[("GD_TIMEOUT_CALL", "soon")]).is_err());
}

#[test]
fn set_and_unset_change_one_key() {
    let d = tempfile::tempdir().unwrap();
    let global = d.path().join("cfg/config.toml");
    write(
        &global,
        "# mine\nlimit = 3   # rows\n\n[db]\nkext = \"k.macho\"\n",
    );
    let c = load(d.path(), &global, &[]).unwrap();
    let l = c.writable(false);
    for k in KEYS {
        let v = match k.kind {
            Kind::Number => "7",
            Kind::Format => "csv",
            Kind::Path | Kind::Text => "/x",
        };
        l.set(k.name, v).unwrap();
    }
    assert!(l.set("limit", "lots").is_err());
    assert!(l.set("format", "bogus").is_err());
    assert!(l.set("nope", "1").is_err());
    let l = load(d.path(), &global, &[]).unwrap().writable(false);
    assert!(l.unset("project").unwrap());
    assert!(l.unset("timeout.call").unwrap());
    let text = std::fs::read_to_string(&global).unwrap();
    assert!(
        text.contains("[timeout]") && text.contains("# mine\nlimit = 7   # rows\n"),
        "{text}"
    );
    assert!(text.contains("kext = \"k.macho\""), "[db] kept: {text}");
    let c = load(d.path(), &global, &[]).unwrap();
    assert_eq!(c.limit(), Some(7));
    assert_eq!(c.project(), None);
    assert_eq!(c.lookup("scripts_dir").map(|(v, _)| v), Some("/x".into()));
    // Local writes go to a new cwd/.gd.toml.
    assert_eq!(c.writable(true).path, d.path().join(FILE));
}

#[test]
fn ones_own_file_wins() {
    let d = tempfile::tempdir().unwrap();
    let (shared, own) = (d.path().join(FILE), d.path().join(crate::workspace::LOCAL));
    write(&shared, "limit = 5\nformat = \"csv\"\n");
    write(&own, "limit = 7\n");
    let c = load(d.path(), &d.path().join("none.toml"), &[]).unwrap();
    assert_eq!((c.limit(), c.format().as_str()), (Some(7), "csv"));
    assert_eq!(c.lookup("limit").unwrap().1, Source::File(own));
    // settings are set in the shared one, and taken out of both
    assert_eq!(c.writable(true).path, shared);
    for l in c.unsettable(true) {
        assert!(l.unset("limit").unwrap());
    }
    let c = load(d.path(), &d.path().join("none.toml"), &[]).unwrap();
    assert_eq!((c.limit(), c.format().as_str()), (Some(100), "csv"));
}

#[test]
fn variables() {
    assert_eq!(env_name("limit"), "GD_LIMIT");
    assert_eq!(env_name("timeout.call"), "GD_TIMEOUT_CALL");
    // Ghidra's own name for its install counts, behind gd's
    let d = tempfile::tempdir().unwrap();
    let from = |env: &[(&str, &str)]| {
        let c = load(d.path(), &d.path().join("none.toml"), env).unwrap();
        c.effective("install_dir").map(|(v, s)| format!("{v} {s}"))
    };
    let ghidras = ("GHIDRA_INSTALL_DIR", "/g");
    assert_eq!(from(&[ghidras]).unwrap(), "/g env GHIDRA_INSTALL_DIR");
    let both = from(&[ghidras, ("GD_INSTALL_DIR", "/o")]);
    assert_eq!(both.unwrap(), "/o env GD_INSTALL_DIR");
    // the other names of Ghidra's are no settings of gd's
    let c = load(
        d.path(),
        &d.path().join("none.toml"),
        &[("GHIDRA_LIMIT", "3")],
    );
    assert_eq!(c.unwrap().limit(), Some(100));
}

#[test]
fn a_part_with_a_dot_first_is_refused() {
    let refused = |p: &str| refused_part(Path::new(p)).map(|s| s.to_str().unwrap().to_string());
    for (path, part) in [
        ("/h/.cache/gd/projects/agx", ".cache"),
        ("/h/p/.agx", ".agx"),
        (".store/agx", ".store"),
        ("/h/..store/.agx", "..store"),
    ] {
        assert_eq!(refused(path).as_deref(), Some(part), "{path}");
    }
    for path in [
        "/h/p/agx",
        "./agx",
        "../p/agx",
        "/h/p.d/agx.v2",
        "agx",
        "/",
        "",
    ] {
        assert_eq!(refused(path), None, "{path}");
    }
}
