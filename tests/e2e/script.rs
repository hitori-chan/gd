//! `gd java` and GhidraScripts.

use std::process::Stdio;

use crate::harness::*;

#[test]
fn script() {
    subject("script", &["hello"], phases![scripts, java]);
}

fn scripts() {
    // A .java script compiled against the installed Ghidra. Relative path
    // arguments are made absolute (the script runs in the bridge's working
    // directory): written here, not there. PROJECT:NAME works from any
    // directory.
    let dir = base().join("script-cwd");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("E2eWrite.java"),
        "import ghidra.app.script.GhidraScript;\n\
         public class E2eWrite extends GhidraScript {\n\
           @Override public void run() throws Exception {\n\
             println(\"fns=\" + currentProgram.getFunctionManager().getFunctionCount());\n\
             println(\"x\".repeat(70_000));\n\
             java.nio.file.Files.writeString(java.nio.file.Path.of(getScriptArgs()[0]), \"ok\\n\");\n\
           }\n\
         }\n",
    )
    .unwrap();
    let db = in_project("hello");
    let args = [
        "-d",
        &db,
        "script",
        "run",
        "E2eWrite.java",
        "--expect",
        "./written.txt:1",
        "--",
        "./written.txt",
    ];
    let out = ok(&args, gd_in(&dir, &args, &[]));
    // What the script printed, as printed, on a pipe too.
    assert!(out.starts_with("fns="), "script output: {out}");
    let long = "x".repeat(70_000);
    assert!(out.lines().any(|l| l == long), "all of a long line");
    assert!(
        dir.join("written.txt").is_file(),
        "written in the caller's dir"
    );

    // One that doesn't compile: javac's own words, about the user's file.
    std::fs::write(
        dir.join("E2eBad.java"),
        "public class E2eBad extends ghidra.app.script.GhidraScript {\n\
           @Override public void run() { println(currentProgram.getNam()); }\n\
         }\n",
    )
    .unwrap();
    let args = ["-d", &db, "script", "run", "E2eBad.java"];
    let out = gd_in(&dir, &args, &[]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    let bad = dir.join("E2eBad.java").canonicalize().unwrap();
    assert!(
        err.contains(&format!(
            "error: script compile failed:\n  {}:2: error: cannot find symbol",
            bad.display()
        )) && err.contains("symbol:   method getNam()"),
        "a script's compile error: {err}"
    );
}

fn java() {
    // The last expression is the answer: rows, which take the list options…
    let out = gd_ok(&[
        "java",
        "println(\"n=\" + functions().size());\n\
         functions().stream().map(f -> row(\"name\", qualified(f), \"address\", f.getEntryPoint(),\n\
           \"size\", f.getBody().getNumAddresses(), \"none\", \"\")).toList()",
        "-f",
        "name = main",
        "--fields",
        "name,address,none",
    ]);
    let (printed, rest) = out.split_once('\n').unwrap();
    assert!(printed.starts_with("n="), "printed first: {out}");
    let main = first_row(rest);
    assert_eq!(main["name"], "main", "{out}");
    assert!(main["none"].is_null(), "row() drops an empty field: {out}");
    // …a record per row too, one object, text (JSON in a JSON format), none.
    let out = gd_ok(&[
        "java",
        "record R(String n, int v) {} List.of(new R(\"a\", 1), new R(\"b\", 2));",
        "--count",
    ]);
    assert_eq!(out, "2\n", "records are rows");
    let out = gd_ok(&["java", "row(\"at\", resolve(\"main\"))"]);
    assert_eq!(json_obj("a map", &out)["at"], main["address"]);
    let say = "loc(resolve(\"main\").add(4))";
    assert_eq!(gd_ok(&["java", say]), "\"main+0x4\"\n");
    assert_eq!(gd_ok(&["java", say, "-o", "compact"]), "main+0x4\n");
    assert_eq!(gd_ok(&["java", "println(hx(255))"]), "0xff\n");
    // Its threads' output is the code's, those of Ghidra's and Java's pools
    // too, whoever started them; an earlier run's is not.
    let pools = "var done = ghidra.app.decompiler.parallel.ParallelDecompiler.decompileFunctions(\n\
         new ghidra.app.decompiler.parallel.DecompilerCallback<Void>(p, c -> {}) {\n\
         @Override public Void process(ghidra.app.decompiler.DecompileResults r, TaskMonitor m) {\n\
         println(\"pool\"); return null; } }, List.of(func(\"main\"), func(\"add\")), monitor);";
    for _ in 0..3 {
        assert_eq!(gd_ok(&["java", pools]), "pool\npool\n");
    }
    let wait =
        |key: &str| format!("while (System.getProperty(\"{key}\") == null) Thread.onSpinWait(); ");
    let earlier = format!(
        "var done = java.util.concurrent.CompletableFuture.runAsync(() -> {{ {} System.out.println(\"earlier\"); \
         println(\"earlier\"); System.setProperty(\"gd.said\", \"\"); }});",
        wait("gd.say")
    );
    assert_eq!(gd_ok(&["java", &earlier]), "");
    let now = format!(
        "System.setProperty(\"gd.say\", \"\"); {} \
         var t = new Thread(() -> System.out.println(\"thread\")); t.start(); t.join(); \
         java.util.stream.IntStream.range(0, 64).parallel().forEach(i -> System.out.println(\"each\"));",
        wait("gd.said")
    );
    let said = format!("thread\n{}", "each\n".repeat(64));
    assert_eq!(gd_ok(&["java", &now]), said);
    assert!(gd_ok(&["java", "decompile(func(\"main\"))", "-o", "compact"]).contains("main("));

    // From stdin, and a file: its own import and method, args as paths.
    let stdin = run(&ws(), &["java", "-"], &[], Some("int n = 2;\nn * 21\n"));
    assert_eq!(ok(&["java", "-"], stdin), "42\n");
    std::fs::write(
        base().join("E2eArgs.java"),
        "import java.util.concurrent.atomic.AtomicInteger;\n\
         static String at(String[] a, int i) { return a[i] + p.getName(); }\n\
         var n = new AtomicInteger(1);\n\
         at(args, n.get())\n",
    )
    .unwrap();
    let args = ["java", "-F", "../E2eArgs.java", "--", "./x", "y-"];
    assert_eq!(gd_ok(&args), "\"y-hello\"\n");

    // Errors name the code's lines and what is close to a wrong name.
    let (code, err) = gd_err(&[
        "java",
        "for (Function f : functions()) {\n  println(f.getNam());\n}",
    ]);
    assert_eq!(code, Some(2), "code that isn't Java: {err}");
    assert!(
        err.contains("error: line 2 (`println(f.getNam());`): cannot find symbol: method getNam()")
            && err.contains("tip: Function.getName(boolean) -> String"),
        "a compile error: {err}"
    );
    let (_, err) = gd_err(&["java", "getFunctionAt(resolve(\"main\"))"]);
    assert!(
        err.contains("tip: p.getFunctionManager().getFunctionAt(Address) -> Function"),
        "a manager's method: {err}"
    );
    let (_, err) = gd_err(&["java", "program.getName()"]);
    assert!(err.contains("tip: p: the program"), "{err}");
    let (_, err) = gd_err(&["java", "ElfHeader h = null;"]);
    assert!(
        err.contains("tip: import ghidra.app.util.bin.format.elf.ElfHeader;"),
        "a class to import: {err}"
    );
    let (code, err) = gd_err(&["java", "func(\"mian\")"]);
    assert_eq!(code, Some(1), "{err}");
    assert!(
        err.contains("line 1 (`func(\"mian\")`): no function named 'mian'")
            && err.contains("did you mean main?"),
        "gd's own errors keep their tips: {err}"
    );

    // What it wrote is one undo, and nothing when it throws: what it
    // printed comes out all the same.
    let name = |to: &str| {
        format!(
            "println(\"writing\");\n\
             func(\"main\").setComment(\"java\");\n\
             p.getListing().setComment(resolve(\"main\"), CommentType.EOL, \"java\");\n{to}"
        )
    };
    let comments = || gd_ok(&["cmt", "ls", "-f", "text = java", "--count"]);
    let args = ["java", &name("Object o = null;\no.hashCode();")];
    let out = gd(&args);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "writing\n");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("line 5 (`o.hashCode();`): NullPointerException: Cannot invoke")
            && err.contains("\"o\" is null"),
        "an exception: {err}"
    );
    assert_eq!(comments(), "0\n", "rolled back");
    gd_ok(&["java", &name("")]);
    assert_eq!(comments(), "2\n", "two comments");
    let undone = json_obj("undo", &gd_ok(&["undo"]));
    assert_eq!(undone["undone"][0], "Run Java: println(\"writing\");");
    assert_eq!(comments(), "0\n", "one undo takes both back");
    // A transaction of its own, left open: the next writes go on.
    gd_err(&[
        "java",
        "int tx = p.startTransaction(\"x\"); func(\"main\").setComment(\"java\"); func(\"mian\")",
    ]);
    assert_eq!(comments(), "0\n", "rolled back");
    gd_ok(&["cmt", "set", "main", "after it"]);
    gd_ok(&["undo"]);

    // The C that is kept follows what it writes, and what is rolled back.
    let calls = |f: &str| gd_ok(&["find", "c", &format!("{f}("), "--count"]);
    let compute = calls("compute");
    assert_ne!(compute, "0\n");
    let rename = "func(\"compute\").setName(\"e2e_sum\", SourceType.USER_DEFINED);";
    let seen = "decompile(\"main\").contains(\"e2e_sum(\")";
    let fails = format!("{rename} println({seen}); func(\"mian\")");
    let out = gd(&["java", &fails]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "true\n");
    assert!(!gd_ok(&["dec", "main"]).contains("e2e_sum"), "rolled back");
    assert_eq!(
        (calls("compute"), calls("e2e_sum")),
        (compute.clone(), "0\n".into())
    );
    gd_ok(&["java", rename]);
    assert_eq!(
        (calls("compute"), calls("e2e_sum")),
        ("0\n".into(), compute.clone())
    );
    gd_ok(&["undo"]);
    assert_eq!(
        (calls("compute"), calls("e2e_sum")),
        (compute, "0\n".into())
    );

    // Ctrl-C stops a loop that never looks at the monitor, or that catches
    // whatever it is thrown.
    for code in [
        "int i = 0; while (true) i++;",
        "while (true) { try { Thread.sleep(1); } catch (Throwable t) {} }",
    ] {
        let write = name(code);
        let child = spawn(&ws(), &["java", &write], &[], Stdio::null());
        wait_for_jobs(1);
        interrupt(child);
        wait_for_jobs(0);
        assert_eq!(comments(), "0\n", "rolled back");
    }
}
