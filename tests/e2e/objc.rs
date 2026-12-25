//! Objective-C: methods by their own names, message sends as calls, the
//! classes, and the C's messages.

use serde_json::{Value as Json, json};

use crate::harness::*;

#[test]
fn objc() {
    subject(
        "objc",
        &["objc.o"],
        phases![names, sends, graph, classes, messages, variadic],
    );
}

fn ob(args: &[&str]) -> String {
    on("objc", args)
}

/// The functions a command's rows are in, once each, in order.
fn callers(r: &[Json]) -> Vec<&str> {
    let mut all: Vec<&str> = r
        .iter()
        .filter(|r| r["send"].is_string())
        .map(fname)
        .collect();
    all.dedup();
    all
}

/// The row of a send in `f`.
fn within<'a>(r: &'a [Json], f: &str) -> &'a Json {
    r.iter()
        .find(|r| r["send"].is_string() && fname(r) == f)
        .unwrap_or_else(|| panic!("no send in {f}: {r:?}"))
}

fn names() {
    // A method goes by the name Objective-C gives it, both ways. The two
    // save: of Log are told apart, and a category's method has its name.
    let r = rows(&ob(&["fn", "ls", "Log save"]));
    let names: Vec<&str> = r.iter().filter_map(|r| r["name"].as_str()).collect();
    assert_eq!(names, ["+[Log save:]", "-[Log save:]"], "fn ls");
    for name in [
        "+[Log save:]",
        "-[Log save:]",
        "-[Store(Sync) sync]",
        "-[NSObject(Dump) dump]",
    ] {
        let a = first_row(&ob(&["addr", name]));
        assert_eq!(a["loc"], name, "{a}");
        let back = first_row(&ob(&["addr", a["address"].as_str().unwrap()]));
        assert_eq!(back["loc"], name, "{back}");
    }
    let r = rows(&ob(&["addr", "-[Store save:]+0x4", "-[Store sync]"]));
    assert_eq!(r[0]["loc"], "-[Store save:]+0x4");
    assert_eq!(r[1]["loc"], "-[Store(Sync) sync]", "without its category");
    let (_, err) = gd_err(&["-d", "objc", "dec", "-[Store sav:]"]);
    assert!(err.contains("no function named '-[Store sav:]'"), "{err}");
    // A name somebody gives a method is its name.
    ob(&["sym", "rename", "-[Store reset]", "store_reset"]);
    assert_eq!(
        first_row(&ob(&["addr", "-[Store reset]"]))["loc"],
        "Store::store_reset"
    );
    ob(&["undo"]);
}

fn sends() {
    // Every send of a selector, through a stub, objc_msgSend and super.
    let all = rows(&ob(&["xref", "to", "save:"]));
    assert_eq!(rows(&ob(&["xref", "to", "sel_save:"])), all);
    let forms: Vec<(&str, &str)> = all
        .iter()
        .map(|r| (fname(r), r["send"].as_str().unwrap()))
        .collect();
    assert_eq!(
        forms,
        [
            ("_either", "msgSend"),
            ("-[Store save:as:]", "stub"),
            ("-[Store save:as:]", "stub"),
            ("-[Disk save:]", "super"),
            ("+[Log save:]", "stub"),
            ("_use", "stub"),
            ("_old", "msgSend"),
            ("_log_it", "stub"),
        ],
        "{all:?}"
    );
    // The receiver's class says which method, when the code gives it: an
    // object just made, super, a class. One of a Store may be a Disk's.
    let to = |f: &str| {
        (
            within(&all, f)["method"].clone(),
            within(&all, f)["maybe"].clone(),
        )
    };
    assert_eq!(to("+[Log save:]"), (json!("-[Log save:]"), Json::Null));
    assert_eq!(to("_log_it"), (json!("+[Log save:]"), Json::Null));
    assert_eq!(to("-[Disk save:]"), (json!("-[Store save:]"), Json::Null));
    assert_eq!(
        to("-[Store save:as:]"),
        (json!("-[Store save:]"), json!(true))
    );
    assert_eq!(to("_use"), (Json::Null, json!(true)));

    // So a method's calls leave out what goes to another class's.
    let out = gd(&["-d", "objc", "xref", "to", "-[Store save:]"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(
            "2 sends of save: go to another class's method (`gd find calls save:` has every one)"
        ),
        "{err}"
    );
    let r = rows(&String::from_utf8_lossy(&out.stdout));
    assert_eq!(
        callers(&r),
        [
            "_either",
            "-[Store save:as:]",
            "-[Disk save:]",
            "_use",
            "_old"
        ]
    );
    let r = rows(&ob(&["find", "calls", "+[Log save:]"]));
    assert_eq!(callers(&r), ["_either", "_use", "_old", "_log_it"], "{r:?}");
    assert!(within(&r, "_use")["maybe"] == true && within(&r, "_log_it")["maybe"].is_null());

    // What a variable starts out with isn't what a message finds in it.
    let r = rows(&ob(&["find", "calls", "+[Store shared]"]));
    assert!(
        within(&r, "_use")["maybe"].is_null() && within(&r, "_make")["maybe"] == true,
        "{r:?}"
    );

    // One call that sends either of two selectors is a send of both.
    let r = rows(&ob(&["xref", "to", "reset"]));
    assert_eq!(callers(&r)[0], "_either", "{r:?}");
    // A function that is one jump to the stub sends it too.
    assert!(within(&r, "_again")["maybe"] == true, "{r:?}");

    // A method of another image: what may reach it.
    let r = rows(&ob(&["xref", "to", "-[NSString length]"]));
    assert_eq!(callers(&r), ["-[Store save:as:]"]);
    let (_, err) = gd_err(&["-d", "objc", "xref", "to", "save:at:"]);
    assert!(
        err.contains("nothing named 'save:at:'") && err.contains("save:as:"),
        "{err}"
    );

    // What each passes, past the receiver and the selector.
    let r = rows(&ob(&["find", "calls", "save:", "--args"]));
    let args = |f: &str| {
        let r = within(&r, f);
        (r["receiver"].clone(), r["arg0"].clone(), r["arg1"].clone())
    };
    assert_eq!(args("_old"), (json!("param_1"), json!("3"), Json::Null));
    assert_eq!(
        args("_log_it"),
        (json!("Log"), json!("param_1"), Json::Null)
    );
    assert_eq!(args("-[Disk save:]").0, "super");
}

fn graph() {
    // A callee by its method when the receiver, or the program, has only
    // one; else by its selector.
    let r = rows(&ob(&["cg", "callees", "-[Store save:as:]"]));
    let row = |n: &str| {
        r.iter()
            .find(|r| r["name"] == n)
            .unwrap_or_else(|| panic!("{n}: {r:?}"))
    };
    assert!(row("-[Store save:]")["maybe"] == true && row("-[Store save:]")["send"] == "stub");
    assert!(row("length")["maybe"] == true, "no class, no method: {r:?}");
    assert!(
        !r.iter()
            .any(|r| r["name"].as_str().unwrap_or("").contains("objc_msgSend")),
        "{r:?}"
    );
    let r = rows(&ob(&["cg", "callees", "-[Store ratio]"]));
    assert!(
        r.len() == 1 && r[0]["name"] == "-[NSString floatValue]" && r[0]["outside"] == true,
        "by the variable's class: {r:?}"
    );
    let r = rows(&ob(&["cg", "callees", "_use"]));
    let row = |n: &str| {
        r.iter()
            .find(|r| r["name"] == n)
            .unwrap_or_else(|| panic!("{n}: {r:?}"))
    };
    assert!(
        row("save:")["targets"] == 4 && row("save:")["maybe"] == true,
        "{r:?}"
    );
    assert!(row("+[Store shared]")["maybe"].is_null() && row("-[Store save:as:]")["maybe"] == true);
    // Callers: through sends, and of a selector.
    let r = rows(&ob(&["cg", "callers", "-[Store reset]", "--depth", "2"]));
    let at = |n: &str| {
        r.iter()
            .find(|r| r["name"] == n)
            .unwrap_or_else(|| panic!("{n}: {r:?}"))
    };
    assert_eq!(at("-[Store save:]")["depth"], 1);
    assert_eq!(at("-[Disk save:]")["parent"], "-[Store save:]");
    let r = rows(&ob(&["cg", "callers", "save:as:"]));
    let names: Vec<&str> = r.iter().filter_map(|r| r["name"].as_str()).collect();
    assert_eq!(names, ["-[Store(Sync) sync]", "_use"]);
}

fn classes() {
    // What the metadata says of each class; NSObject has a row for the
    // category this program adds to it.
    let r = rows(&ob(&["class", "ls"]));
    let class = |n: &str| {
        r.iter()
            .find(|r| r["class"] == n)
            .unwrap_or_else(|| panic!("{n}: {r:?}"))
    };
    let store = class("Store");
    assert!(
        store["kind"] == "objc"
            && store["bases"] == json!(["NSObject"])
            && store["size"] == 32
            && store["protocols"] == json!(["Saving"])
            && store["categories"] == json!(["Sync"]),
        "{store}"
    );
    assert!(
        class("NSObject")["outside"] == true && class("NSObject")["categories"] == json!(["Dump"])
    );
    let store = json_obj("class get", &ob(&["class", "get", "Store"]));
    assert_eq!(store["derived"], json!(["Disk"]), "{store}");

    // What each selector reaches.
    let r = rows(&ob(&["class", "slots", "Log"]));
    let all: Vec<_> = r
        .iter()
        .map(|r| (r["slot"].as_str(), r["target"].as_str(), r["type"].as_str()))
        .collect();
    assert_eq!(
        all,
        [
            (
                Some("save:"),
                Some("-[Log save:]"),
                Some("- (void)save:(int)")
            ),
            (
                Some("save:"),
                Some("+[Log save:]"),
                Some("+ (void)save:(int)")
            ),
        ]
    );
    // The members it declares, with what its methods do to them.
    let r = rows(&ob(&["class", "fields", "Store"]));
    let all: Vec<_> = r
        .iter()
        .map(|r| {
            (
                r["offset"].as_str(),
                r["member"].as_str(),
                r["type"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        all,
        [
            (Some("0x8"), Some("_count"), Some("int")),
            (Some("0x10"), Some("_name"), Some("NSString *")),
            (Some("0x18"), Some("_next"), Some("Store *")),
        ],
        "{r:?}"
    );
    assert!(
        r[0]["writes"] == 2 && r[1]["writes"] == 1 && r[2]["reads"] == 1,
        "{r:?}"
    );
    // An init method goes on with what super's gave it, not with self.
    let r = rows(&ob(&["class", "fields", "Named"]));
    assert!(
        r[0]["member"] == "_title" && r[0]["writes"] == 1 && r[0]["reads"] == 1,
        "{r:?}"
    );
}

fn messages() {
    // The C writes a message as Objective-C does, and members by name.
    let c = |f: &str| ob(&["dec", f, "-o", "c"]);
    let store = c("-[Store save:as:]");
    assert!(
        store.contains("[self->_next save:") && store.contains("[self save:"),
        "{store}"
    );
    assert!(
        c("-[Store reset]").contains("[super reset];"),
        "{}",
        c("-[Store reset]")
    );
    let shared = c("_use");
    assert!(
        shared.contains("[Store shared]") && shared.contains("save:9 as:0]"),
        "{shared}"
    );
    let init = c("-[Named initWithTitle:]");
    assert!(
        init.contains("= [super init];")
            && init.contains("->_title = ")
            && init.contains(r#"@"no \"title\"""#),
        "{init}"
    );
    // How gd tells the decompiler so is no name of the code there.
    let all = ob(&["dis", "-[Named initWithTitle:]"]) + &ob(&["sym", "ls", "prt_"]);
    assert!(!all.contains("prt_"), "{all}");
    // What a method passes on as it got it, the decompiler can't see.
    let on = c("-[Named getInto:as:]");
    assert!(
        on.contains("[self->_title getInto:param_3 as:param_4]"),
        "{on}"
    );
    // A variable whose offset the runtime sets, as the superclass is another
    // image's.
    let panel = c("-[Panel level]");
    assert!(panel.contains("return self->_level;"), "{panel}");
    // An answer in a floating-point register, and a retain whose object is
    // in x8.
    assert!(
        c("-[Store ratio]").contains("[self->_name floatValue]"),
        "{}",
        c("-[Store ratio]")
    );
    assert!(
        !c("-[Store ratio]").contains("extraout"),
        "{}",
        c("-[Store ratio]")
    );
    assert!(
        c("_keep").contains("_sink(*(ID *)(param_1 + 0x10)"),
        "{}",
        c("_keep")
    );
    // What is left in x8 is no argument.
    assert!(c("_put").contains("[param_2 add:5]"), "{}", c("_put"));
    // `find c` has the same text.
    let r = rows(&ob(&["find", "c", "[super reset]"]));
    assert!(
        r.len() == 1 && r[0]["function"] == "-[Store reset]",
        "{r:?}"
    );
}

/// Apple's arm64 has what follows a variadic function's named parameters on
/// the stack (tests/fixtures/variadic.m).
fn variadic() {
    gd_ok(&["open", "variadic.o"]);
    let c = |f: &str| on("variadic", &["dec", f, "-o", "c"]);
    for (f, call) in [
        (
            "say",
            r#"printf("%d %ld %s %f\n",param_2,param_3,param_4,param_1)"#,
        ),
        ("kernel", r#"IOLog("a %d b %ld\n",param_1,param_2)"#),
        ("app", r#"NSLog(@"a %d b %ld",param_1,param_2)"#),
        ("none", r#"IOLog("nothing\n")"#),
        (
            "made",
            r#"[NSString stringWithFormat:@"%d-%ld",param_1,param_2]"#,
        ),
        ("more", r#"[param_1 appendFormat:@"%d,%d",param_2,param_3]"#),
    ] {
        assert!(c(f).contains(call), "{f}, by its name in C: {}", c(f));
    }

    // One nobody knows, once it has its prototype; and with another one.
    assert!(c("packs").contains("pack(3)"), "{}", c("packs"));
    let apply = |t: &str| on("variadic", &["type", "apply", "pack", t]);
    apply("int pack(int n, ...)");
    assert!(
        c("packs").contains("pack(3,param_2,param_3,param_1)"),
        "{}",
        c("packs")
    );
    let calling = || json_obj("fn get", &on("variadic", &["fn", "get", "pack"]))["calling"].clone();
    assert_eq!(calling(), "__variadic1");
    apply("int pack(int n, long a)");
    assert_eq!(calling(), "__cdecl");
}
