//! C++: classes, vtables, virtual calls, IOKit; the recovery passes.

use serde_json::{Value as Json, json};

use crate::harness::*;

#[test]
fn cxx() {
    subject(
        "cxx",
        &[],
        phases![
            cxx_classes,
            virtual_calls,
            one_name,
            rtti_elsewhere,
            rtti_static,
            rtti_places,
            arm64e,
            recovery,
            iokit,
            external_methods,
            system_tables
        ],
    );
}

/// Virtual calls whose target has its lowest bit cleared first, which picks
/// the instruction set (tests/fixtures/vcalls.cpp).
fn virtual_calls() {
    for cpu in ["arm", "thumb", "mips", "rv64"] {
        gd_ok(&["open", &format!("vcalls_{cpu}.o"), "--name", cpu]);
        for (method, by) in [("Port::send", "hello"), ("Port::close", "bye")] {
            let r = rows(&on(cpu, &["find", "calls", method]));
            assert!(r.len() == 1 && fname(&r[0]) == by, "{cpu} {method}: {r:?}");
        }
    }
}

/// Two files' classes of one name, in their anonymous namespaces
/// (tests/fixtures/twins.cpp): with symbols, and in a PE by RTTI alone.
fn one_name() {
    for (file, program) in [("twins", "twins"), ("twins.exe", "twins_exe")] {
        gd_ok(&["open", file, "--name", program]);
        let ls = rows(&on(program, &["class", "ls", "Impl"]));
        assert_eq!(ls.len(), 2, "{file}: {ls:?}");
        let name = ls[0]["class"].as_str().unwrap();
        assert_eq!(ls[1]["class"], name, "{file}");
        let mut bases: Vec<_> = ls.iter().map(|r| r["bases"].to_string()).collect();
        bases.sort();
        assert_eq!(bases, [r#"["Base","Other"]"#, r#"["Base"]"#], "{file}");

        let said = |args: &[&str]| {
            let o = gd(&[&["-d", program], args].concat());
            let note = String::from_utf8_lossy(&o.stderr).into_owned();
            assert!(note.contains("2 classes have the name"), "{args:?}: {note}");
            (ok(args, o), note)
        };
        said(&["class", "get", name]);
        said(&["class", "slots", name]);
    }
    // Whose field it is the vtable says that holds the method.
    let name = "(anonymous_namespace)::Impl";
    let ls = rows(&on("twins", &["class", "ls", "Impl"]));
    let table = |bases: &Json| {
        let row = ls.iter().find(|r| r["bases"] == *bases).unwrap();
        row["vtable"].clone()
    };
    let (one, two) = (table(&json!(["Base"])), table(&json!(["Base", "Other"])));
    let fields = rows(&on("twins", &["class", "fields", name]));
    let at = |vtable: &Json| -> Vec<&Json> {
        let of = fields.iter().filter(|r| r["vtable"] == *vtable);
        of.map(|r| &r["offset"]).collect()
    };
    assert_eq!(at(&one), ["0x8"], "{fields:?}");
    assert_eq!(at(&two), ["0x0", "0x18"], "{fields:?}");
    conventions_known();
}

/// The calling conventions' names, which an undo makes Ghidra forget, are
/// read again before a request's threads look for `__thiscall`, or methods
/// lose their `this`.
fn conventions_known() {
    on("twins", &["cmt", "set", "run", "undone"]);
    on("twins", &["undo"]);
    let code = "Object at = p.getDataTypeManager();\n\
        for (String name : List.of(\"callingConventionAdapter\", \"callingConventionIDToNameMap\")) {\n\
            Class<?> c = at.getClass();\n\
            while (!Arrays.stream(c.getDeclaredFields()).anyMatch(f -> f.getName().equals(name))) c = c.getSuperclass();\n\
            var field = c.getDeclaredField(name);\n\
            field.setAccessible(true);\n\
            at = field.get(at);\n\
        }\n\
        String.valueOf(at)";
    let names = on("twins", &["java", code]);
    assert!(names.contains("__thiscall"), "{names}");
}

/// Which base a second vtable is for, where an empty one is at the same
/// place (tests/fixtures/places.cpp).
fn rtti_places() {
    // In Microsoft's ABI each base has a vtable here.
    let wants = [
        (
            "places.so",
            vec![
                ("Remote", Some("Foreign")),
                ("Screen", None),
                ("Speaker", Some("Sound")),
                ("Window", Some("Output")),
            ],
        ),
        (
            "places.dll",
            vec![
                ("Screen", None),
                ("Speaker", Some("Sound")),
                ("Window", Some("Output")),
            ],
        ),
    ];
    for (file, want) in wants {
        gd_ok(&["open", file]);
        for (class, base) in want {
            let r = rows(&on(file, &["class", "slots", class]));
            let second: Vec<_> = r.iter().filter(|s| s["offset"].is_i64()).collect();
            assert_eq!(second.len(), 1, "{file}: {class}: {r:?}");
            assert_eq!(second[0]["base"].as_str(), base, "{file}: {class}: {r:?}");
        }
    }
}

/// Microsoft's RTTI, linked and in an object file, and Mach-O's
/// (tests/fixtures/rtti.cpp).
fn rtti_elsewhere() {
    let d = json_obj("open", &gd_ok(&["open", "rtti.dll", "--name", "ms"]));
    assert_eq!(d["vtables_named"], 4, "{d}");
    gd_ok(&["open", "rtti32.obj", "--name", "ms32"]);
    gd_ok(&["open", "rtti_macho.o", "--name", "macho"]);
    // Exports are counted as they are listed.
    let listed = on("ms", &["sym", "ls", "-f", "export", "--count"]);
    let info = json_obj("info", &on("ms", &["info"]));
    assert_eq!(info["exports"].to_string(), listed.trim(), "{info}");
    let slot = |db: &str| if db == "ms32" { 4 } else { 8 };
    // In Microsoft's ABI a method that overrides a second base's has no slot
    // in the class's first table.
    for (db, slots) in [("ms", 3), ("ms32", 3), ("macho", 4)] {
        let r = rows(&on(db, &["class", "ls"]));
        let class = |n: &str| {
            r.iter()
                .find(|c| c["class"] == n)
                .unwrap_or_else(|| panic!("{db}: {n}: {r:?}"))
        };
        assert_eq!(r.len(), 4, "{db}: {r:?}");
        assert!(class("Reader").get("bases").is_none(), "{db}: {r:?}");
        let (file, log) = (class("io::File"), class("io::Log<long>"));
        assert_eq!(file["bases"], json!(["Reader", "Writer"]), "{db}");
        assert_eq!(log["bases"], json!(["io::File"]), "{db}");
        assert_eq!(log["slots"], slots, "{db}: {log}");
        let second = &log["secondary"][0];
        assert!(
            second["slots"] == 1 && second["offset"] == -2 * slot(db),
            "{db}: Writer's: {log}"
        );
        // A method where the table has it.
        let r = rows(&on(db, &["class", "slots", "io::Log<long>"]));
        assert_eq!(r[1]["slot"], format!("0x{:x}", slot(db)), "{db}: {r:?}");
        if db != "ms" {
            assert_eq!(r[1]["target"], "Reader::peek", "{db}: {r:?}");
        }
    }

    // A stripped image's constructors say whose they are, and its tables'
    // names are targets.
    let c = on("ms", &["dec", "make"]);
    assert!(
        c.contains("&io::Log<long>::vftable;") && c.contains("&io::File::vftable"),
        "{c}"
    );
    let r = rows(&on(
        "ms",
        &["mem", "read", "io::File::vftable_for_Writer", "--as", "ptr"],
    ));
    assert!(
        r[0]["vtable"] == "io::File::vftable_for_Writer" && r[0]["slot"] == "0x0",
        "{r:?}"
    );
    let r = rows(&on("ms", &["xref", "to", "io::Log<long>::vftable"]));
    assert!(r.iter().any(|x| fname(x) == "make"), "{r:?}");

    // Mach-O's have them, where the pointer is two words into the table; rows
    // count from the table's start.
    let r = first_row(&on("macho", &["addr", "io::File::vftable_for_Writer"]));
    let loc = r["loc"].as_str().unwrap_or_default();
    assert!(loc.starts_with("io::File::vtable+0x"), "{r}");

    // The assembler's `ltmp0`, where `_make` starts, is not its name.
    let f = json_obj("fn get", &on("macho", &["fn", "get", "make"]));
    assert_eq!(f["address"], "00000000", "{f}");
}

/// A static program without symbols (tests/fixtures/statics.cpp).
fn rtti_static() {
    gd_ok(&["open", "statics"]);
    let st = |args: &[&str]| rows(&on("statics", args));
    let r = st(&["class", "ls"]);
    let class = |n: &str| {
        r.iter()
            .find(|c| c["class"] == n)
            .unwrap_or_else(|| panic!("{n}: {r:?}"))
    };
    assert_eq!(r.len(), 10, "with the runtime's three: {r:?}");
    assert_eq!(class("io::File")["bases"], json!(["Reader", "Writer"]));
    assert_eq!(class("Deep")["bases"], json!(["Square"]));
    assert!(
        class("Reader")["slots"] == 2 && class("Reader").get("secondary").is_none(),
        "a handler's pointer to the type is no table: {r:?}"
    );

    // The C says whose objects a function makes.
    let r = st(&["xref", "to", "io::File::vftable"]);
    let c = on("statics", &["dec", r[0]["from"].as_str().unwrap()]);
    for t in ["io::Log<int>", "io::File", "Deep", "Square"] {
        assert!(c.contains(&format!("&{t}::vftable;")), "{t}: {c}");
    }
    assert!(c.contains("&io::File::vftable_for_Writer;"), "{c}");

    // What a call through its second base reaches is there too.
    let r = st(&["class", "slots", "io::Log<int>"]);
    assert_eq!(r.len(), 6, "{r:?}");
    let writer: Vec<_> = r.iter().filter(|x| x["base"] == "Writer").collect();
    assert!(
        writer.len() == 2 && writer[0]["slot"] == "0x0" && writer[0]["offset"] == -16,
        "{r:?}"
    );
    assert!(r[0].get("base").is_none(), "{r:?}");

    // An abstract class has none of its own.
    assert!(class("Shape").get("vtable").is_none());
    let r = st(&["class", "slots", "Shape"]);
    assert!(
        r.len() == 2 && r.iter().all(|x| x["class"] == "Square"),
        "{r:?}"
    );
}

fn cxx_classes() {
    // C++ classes from RTTI in a stripped binary: data and relocations,
    // no analysis needed.
    gd_ok(&["open", "shapes", "--no-analyze"]);
    let sh = |args: &[&str]| on("shapes", args);
    let out = sh(&["class", "ls"]);
    let r = rows(&out);
    let class = |n: &str| r.iter().find(|c| c["class"] == n).cloned();
    let rect = class("geo::Rect").unwrap_or_else(|| panic!("geo::Rect:\n{out}"));
    // ~Rect (complete, deleting), area, name: the next object is not a slot.
    assert!(
        rect["bases"] == json!(["geo::Shape"]) && rect["slots"] == 4 && rect["vtable"].is_string(),
        "geo::Rect: {rect}"
    );
    assert!(class("geo::Shape").is_some() && class("geo::Circle").is_some());
    assert_eq!(rows(&sh(&["class", "ls", "circ"])).len(), 1, "PATTERN");
    // A pointer reads as an address, as addresses print everywhere.
    let v = first_row(&sh(&[
        "mem",
        "read",
        rect["vtable"].as_str().unwrap(),
        "--as",
        "ptr",
        "-n",
        "1",
    ]))["value"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        !v.starts_with("0x") && u64::from_str_radix(&v, 16).is_ok(),
        "ptr value: {v}"
    );
    let shape = json_obj("class get", &sh(&["class", "get", "geo::Shape"]));
    assert_eq!(
        shape["derived"],
        json!(["geo::Circle", "geo::Rect"]),
        "class get: {shape}"
    );
    let (_, err) = gd_err(&["-d", "shapes", "class", "get", "geo::Rec"]);
    assert!(err.contains("tip: did you mean geo::Rect?"), "{err}");

    // Virtual calls: no symbol names the vtables, RTTI does.
    gd_ok(&["open", "shapes", "--analyze"]);
    let slots = rows(&sh(&["class", "slots", "geo::Rect"]));
    assert_eq!(slots.len(), 4, "class slots");
    // Rect's area: slot 0x10, after the two destructors.
    let cell = first_row(&sh(&["addr", "geo::Rect::vtable+0x20"]));
    assert_eq!(cell["address"], slots[2]["address"], "{slots:?}");
    assert!(
        cell["vtable"] == "geo::Rect::vtable" && cell["slot"] == "0x10",
        "a vtable slot from RTTI: {cell}"
    );
    let area = cell["target"].as_str().unwrap_or_default().to_string();
    let by_slot = sh(&["find", "calls", "geo::Rect::vtable+0x20"]);
    let r = rows(&by_slot);
    assert!(
        !r.is_empty()
            && r.iter()
                .all(|r| r["slot"] == "0x10" && r["kind"] == "computed_call"),
        "virtual calls of slot 0x10:\n{by_slot}"
    );
    assert_eq!(
        sh(&["find", "calls", &area]),
        by_slot,
        "by function = by its slot"
    );
    assert!(
        r.iter().all(|r| r["maybe"] == true),
        "nothing says whose slot 0x10 it is:\n{by_slot}"
    );
    let r = rows(&sh(&["cg", "callers", &area]));
    assert!(
        !r.is_empty()
            && r.iter()
                .all(|r| r["virtual"] == true && r["slot"] == "0x10" && r["maybe"] == true),
        "cg callers has the virtual calls: {r:?}"
    );
    let slot = ["cg", "callers", "geo::Rect::vtable+0x20", "--depth", "2"];
    assert_eq!(rows(&sh(&slot)), r, "the slot's, which may be another's");
}

fn arm64e() {
    // arm64e-style code (tests/fixtures/pac.s): vtable pointers
    // authenticated and checked before the slot load.
    gd_ok(&["open", "pac.o"]);
    let pac = |args: &[&str]| on("pac", args);
    // The call past the b.eq/brk pointer check; Chan::submit's call through
    // the same slot is left out: its discriminator names another method.
    let o = gd(&["-d", "pac", "find", "calls", "Dev::boot"]);
    let (out, err) = (
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr),
    );
    let r = rows(&out);
    assert!(
        r.len() == 1
            && fname(&r[0]) == "call_boot"
            && r[0]["slot"] == "0x8"
            && r[0]["kind"] == "computed_call"
            && r[0]["disc"] == "0xcdd"
            && r[0]["method"] == "Base::boot",
        "a call to Base::boot (pure there), Dev's override: {out}"
    );
    assert!(
        err.contains("1 call through the same slot left out"),
        "the other method's call: {err}"
    );
    // xref to and cg have the virtual calls too.
    let r2 = rows(&pac(&["xref", "to", "Dev::boot"]));
    assert!(
        r2.contains(&r[0]) && r2.iter().any(|r| r["vtable"] == "Dev::vtable"),
        "xref to a virtual method: {r2:?}"
    );
    // A comment, a tag, a variable's name or a function's change no call, so
    // what is known of them stays; a change of the code is one.
    let calls = || rows(&pac(&["find", "calls", "Dev::boot"]));
    let at = r[0]["from"].as_str().unwrap();
    for write in [
        &["cmt", "set", at, "here"][..],
        &["tag", "add", "call_boot", "seen"],
        &["sym", "rename", "call_boot", "boots"],
    ] {
        pac(write);
        assert_eq!(calls().len(), 1, "after {write:?}");
    }
    assert_eq!(fname(&calls()[0]), "boots", "by its new name");
    pac(&["sym", "rename", "boots", "call_boot"]);
    pac(&["patch", "nop", at]);
    let left = calls();
    assert!(
        left.iter().all(|c| fname(c) != "call_boot"),
        "the call is gone: {left:?}"
    );
    pac(&["undo"]);
    assert_eq!(calls(), r, "and back");
    let c = rows(&pac(&["cg", "callers", "Dev::boot"]));
    assert!(
        c.len() == 1
            && c[0]["name"] == "call_boot"
            && c[0]["virtual"] == true
            && c[0].get("maybe").is_none(),
        "cg callers of a virtual method: {c:?}"
    );
    // It goes on through a call whose method is certain.
    let up = rows(&pac(&["cg", "callers", "Dev::boot", "--depth", "2"]));
    assert!(
        up.len() == 2
            && up[0] == c[0]
            && up[1]["name"] == "boot_all"
            && up[1]["parent"] == "call_boot",
        "the callers of a virtual call's function: {up:?}"
    );
    let to = rows(&pac(&["cg", "callees", "call_boot"]));
    assert!(
        to.len() == 1 && to[0]["name"] == "Dev::boot" && to[0]["disc"] == "0xcdd",
        "a virtual call's callee, by its discriminator: {to:?}"
    );
    // `fn mem --depth` goes on into it, and says what it couldn't follow.
    let said = |f: &str| {
        let o = gd(&["-d", "pac", "fn", "mem", f, "--depth", "1"]);
        String::from_utf8_lossy(&o.stderr).into_owned()
    };
    let boot = said("call_boot");
    assert!(
        !boot.contains("not followed")
            && boot.contains(
                "1 virtual call went on into the only method here that it may reach (Dev::boot)"
            ),
        "{boot}"
    );
    assert!(said("call_stop").contains(
        "1 call through a pointer was not followed, so what it reaches isn't here: call_stop (1)"
    ));
    assert_eq!(rows(&pac(&["xref", "to", "Base::boot"])), r);
    // No function is named Base::boot: the method as Base declares it.
    assert_eq!(rows(&pac(&["find", "calls", "Base::boot"])), r);
    let all = ["cg", "callers", "Base::boot", "--depth", "2"];
    assert_eq!(rows(&pac(&all)), up);
    let (_, err) = gd_err(&["-d", "pac", "cg", "callers", "Base::bot"]);
    assert!(err.contains("no function named 'Base::bot'"), "{err}");
    let r = rows(&pac(&["find", "calls", "Dev::stop"]));
    assert!(
        r.len() == 1
            && fname(&r[0]) == "call_stop"
            && r[0]["slot"] == "0x0"
            && r[0]["kind"] == "computed_jump"
            && r[0]["method"] == "Base::stop",
        "the authenticated tail call: {r:?}"
    );
    let r = rows(&pac(&["find", "calls", "Chan::submit"]));
    assert!(
        r.len() == 1
            && fname(&r[0]) == "call_submit"
            && r[0]["disc"] == "0xb59"
            && r[0]["method"] == "Chan::submit",
        "the same slot, another class's method: {r:?}"
    );
    // No RTTI: the classes come from their vtable symbols.
    let r = rows(&pac(&["class", "ls"]));
    assert!(
        r.len() == 3
            && r[2]["class"] == "Dev"
            && r[2].get("typeinfo").is_none()
            && r[2]["slots"] == 2,
        "classes from their vtable symbols: {r:?}"
    );
    let r = first_row(&pac(&[
        "mem",
        "read",
        "Dev::vtable+0x18",
        "--as",
        "ptr",
        "-n",
        "1",
    ]));
    assert!(
        r["vtable"] == "Dev::vtable" && r["slot"] == "0x8",
        "a pointer in a vtable carries its slot: {r}"
    );
    // A constant built over four instructions: found where it is complete.
    let r = rows(&pac(&["find", "const", "0xc08e21e84820490"]));
    assert!(
        r.len() == 1
            && fname(&r[0]) == "put_magic"
            && r[0]["register"] == "x8"
            && r[0]["text"].as_str().is_some_and(|t| t.starts_with("movk")),
        "movz/movk constant: {r:?}"
    );
    // A NOP in the architecture's own encoding.
    let put = r[0]["address"].as_str().unwrap().to_string();
    pac(&["patch", "nop", &put]);
    let r = rows(&pac(&["dis", &put, "-n", "1", "-o", "jsonl"]));
    assert!(
        r[0]["bytes"] == "1f2003d5" && r[0]["mnemonic"] == "nop",
        "an A64 NOP: {r:?}"
    );
    pac(&["undo"]);
    // A virtual call analysis resolved keeps what its site says.
    let call = rows(&pac(&["find", "calls", "Dev::boot"]))[0]["from"]
        .as_str()
        .unwrap()
        .to_string();
    let script = base().join("Resolved.java");
    std::fs::write(
        &script,
        format!(
            "import ghidra.app.script.GhidraScript;\n\
             import ghidra.program.model.symbol.*;\n\
             public class Resolved extends GhidraScript {{\n\
               @Override public void run() throws Exception {{\n\
                 var to = getSymbols(\"boot\", getNamespace(null, \"Dev\")).get(0).getAddress();\n\
                 currentProgram.getReferenceManager().addMemoryReference(toAddr(0x{call}L), to,\n\
                   RefType.COMPUTED_CALL, SourceType.USER_DEFINED, 0);\n\
               }}\n\
             }}\n"
        ),
    )
    .unwrap();
    pac(&["script", "run", script.to_str().unwrap()]);
    let r = rows(&pac(&["find", "calls", "Dev::boot"]));
    assert!(
        r.len() == 1
            && r[0]["from"] == call.as_str()
            && r[0]["slot"] == "0x8"
            && r[0]["disc"] == "0xcdd"
            && r[0]["method"] == "Base::boot",
        "a resolved virtual call: {r:?}"
    );
    // An entry point outside memory (a misread thinned kernel) is named.
    let script = base().join("BadEntry.java");
    std::fs::write(
        &script,
        "import ghidra.app.script.GhidraScript;\n\
         public class BadEntry extends GhidraScript {\n\
           @Override public void run() throws Exception {\n\
             var a = toAddr(0xdead0000L);\n\
             currentProgram.getSymbolTable().createLabel(a, \"entry\", ghidra.program.model.symbol.SourceType.IMPORTED);\n\
             currentProgram.getSymbolTable().addExternalEntryPoint(a);\n\
           }\n\
         }\n",
    )
    .unwrap();
    pac(&["script", "run", script.to_str().unwrap()]);
    let o = gd(&["-d", "pac", "info"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("entry point dead0000 is outside memory") && err.contains("gd fn create"),
        "info names an entry outside memory: {err}"
    );
}

fn recovery() {
    // What analysis gets wrong in an arm64e kext (tests/fixtures/
    // recover.s), put right after it; --no-recover leaves it.
    let plain = json_obj(
        "open --no-recover",
        &gd_ok(&["open", "recover.o", "--name", "plain", "--no-recover"]),
    );
    assert!(plain.get("jump_tables").is_none(), "{plain}");
    assert!(plain.get("strings_added").is_none(), "{plain}");
    let size = |db: &str| {
        json_obj("fn get", &on(db, &["fn", "get", "dispatch"]))["size"]
            .as_u64()
            .unwrap_or_default()
    };
    assert!(size("plain") < 104, "Ghidra reads no hardened jump table");
    let fixed = json_obj("open", &gd_ok(&["open", "recover.o", "--name", "recover"]));
    assert_eq!(fixed["jump_tables"], 1, "{fixed}");
    let found = |db: &str| json_obj("info", &on(db, &["info"]))["recovered"]["jump_tables"].clone();
    assert!(found("recover") == 1 && found("plain").is_null());
    // The switch's 4 cases, up to its retab.
    assert_eq!(size("recover"), 104);
    let c = on("recover", &["dec", "dispatch"]);
    assert!(c.contains("case 3:"), "the switch in the C:\n{c}");
    // The slot's offset added from a register: mov x17,#0x750; add x16,x16,x17.
    let r = rows(&on("recover", &["find", "calls", "Big::bigm"]));
    assert!(
        r.len() == 1
            && fname(&r[0]) == "call_bigm"
            && r[0]["slot"] == "0x750"
            && r[0]["disc"] == "0x6ae9"
            && r[0]["method"] == "Big::bigm",
        "a virtual call through slot 0x750: {r:?}"
    );
}

fn iokit() {
    // An IOKit kext's classes (tests/fixtures/iokit.s, arm64e Mach-O):
    // OSMetaClass registrations, methods of other images, qualified calls.
    gd_ok(&["open", "iokit.o"]);
    let io = |args: &[&str]| on("iokit", args);
    let out = io(&["class", "ls"]);
    let r = rows(&out);
    let class = |name: &str| {
        r.iter()
            .find(|c| c["class"] == name)
            .cloned()
            .unwrap_or_default()
    };
    assert!(
        r.len() == 5
            && class("Drv")["bases"] == json!(["IOService"])
            && class("Drv")["size"] == 136
            && class("Sub")["bases"] == json!(["Drv"])
            && class("Sub")["size"] == 0x12345
            && class("Look")["bases"] == json!(["OSObject"])
            && class("Look")["size"] == 64
            && class("Drv")["slots"] == 4
            && class("Leaf")["bases"] == json!(["Mid"]),
        "bases and sizes from the registrations (one in another image, from the GOT; one in x19; one in mov+movk): {out}"
    );
    assert!(
        class("Mid")["size"] == 48 && class("Mid").get("vtable").is_none(),
        "a registered class without a vtable: {out}"
    );
    let slots = rows(&io(&["class", "slots", "Mid"]));
    assert!(
        slots
            .iter()
            .any(|s| s["target"] == "Leaf::ping" && s["class"] == "Leaf"),
        "{slots:?}"
    );
    // The import gives a registered class its structure: its size, and its
    // vtable with a member per slot; its virtual methods take `this`.
    let c = io(&[
        "type", "get", "Drv", "Drv_vtbl", "Mid_vtbl", "-o", "compact",
    ]);
    assert!(
        c.contains("Drv_vtbl *vtbl; // 0x0\n}; // size 0x88")
            && c.contains("_func_undefined8_voidptr *boot; // 0x10")
            && c.contains("_func_undefined8_voidptr_IOServiceptr *start; // 0x8"),
        "Drv's structure:\n{c}"
    );
    // Mid has no vtable: Leaf's, which derives from it.
    assert!(c.contains("*ping; // 0x8"), "Mid's slots from Leaf's:\n{c}");
    let f = json_obj("fn get", &io(&["fn", "get", "Drv::boot"]));
    assert!(
        f["calling"] == "__thiscall" && f["signature"].as_str().unwrap().contains("Drv * this"),
        "a virtual method takes this: {f}"
    );
    // The members it has stay when one is added; a call through the vtable
    // reads by name once its object has the type.
    io(&["type", "field", "Drv", "0x8", "e2e_x", "int"]);
    let c = io(&["type", "get", "Drv", "-o", "compact"]);
    assert!(
        c.contains("*vtbl; // 0x0\n    int e2e_x; // 0x8\n}; // size 0x88"),
        "Drv with a member:\n{c}"
    );
    io(&["type", "apply", "_call_boot", "void _call_boot(Drv *d)"]);
    let c = io(&["dec", "_call_boot", "-o", "c"]);
    assert!(
        c.contains("d->vtbl->boot)(d)"),
        "a virtual call by name:\n{c}"
    );
    io(&["undo", "-n", "2"]);
    // Without the passes, an empty structure takes the size and the vtable
    // when it gets its first member.
    gd_ok(&["open", "iokit.o", "--name", "iokit_plain", "--no-recover"]);
    on("iokit_plain", &["type", "create", "struct Drv;"]);
    let o = gd(&[
        "-d",
        "iokit_plain",
        "type",
        "field",
        "Drv",
        "0x8",
        "e2e_x",
        "int",
    ]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        o.status.success() && err.contains("Drv takes its registered size, 0x88"),
        "type field on a registered class: {err}"
    );
    let c = on("iokit_plain", &["type", "get", "Drv", "-o", "compact"]);
    assert!(
        c.contains("*vtbl; // 0x0") && c.contains("}; // size 0x88"),
        "Drv's size:\n{c}"
    );
    gd_ok(&["rm", "iokit_plain", "--force"]);
    let meta = io(&[
        "mem",
        "read",
        "Drv::MetaClass::vtable+0x10",
        "--as",
        "ptr",
        "-n",
        "1",
    ]);
    assert!(
        class("Drv")["metaclass"].is_string()
            && class("Drv")["metaclass"] == first_row(&meta)["address"],
        "Drv::MetaClass is Drv's metaclass, not a row: {out} {meta}"
    );
    // Look's vtable fits under Sub's with a boot in Drv::boot's slot, but
    // Sub's registration names Drv.
    let o = gd(&["-d", "iokit", "find", "calls", "Sub::boot"]);
    let (out, err) = (
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr),
    );
    let r = rows(&out);
    assert!(
        r.len() == 1 && fname(&r[0]) == "_call_boot" && r[0]["method"] == "Drv::boot",
        "a registered class has only its bases: {out}"
    );
    assert!(
        err.contains("1 call through the same slot left out"),
        "Look's call: {err}"
    );
    // IOService::start(IOService *) is _ZN9IOService5startEPS_: the
    // parameter a back-reference in IOService.
    let r = rows(&io(&["find", "calls", "Drv::start"]));
    assert!(
        r.len() == 1
            && fname(&r[0]) == "_call_start"
            && r[0]["disc"] == "0x3c68"
            && r[0]["method"] == "IOService::start",
        "a method first declared in a base in another image: {r:?}"
    );
    // Mid declares ping and has no vtable: its registration names it Leaf's
    // base, and the call's discriminator is the hash of Mid::ping.
    for target in ["Leaf::ping", "Mid::ping"] {
        let r = rows(&io(&["find", "calls", target]));
        assert!(
            r.len() == 1 && fname(&r[0]) == "_call_ping" && r[0]["method"] == "Mid::ping",
            "{target}: a method of a registered base without a vtable: {r:?}"
        );
    }
    // Sub::boot's Drv::boot(): through Drv's vtable, so Drv's only.
    let r = rows(&io(&["find", "calls", "Drv::boot"]));
    let qualified: Vec<_> = r.iter().filter(|c| fname(c) == "_super_boot").collect();
    assert!(
        r.len() == 2
            && qualified.len() == 1
            && qualified[0]["vtable"] == "Drv::vtable"
            && qualified[0]["slot"] == "0x10"
            && qualified[0]["method"] == "Drv::boot",
        "a qualified call: {r:?}"
    );
}

/// The external methods of two user clients (tests/fixtures/dispatch.s).
fn external_methods() {
    let d = json_obj("open dispatch.o", &gd_ok(&["open", "dispatch.o"]));
    // l_methods, l_restricted, _of_no_class's; OldClient's two, and its two
    // entries on their own.
    assert!(
        d["dispatch_tables"] == 7 && d["external_methods_named"] == 8,
        "{d}"
    );
    let dp = |args: &[&str]| on("dispatch", args);
    let i = json_obj("info", &dp(&["info"]));
    assert!(
        i["recovered"]["dispatch_tables"] == 7 && i["recovered"]["external_methods_named"] == 8,
        "{i}"
    );

    // A row for each selector of each table: its handler, and the checks.
    let out = dp(&["class", "external"]);
    let r = rows(&out);
    let row = |class: &str, selector: u64| -> Vec<&Json> {
        r.iter()
            .filter(|r| r["class"] == class && r["selector"] == selector)
            .collect()
    };
    assert_eq!(r.len(), 6 + 2 + 2 + 3 + 2, "entry 1 has no handler: {out}");
    let open = row("NewClient", 1);
    assert!(
        open.len() == 2
            && open[0]["target"] == "NewClient::externalMethod_1"
            && open[0]["scalars_in"] == 2
            && open[0]["size_in"] == 0x10
            && open[0]["scalars_out"] == 1
            && open[0].get("size_out").is_none()
            && open[0]["async"] == true
            && open[0]["entitlement"] == "com.test.private.submit"
            && open[1]["target"] == "NewClient::externalMethod_0_2"
            && open[0]["table"] != open[1]["table"],
        "both sides of a csel: {out}"
    );
    let close = row("NewClient", 2);
    assert!(
        close[0]["target"] == "NewClient::s_close" && close[0]["size_in"] == "any",
        "a handler with a name keeps it: {out}"
    );
    let old = |n| -> Vec<&str> {
        let r = row("OldClient", n);
        r.iter().filter_map(|r| r["target"].as_str()).collect()
    };
    assert!(
        old(0)
            == [
                "OldClient::externalMethod_0",
                "OldClient::externalMethod_0_2"
            ]
            && old(1) == ["OldClient::externalMethod_0_2"]
            && old(2)
                == [
                    "OldClient::externalMethod_2",
                    "OldClient::externalMethod_0_2"
                ]
            && old(7) == ["OldClient::externalMethod_7"]
            && old(9) == ["OldClient::externalMethod_9"],
        "indexed below a bound, and picked by a branch and a csel: {out}"
    );
    // _of_no_class's table starts at selector 0x10; its handler has no
    // class to be named in.
    let plain: Vec<&Json> = r.iter().filter(|r| r.get("class").is_none()).collect();
    assert!(
        plain.len() == 2
            && plain[0]["selector"] == 0x10
            && plain[1]["selector"] == 0x11
            && plain[0]["by"] == "_of_no_class"
            && plain[0]["target"].as_str().unwrap().starts_with("FUN_"),
        "{out}"
    );
    // What isn't read has no row: no other selector's entry in its place.
    for f in ["_unread", "_by_bit", "_by_switch"] {
        assert!(!out.contains(f), "{f}: {out}");
    }
    let r = rows(&dp(&["class", "external", "newc", "-f", "entitlement"]));
    assert!(r.len() == 1 && r[0]["selector"] == 1, "{r:?}");

    // What the handlers say, and the C with the tables' type.
    let note = |f: &str| {
        let g = json_obj("fn get", &dp(&["fn", "get", f]));
        g["comment"].as_str().unwrap_or_default().to_string()
    };
    let c = note("NewClient::externalMethod_1");
    assert!(
        c.starts_with("external method 1 of NewClient (the IOExternalMethodDispatch2022 table at ")
            && c.ends_with(
                ", which NewClient::externalMethod dispatches): in 2 scalars and a 0x10-byte \
                 structure, out 1 scalar; may run async; entitlement 'com.test.private.submit'"
            ),
        "{c}"
    );
    let c = note("NewClient::s_close");
    assert!(
        c.starts_with("NewClient::s_close(NewClient*, void*, IOExternalMethodArguments*)\n")
            && c.contains("external method 2 of NewClient")
            && c.ends_with("in a structure of any size, out nothing"),
        "under the demangler's: {c}"
    );
    assert!(note("NewClient::externalMethod_0_2").starts_with("external methods 0–2 of NewClient"));
    assert!(note("OldClient::externalMethod_9").contains("(the IOExternalMethodDispatch at "));
    let c = dp(&["dec", "NewClient::externalMethod_1", "-o", "c"]);
    assert!(c.contains("->scalarInput"), "the handler's arguments:\n{c}");
    let c = dp(&["dec", "NewClient::externalMethod", "-o", "c"]);
    assert!(
        c.contains("((IOUserClient2022 *)this,param_1,") && c.contains(",3,this,(void *)0)"),
        "dispatchExternalMethod takes this first:\n{c}"
    );
    let c = dp(&["dec", "OldClient::externalMethod", "-o", "c"]);
    assert!(
        c.contains("vtable_") && c.contains(" + 0x890))") && c.contains(" * 0x18"),
        "the virtual call is handed the entry:\n{c}"
    );
    let table = open[0]["table"].as_str().unwrap();
    let t = rows(&dp(&["mem", "data", "--start", table, "--end", table]));
    assert_eq!(t[0]["type"], "IOExternalMethodDispatch2022[3]", "{t:?}");
    let t = rows(&dp(&[
        "mem",
        "read",
        table,
        "--as",
        "IOExternalMethodDispatch2022",
        "-n",
        "2",
    ]));
    assert!(
        t[1]["function"] == "NewClient::externalMethod_1"
            && t[1]["allowAsync"] == "0x1"
            && t[1]["checkEntitlement"] == "com.test.private.submit",
        "{t:?}"
    );

    // Read from the tables: without the pass too, which made functions of
    // the handlers; but not the entries a virtual call is handed.
    gd_ok(&[
        "open",
        "dispatch.o",
        "--name",
        "dispatch_plain",
        "--no-recover",
    ]);
    let r = rows(&on("dispatch_plain", &["class", "external", "NewClient"]));
    assert!(
        r.len() == 6 && r[1]["target"] == "NewClient::s_close+0x10",
        "{r:?}"
    );
    gd_ok(&["rm", "dispatch_plain"]);

    // It is no work of the user's, and what is stays through another run.
    assert_eq!(work(&dp(&["export"])), Vec::<&str>::new());
    dp(&["sym", "rename", "OldClient::externalMethod_7", "sevenish"]);
    dp(&[
        "cmt",
        "set",
        "OldClient::externalMethod_9",
        "mine",
        "--kind",
        "func",
    ]);
    gd_ok(&["open", "dispatch", "--analyze"]);
    assert_eq!(note("OldClient::externalMethod_9"), "mine");
    let out = dp(&["class", "external", "OldClient", "-f", "selector = 7"]);
    assert!(out.contains("sevenish"), "{out}");
    let e = dp(&["export"]);
    assert_eq!(work(&e).len(), 2, "{e}");
}

/// A kernel's system calls, mach traps and MIG routines
/// (tests/fixtures/systables.s).
fn system_tables() {
    let d = json_obj("open systables.o", &gd_ok(&["open", "systables.o"]));
    // sysent, mach_trap_table and the names of each; MIG's subsystem and
    // its routines.
    assert!(
        d["dispatch_tables"] == 6 && d["system_calls_named"] == 5,
        "{d}"
    );
    let st = |args: &[&str]| on("systables", args);
    let all = rows(&st(&["cmt", "ls"]));
    let said = |f: &str| {
        let r = all.iter().find(|r| r["loc"] == f);
        r.and_then(|r| r["text"].as_str())
            .unwrap_or_else(|| panic!("{f}: {all:?}"))
    };
    let sysent = "(_sysent at 00000148)";
    assert_eq!(
        said("_read"),
        format!("BSD system call 3, read {sysent}: 3 arguments (12 bytes)")
    );
    // exit's handler jumps to fork's: a function each.
    assert!(said("_exit").starts_with("BSD system call 1, exit"));
    assert!(said("_fork").starts_with("BSD system call 2, fork"));
    // nosys, for two names; a handler of several traps with one.
    assert_eq!(
        said("FUN_00000004"),
        format!("BSD system calls 0, 4 {sysent}")
    );
    let traps = "(_mach_trap_table at 000001c8)";
    assert_eq!(
        said("_kern_invalid"),
        format!("mach traps 0–9, 11 {traps}, each kern_invalid")
    );
    assert_eq!(
        said("__kernelrpc_mach_vm_allocate_trap"),
        format!("mach trap 10, _kernelrpc_mach_vm_allocate_trap {traps}: 4 arguments")
    );
    let of = "(the subsystem of 3200–3202 at 00000378)";
    assert_eq!(
        said("FUN_00000034"),
        format!("server of MIG routine 3200 {of}")
    );
    assert_eq!(
        said("FUN_00000044"),
        format!("MIG routine 3202 {of}: 3 argument words, a reply of at most 0x30 bytes")
    );
    assert_eq!(
        said("FUN_0000004c"),
        format!("work of MIG routine 3202 {of}")
    );
    // No subsystem at 3300, whose largest reply is none of its routines'.
    assert_eq!(all.len(), 10, "{all:?}");
    // Trap 12's handler is code inside a function, which stays whole.
    assert_eq!(
        json_obj("fn get", &st(&["fn", "get", "_swtch_common"]))["size"],
        16
    );
    assert!(st(&["dec", "_reads_it"]).contains("_read("));
    let names = st(&["sym", "ls"]);
    for t in [
        "_sysent",
        "_syscallnames",
        "_mach_trap_table",
        "_mach_syscall_name_table",
    ] {
        assert!(names.contains(t), "{t}: {names}");
    }
    let r = rows(&st(&[
        "mem", "read", "_sysent", "--as", "sysent", "-n", "4",
    ]));
    assert!(r[3]["sy_call"] == "_read" && r[3]["sy_narg"] == 3, "{r:?}");
    let r = rows(&st(&["mem", "data"]));
    assert!(
        r.iter().any(|r| r["type"] == "mach_trap_t[13]")
            && r.iter().any(|r| r["type"] == "kern_routine_descriptor[3]"),
        "{r:?}"
    );
    assert_eq!(work(&st(&["export"])), Vec::<&str>::new());
}

/// The commands of an export.
fn work(export: &str) -> Vec<&str> {
    let all = export.lines();
    all.filter(|l| !l.starts_with('#') && !l.is_empty())
        .collect()
}
