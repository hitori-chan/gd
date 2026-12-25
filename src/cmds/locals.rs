//! The declarations of a function's local variables, in its C.

use std::ops::Range;
use std::sync::LazyLock;

/// `  char *local_48 [4];` in parts: the indent, the type, the declarator.
static DECLARATION: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^(\s*)(\S.*?)\s*((?:\*\s*)*[A-Za-z_]\w*(?:\s*\[[^\]]*\])*);$")
        .expect("a pattern")
});

/// The lines declaring the locals: from the body's `{` to the first blank
/// line, where each is a declaration, maybe with a comment behind it.
fn lines(all: &[&str]) -> Range<usize> {
    let Some(open) = all.iter().position(|l| l.trim() == "{") else {
        return 0..0;
    };
    let first = open + 1;
    let blank = all[first..].iter().position(|l| l.trim().is_empty());
    match blank {
        Some(n) if n > 0 && all[first..first + n].iter().all(|l| declares(l)) => first..first + n,
        _ => 0..0,
    }
}

fn declares(line: &str) -> bool {
    let statement = |t: &str| matches!(t, "return" | "goto");
    let line = line.split("  // ").next().unwrap_or(line);
    match DECLARATION.captures(line) {
        Some(c) => !statement(&c[2]),
        None => line.contains("(*") && line.trim_end().ends_with(");"), // a function pointer
    }
}

/// The locals' lines and the blank one after them.
pub fn block(all: &[&str]) -> Range<usize> {
    let l = lines(all);
    if l.is_empty() { l } else { l.start..l.end + 1 }
}

/// The C with one line per type of local, where its first one was:
/// `long lVar1, *plVar2;`. One with a comment keeps its own.
pub fn by_type(all: &[&str]) -> Vec<String> {
    let block = lines(all);
    let mut out: Vec<String> = Vec::with_capacity(all.len());
    let mut at: Vec<(String, usize)> = Vec::new(); // a type, and its line in `out`
    for (i, line) in all.iter().enumerate() {
        let parts = DECLARATION
            .captures(line)
            .filter(|_| block.contains(&i))
            .map(|c| (c[2].to_string(), c[3].to_string()));
        let Some((of, name)) = parts else {
            out.push((*line).to_string());
            continue;
        };
        if let Some(&(_, k)) = at.iter().find(|(t, _)| *t == of) {
            let end = out[k].len() - 1; // its `;`
            out[k].insert_str(end, &format!(", {name}"));
        } else {
            at.push((of, out.len()));
            out.push((*line).to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: [&str; 13] = [
        "int f(int a)",
        "{",
        "  long lVar1;",
        "  char *pcVar2;",
        "  long *plVar3;",
        "  undefined1 auVar4 [16];",
        "  void (*pcVar5)(int);",
        "  long lVar6;",
        "  map<int,char *> local_18;",
        "",
        "  long_call(a);",
        "  return a;",
        "}",
    ];

    #[test]
    fn locals_are_the_declarations_after_the_brace() {
        assert_eq!(block(&C), 2..10);
        for body in [
            vec!["  h();", "", "  k();"],
            vec!["  return x;", ""],
            vec!["  goto LAB_1;", ""],
            vec!["  x = 1;", "", "  k();"],
            vec!["", "  k();"],
        ] {
            let mut c = vec!["void g(void)", "{"];
            c.extend(body);
            c.push("}");
            assert_eq!(block(&c), 0..0, "{c:?}");
            assert_eq!(by_type(&c), c);
        }
    }

    #[test]
    fn one_with_a_comment_keeps_its_line() {
        let mut c = C;
        c[4] = "  long *plVar3;  // the \"next\"; or none";
        assert_eq!(block(&c), 2..10);
        let folded = by_type(&c);
        assert_eq!(folded[2], "  long lVar1, lVar6;");
        assert_eq!(folded[4], c[4]);
    }

    #[test]
    fn a_type_has_one_line() {
        assert_eq!(
            by_type(&C),
            [
                "int f(int a)",
                "{",
                "  long lVar1, *plVar3, lVar6;",
                "  char *pcVar2;",
                "  undefined1 auVar4 [16];",
                "  void (*pcVar5)(int);",
                "  map<int,char *> local_18;",
                "",
                "  long_call(a);",
                "  return a;",
                "}",
            ]
        );
    }
}
