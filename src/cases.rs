//! `dec --case N`: a switch's case in a function's C, with the labels it
//! shares its lines with, and the code its gotos go to; or, where the
//! compiler made comparisons of the switch, the lines that compare with N.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

/// How far a case's gotos are followed.
const MAX_LABELS: usize = 10;
/// The cases a miss names.
const NAMED: usize = 16;

static CASE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^( *)(?:case (.+)|default):\s*$").expect("valid"));
/// A goto's label, which the decompiler prints at the margin.
static LABEL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z_][\w:]*):\s*$").expect("valid"));
/// A comparison with a constant or a name.
static EQUAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[=!]= (-?\w+|'(?:\\.[^']*|[^'\\])')").expect("valid"));
static GOTO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bgoto ([A-Za-z_][\w:]*);").expect("valid"));

/// A case as `--case` takes it: a number (`0x40`, `64`, `-1`), a character
/// (`a`, `'\n'`), else text the label has (an enum's member, `default`).
#[derive(Debug, PartialEq, Eq)]
struct Want {
    number: Option<i128>,
    text: String,
}

impl Want {
    fn of(s: &str) -> Self {
        let text = s.trim().to_string();
        Self {
            number: number(&text).or_else(|| character(&text)),
            text,
        }
    }

    /// The label printed as `text`, for `values`, is this case's. A
    /// negative one is stored as wide as the switch's variable is.
    fn is(&self, text: &str, values: &[u64]) -> bool {
        text == self.text
            || self
                .number
                .is_some_and(|n| values.iter().any(|&v| same(i128::from(v), n)))
    }

    /// The C's `text` is a constant equal to this case.
    fn equals(&self, text: &str) -> bool {
        let value = number(text).or_else(|| text.starts_with('\'').then(|| character(text))?);
        text == self.text || value.zip(self.number).is_some_and(|(v, n)| same(v, n))
    }
}

/// One number, of which either may be stored unsigned.
fn same(a: i128, b: i128) -> bool {
    let wraps = |n: i128, u: i128| n < 0 && [8, 16, 32, 64].iter().any(|bits| u == n + (1 << bits));
    a == b || wraps(a, b) || wraps(b, a)
}

fn number(s: &str) -> Option<i128> {
    let (neg, digits) = s.strip_prefix('-').map_or((false, s), |r| (true, r));
    let v = match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(h) => u64::from_str_radix(h, 16).ok()?,
        None => digits.parse().ok()?,
    };
    Some(if neg { -i128::from(v) } else { i128::from(v) })
}

/// `a`, `'a'`, `'\n'`, `\x1b`: its code.
fn character(s: &str) -> Option<i128> {
    let inner = s
        .strip_prefix('\'')
        .and_then(|r| r.strip_suffix('\''))
        .unwrap_or(s);
    let mut chars = inner.chars();
    let first = chars.next()?;
    let rest = chars.as_str();
    if first != '\\' || rest.is_empty() {
        return rest.is_empty().then_some(i128::from(u32::from(first)));
    }
    Some(match rest {
        "n" => 10,
        "r" => 13,
        "t" => 9,
        "a" => 7,
        "b" => 8,
        "v" => 11,
        "f" => 12,
        "\\" | "'" | "\"" => i128::from(rest.as_bytes()[0]),
        _ => {
            let (digits, radix) = rest.strip_prefix('x').map_or((rest, 8), |h| (h, 16));
            i128::from(u32::from_str_radix(digits, radix).ok()?)
        }
    })
}

/// What `--case` shows: groups of line indices, those of the case's labels,
/// and what to say of a miss or of gotos not followed to their end.
#[derive(Debug, Default)]
pub struct Cut {
    pub groups: Vec<Vec<usize>>,
    pub marked: HashSet<usize>,
    pub note: Option<String>,
}

/// Each case `want` of the C's switches: its `switch` line, the labels it
/// shares its lines with, and those to the next label of its switch; then
/// the lines of the labels its gotos go to, in the order they are reached,
/// each once: to the end of their block, or the first `return`, `goto`,
/// `break` or `continue` there. `lines` are those shown, by index; `values`
/// the labels' numbers, by the same index: a `default`'s are those the
/// switch's table sends there.
#[must_use]
pub fn cut(
    all: &[&str],
    lines: &[usize],
    values: &HashMap<usize, Vec<u64>>,
    want: &str,
    name: &str,
) -> Cut {
    let key = Want::of(want);
    let text = |j: usize| all[lines[j]];
    let indent = |j: usize| text(j).len() - text(j).trim_start().len();
    // a case label's indent, text and values
    let label = |j: usize| {
        CASE.captures(text(j)).map(|c| {
            let said = c.get(2).map_or("default", |m| m.as_str().trim());
            (
                c[1].len(),
                said,
                values.get(&lines[j]).map_or(&[][..], Vec::as_slice),
            )
        })
    };
    // a goto's label or a blank line: no statement
    let skip = |j: usize| text(j).trim().is_empty() || (indent(j) == 0 && LABEL.is_match(text(j)));
    let n = lines.len();
    let mut out = Cut::default();
    let mut every: Vec<&str> = Vec::new();
    let mut groups: Vec<Vec<usize>> = Vec::new(); // positions in `lines`
    for (j, &line) in lines.iter().enumerate() {
        let Some((d, said, value)) = label(j) else {
            continue;
        };
        if !every.contains(&said) {
            every.push(said);
        }
        if !key.is(said, value) {
            continue;
        }
        out.marked.insert(line);
        let mut from = j;
        while from > 0 && label(from - 1).is_some_and(|(up, ..)| up == d) {
            from -= 1;
        }
        // a label of the case just shown
        if groups
            .last()
            .and_then(|g| g.last())
            .is_some_and(|&l| from <= l)
        {
            continue;
        }
        // the labels that share its lines, then those lines
        let body = (j + 1..n)
            .find(|&k| label(k).is_none_or(|(up, ..)| up != d))
            .unwrap_or(n);
        let to = (body..n).find(|&k| !skip(k) && indent(k) <= d).unwrap_or(n);
        let switch = (0..from)
            .rev()
            .find(|&k| !skip(k) && indent(k) <= d && label(k).is_none())
            .filter(|&k| text(k).trim_start().starts_with("switch"));
        groups.push(switch.into_iter().chain(from..to).collect());
    }
    if out.marked.is_empty() {
        for (j, &line) in lines.iter().enumerate() {
            let hit = EQUAL.captures_iter(text(j)).any(|c| key.equals(&c[1]));
            if !hit {
                continue;
            }
            out.marked.insert(line);
            // with what it governs: to the end of its block
            let to = (j + 1..n)
                .find(|&k| !skip(k) && indent(k) <= indent(j))
                .map_or(n, |k| {
                    k + usize::from(indent(k) == indent(j) && text(k).trim() == "}")
                });
            if out.groups.last().is_none_or(|g| !g.contains(&line)) {
                out.groups.push(lines[j..to].to_vec());
            }
        }
        let compared = if out.marked.is_empty() {
            String::new()
        } else {
            format!("; what compares with {want}:")
        };
        let miss = if every.is_empty() {
            format!("{name}'s C has no switch")
        } else {
            let more = every.len().saturating_sub(NAMED);
            every.truncate(NAMED);
            let more = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            format!(
                "no case {want} in {name}'s C: its switches' cases are {}{more}",
                every.join(", ")
            )
        };
        out.note = Some(miss + &compared);
        return out;
    }
    let at: HashMap<&str, usize> = (0..n)
        .filter(|&j| skip(j))
        .filter_map(|j| Some((LABEL.captures(text(j))?.get(1)?.as_str(), j)))
        .collect();
    let gotos = |group: &[usize]| -> Vec<&str> {
        let of = |&j: &usize| GOTO.captures_iter(text(j)).filter_map(|c| c.get(1));
        group.iter().flat_map(of).map(|m| m.as_str()).collect()
    };
    let mut shown: HashSet<usize> = groups.iter().flatten().copied().collect();
    let mut todo: std::collections::VecDeque<&str> = groups.iter().flat_map(|g| gotos(g)).collect();
    let mut done = HashSet::new();
    while let Some(g) = todo.pop_front() {
        let Some(&p) = at.get(g) else { continue };
        // inside what is shown already
        if !done.insert(g) || shown.contains(&p) {
            continue;
        }
        if done.len() > MAX_LABELS {
            out.note = Some(format!(
                "the gotos go on past {MAX_LABELS} labels: --grep '^{g}:' -C 20 reads the next"
            ));
            break;
        }
        let depth = (p + 1..n).find(|&j| !skip(j)).map_or(0, indent);
        let mut block = vec![p];
        for j in p + 1..n {
            if shown.contains(&j) || (!skip(j) && indent(j) < depth) {
                break;
            }
            block.push(j);
            let ends = ["return;", "return ", "goto ", "break;", "continue;"];
            let line = text(j).trim_start();
            if indent(j) == depth && ends.iter().any(|e| line.starts_with(e)) {
                break;
            }
        }
        shown.extend(&block);
        todo.extend(gotos(&block));
        groups.push(block);
    }
    out.groups = groups
        .into_iter()
        .map(|g| g.into_iter().map(|j| lines[j]).collect())
        .collect();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: &str = "\
int f(int c,int n)

{
  int iVar1;

  switch(c) {
  case 0x40:
    say(\"read\");
    if (n == 0) goto LAB_00100080;
    break;
  case OP_WRITE:
    return n;
  case 'B':
  case -2:
    switch(n) {
    case 1:
      n = 7;
    }
LAB_00100044:
    n = n + 1;
    goto LAB_00100080;
  default:
    n = 0;
  }
  use(n);
  return n;
LAB_00100080:
  if (n != 3) {
    use(4);
  }
  return n + 9;
}";

    /// The lines `--case want` shows, 1-based (`*` a marked one).
    fn show(want: &str) -> String {
        let all: Vec<&str> = C.lines().collect();
        let lines: Vec<usize> = (0..all.len()).collect();
        let values = HashMap::from([
            (6, vec![0x40]),
            (10, vec![0x41]),
            (12, vec![0x42]),
            (13, vec![0xffff_fffe]),
            (15, vec![1]),
            (21, vec![0x44, 0x46]),
        ]);
        let cut = cut(&all, &lines, &values, want, "f");
        if let Some(n) = cut.note {
            return n;
        }
        let group = |g: &Vec<usize>| {
            let mark = |i: &usize| if cut.marked.contains(i) { "*" } else { "" };
            g.iter()
                .map(|i| format!("{}{}", mark(i), i + 1))
                .collect::<Vec<_>>()
                .join(" ")
        };
        cut.groups
            .iter()
            .map(group)
            .collect::<Vec<_>>()
            .join(" -- ")
    }

    #[test]
    fn a_case_with_its_switch_and_gotos() {
        let read = "6 *7 8 9 10 -- 27 28 29 30 31";
        for want in ["0x40", "64", "@", "'@'"] {
            assert_eq!(show(want), read, "{want}");
        }
        assert_eq!(show("OP_WRITE"), "6 *11 12");
        assert_eq!(show("0x41"), "6 *11 12");
        // labels sharing lines; a switch in a case; a label at the margin
        let both = "14 15 16 17 18 19 20 21 -- 27 28 29 30 31";
        assert_eq!(show("B"), format!("6 *13 {both}"));
        assert_eq!(show("-2"), format!("6 13 *{both}"));
        assert_eq!(show("1"), "15 *16 17");
        assert_eq!(show("default"), "6 *22 23");
        assert_eq!(show("0x46"), "6 *22 23");
    }

    #[test]
    fn labels_that_share_their_code() {
        let c = "\
void f(int c)

{
  switch(c) {
  case 1:
  case 2:
  case 3:
  case 4:
    foo();
    break;
  case 5:
    bar();
  }
}";
        let all: Vec<&str> = c.lines().collect();
        let lines: Vec<usize> = (0..all.len()).collect();
        for want in ["1", "2", "4"] {
            let groups = cut(&all, &lines, &HashMap::new(), want, "f").groups;
            let shown: Vec<&str> = groups.iter().flatten().map(|&i| all[i].trim()).collect();
            assert!(shown.contains(&"foo();"), "{want}: {shown:?}");
            assert!(!shown.contains(&"bar();"), "{want}: {shown:?}");
        }
    }

    #[test]
    fn a_miss_names_the_cases() {
        assert_eq!(
            show("9"),
            "no case 9 in f's C: its switches' cases are 0x40, OP_WRITE, 'B', -2, 1, default"
        );
        let none = cut(
            &["void g(void)", "{", "}"],
            &[0, 1, 2],
            &HashMap::new(),
            "1",
            "g",
        );
        assert_eq!(none.note.as_deref(), Some("g's C has no switch"));
        // a switch the compiler made comparisons of
        let c = "\
int g(int c)

{
  if (c == -7) {
    a();
    return 1;
  }
  if ((n < 3) && (c != 0x777)) {
    return 9;
  }
  return b(c == 'A');
}";
        let all: Vec<&str> = c.lines().collect();
        let lines: Vec<usize> = (0..all.len()).collect();
        let cut = |want| cut(&all, &lines, &HashMap::new(), want, "g");
        for want in ["-7", "0xfffffff9"] {
            let at = cut(want);
            assert_eq!(at.groups, [[3, 4, 5, 6]], "{want}");
            assert!(at.marked.contains(&3) && at.marked.len() == 1);
            assert!(at.note.unwrap().contains("no switch; what compares with"));
        }
        assert_eq!(cut("0x777").groups, [[7, 8, 9]]);
        assert_eq!(cut("A").groups, [[10]]);
        assert!(cut("3").groups.is_empty(), "no comparison for equality");
    }

    #[test]
    fn cases_as_typed() {
        for (typed, number) in [
            ("0x6D", Some(0x6d)),
            ("-1", Some(-1)),
            ("5", Some(5)),
            ("a", Some(97)),
            ("'\\n'", Some(10)),
            ("'\\x1b'", Some(0x1b)),
            ("'\\0'", Some(0)),
            ("OP_READ", None),
            ("default", None),
        ] {
            assert_eq!(Want::of(typed).number, number, "{typed}");
        }
    }
}
