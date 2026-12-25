//! Line diffs (Myers' O(ND) algorithm) and unified-diff text, for `diff fn`.

/// One line of a diff: in both (`Same`), only the first (`Del`), only the
/// second (`Add`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Same(usize, usize),
    Del(usize),
    Add(usize),
}

/// The shortest edit script from `a` to `b`.
#[must_use]
pub fn diff<T: PartialEq>(a: &[T], b: &[T]) -> Vec<Op> {
    let (n, m) = (a.len(), b.len());
    let max = n + m;
    // v[at(k)]: how far along diagonal k (x - y = k) round d has reached
    let at = |k: isize| (k + max.cast_signed()).cast_unsigned();
    let mut v = vec![0usize; 2 * max + 2];
    // Round d reads and writes diagonals -d..=d only, so the walk back
    // needs only those of each round's frontier: O(D²) in all, not
    // O((N+M)·D).
    let mut trace: Vec<Vec<usize>> = Vec::new();
    'outer: for d in 0..=max.cast_signed() {
        trace.push(v[at(-d)..=at(d)].to_vec());
        for k in (-d..=d).step_by(2) {
            let mut x = if k == -d || (k != d && v[at(k - 1)] < v[at(k + 1)]) {
                v[at(k + 1)]
            } else {
                v[at(k - 1)] + 1
            };
            let mut y = (x.cast_signed() - k).cast_unsigned();
            while x < n && y < m && a[x] == b[y] {
                x += 1;
                y += 1;
            }
            v[at(k)] = x;
            if x >= n && y >= m {
                break 'outer;
            }
        }
    }
    // Walk back through the saved frontiers.
    let mut ops = Vec::new();
    let (mut x, mut y) = (n, m);
    for (d, v) in trace.iter().enumerate().rev() {
        let d = d.cast_signed();
        let get = |k: isize| v[(k + d).cast_unsigned()];
        let k = x.cast_signed() - y.cast_signed();
        let down = k == -d || (k != d && get(k - 1) < get(k + 1));
        let pk = if down { k + 1 } else { k - 1 };
        // where this round's snake starts: after the previous round's edit
        // (round 0's starts at the beginning)
        let (px, py) = if d == 0 {
            (0, 0)
        } else {
            let px = get(pk);
            (px, (px.cast_signed() - pk).cast_unsigned())
        };
        while x > px && y > py {
            x -= 1;
            y -= 1;
            ops.push(Op::Same(x, y));
        }
        if d > 0 {
            if down {
                y -= 1;
                ops.push(Op::Add(y));
            } else {
                x -= 1;
                ops.push(Op::Del(x));
            }
        }
    }
    ops.reverse();
    ops
}

/// The hunks of a unified diff, line by line, with `context` lines around
/// each change (none when equal). `ops` is `diff(a, b)`.
#[must_use]
pub fn hunks(a: &[&str], b: &[&str], ops: &[Op], context: usize) -> Vec<String> {
    let mut out = Vec::new();
    let changed: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter(|(_, o)| !matches!(o, Op::Same(..)))
        .map(|(i, _)| i)
        .collect();
    let mut i = 0;
    while i < changed.len() {
        // a hunk: changes no more than 2*context same lines apart
        let start = changed[i].saturating_sub(context);
        let mut end = changed[i];
        while i + 1 < changed.len() && changed[i + 1] - end <= 2 * context + 1 {
            i += 1;
            end = changed[i];
        }
        let end = (end + context + 1).min(ops.len());
        let hunk = &ops[start..end];
        // the first line of each side from here on: how many come before
        let a0 = ops[start..].iter().find_map(|o| match *o {
            Op::Same(x, _) | Op::Del(x) => Some(x),
            Op::Add(_) => None,
        });
        let b0 = ops[start..].iter().find_map(|o| match *o {
            Op::Same(_, y) | Op::Add(y) => Some(y),
            Op::Del(_) => None,
        });
        let na = hunk.iter().filter(|o| !matches!(o, Op::Add(_))).count();
        let nb = hunk.iter().filter(|o| !matches!(o, Op::Del(_))).count();
        // a side with no line in the hunk is named by the line before it
        out.push(format!(
            "@@ -{},{na} +{},{nb} @@",
            a0.unwrap_or(a.len()) + usize::from(na > 0),
            b0.unwrap_or(b.len()) + usize::from(nb > 0)
        ));
        out.extend(hunk.iter().map(|o| match *o {
            Op::Same(x, _) => format!(" {}", a[x]),
            Op::Del(x) => format!("-{}", a[x]),
            Op::Add(y) => format!("+{}", b[y]),
        }));
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply(a: &[&str], b: &[&str], ops: &[Op]) -> Vec<String> {
        // the script turns a into b
        let mut out = Vec::new();
        for o in ops {
            match *o {
                Op::Same(x, y) => {
                    assert_eq!(a[x], b[y]);
                    out.push(a[x].to_string());
                }
                Op::Add(y) => out.push(b[y].to_string()),
                Op::Del(_) => {}
            }
        }
        out
    }

    /// The length of the longest common subsequence, by dynamic programming.
    fn lcs(a: &[u8], b: &[u8]) -> usize {
        let mut row = vec![0usize; b.len() + 1];
        for x in a {
            let mut diag = 0;
            for (j, y) in b.iter().enumerate() {
                let up = row[j + 1];
                row[j + 1] = if x == y { diag + 1 } else { up.max(row[j]) };
                diag = up;
            }
        }
        row[b.len()]
    }

    #[test]
    fn valid_and_minimal_on_many_inputs() {
        // a small alphabet makes many equal lines, the hard case
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = |k: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % k
        };
        for _ in 0..500 {
            let (n, m) = (next(40) as usize, next(40) as usize);
            let a: Vec<u8> = (0..n).map(|_| b'a' + next(4) as u8).collect();
            let b: Vec<u8> = (0..m).map(|_| b'a' + next(4) as u8).collect();
            let ops = diff(&a, &b);
            let (mut x, mut y) = (0, 0);
            for o in &ops {
                match *o {
                    Op::Same(i, j) => {
                        assert_eq!((i, j), (x, y), "in order");
                        assert_eq!(a[i], b[j]);
                        (x, y) = (x + 1, y + 1);
                    }
                    Op::Del(i) => {
                        assert_eq!(i, x);
                        x += 1;
                    }
                    Op::Add(j) => {
                        assert_eq!(j, y);
                        y += 1;
                    }
                }
            }
            assert_eq!((x, y), (n, m), "all of both");
            let same = ops.iter().filter(|o| matches!(o, Op::Same(..))).count();
            assert_eq!(same, lcs(&a, &b), "shortest: {a:?} → {b:?}");
        }
    }

    #[test]
    fn shortest_scripts() {
        let a = ["a", "b", "c", "a", "b", "b", "a"];
        let b = ["c", "b", "a", "b", "a", "c"];
        let ops = diff(&a, &b);
        assert_eq!(apply(&a, &b, &ops), b.map(String::from));
        assert_eq!(
            ops.iter().filter(|o| !matches!(o, Op::Same(..))).count(),
            5,
            "Myers' paper: D = 5"
        );
        let (a, b) = (["a", "b", "c", "d"], ["a", "b", "x", "d"]);
        assert_eq!(
            apply(&a, &b, &diff(&a, &b)),
            b.map(String::from),
            "common lines first"
        );
        assert!(diff::<&str>(&[], &[]).is_empty());
        assert_eq!(diff(&["x"], &[]), [Op::Del(0)]);
        assert_eq!(diff(&[], &["x"]), [Op::Add(0)]);
    }

    fn of(a: &str, b: &str, context: usize) -> Vec<String> {
        let (a, b): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
        hunks(&a, &b, &diff(&a, &b), context)
    }

    #[test]
    fn hunks_with_context() {
        let a: String = (1..=20).map(|i| format!("l{i}\n")).collect();
        let b = a.replace("l5\n", "L5\n").replace("l18\n", "");
        let h = of(&a, &b, 2);
        assert_eq!(
            h[..7],
            ["@@ -3,5 +3,5 @@", " l3", " l4", "-l5", "+L5", " l6", " l7"]
        );
        assert_eq!(
            h[7..],
            ["@@ -16,5 +16,4 @@", " l16", " l17", "-l18", " l19", " l20"]
        );
        assert!(of("a\nb", "a\nb", 3).is_empty());
    }

    #[test]
    fn a_side_with_no_lines_names_the_line_before() {
        // as GNU diff -U 0
        assert_eq!(of("a\nb", "a\nx\nb", 0), ["@@ -1,0 +2,1 @@", "+x"]);
        assert_eq!(of("a\nx\nb", "a\nb", 0), ["@@ -2,1 +1,0 @@", "-x"]);
        assert_eq!(of("", "x", 3), ["@@ -0,0 +1,1 @@", "+x"]);
    }
}
