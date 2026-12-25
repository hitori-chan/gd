//! The functions tables and vtables hold at the same place.

use std::collections::HashMap;

use super::Matcher;
use super::side::Side;
use crate::matching::align;
use crate::matching::evidence::{Votes, vote};
use crate::matching::fingerprint::{Program, Vtable};

/// Two runs of slots are matched by their code when they make no more pairs
/// than this.
const MANY: usize = 1 << 14;

impl Matcher<'_> {
    /// Votes for the functions two tables the same code refers to hold at
    /// the same place.
    pub(super) fn tables(&self) -> (Votes<usize>, Votes<usize>) {
        let mut out: (Votes<usize>, Votes<usize>) = Default::default();
        for (x, (y, _)) in self.data_pairs() {
            let next = |s: &Side, at: u64| {
                let i = s.starts.partition_point(|d| *d <= at);
                s.starts.get(i).copied().unwrap_or(u64::MAX) - at
            };
            let len = next(&self.a, x).min(next(&self.b, y)).min(1 << 14);
            let step = 4;
            let cells: Vec<(usize, usize, f64)> = (0..len / step)
                .map(|k| k * step)
                .take_while(|k| {
                    self.a.cells.contains_key(&(x + k)) == self.b.cells.contains_key(&(y + k))
                })
                .filter_map(|k| {
                    let (x, y) = (self.a.cells.get(&(x + k))?, self.b.cells.get(&(y + k))?);
                    Some((*x, *y, 1.0))
                })
                .collect();
            self.rows(&cells, &mut out);
        }
        out
    }

    /// Votes for the methods in the same slot of two vtables of one class.
    pub(super) fn slots(&self) -> (Votes<usize>, Votes<usize>) {
        let mut out: (Votes<usize>, Votes<usize>) = Default::default();
        let classes = |p: &Program| {
            let mut m: HashMap<String, Option<usize>> = HashMap::new();
            for (i, v) in p.vtables.iter().enumerate() {
                m.entry(v.class.clone())
                    .and_modify(|v| *v = None)
                    .or_insert(Some(i));
            }
            m
        };
        let there = classes(self.b.p);
        for (c, i) in classes(self.a.p) {
            if let (Some(i), Some(Some(j))) = (i, there.get(&c)) {
                let slots = self.same_slots(&self.a.p.vtables[i], &self.b.p.vtables[*j]);
                self.rows(&slots, &mut out);
            }
        }
        out
    }

    /// Votes for each pair of a table, as sure as each is of its place,
    /// when those matched already agree.
    fn rows(&self, cells: &[(usize, usize, f64)], out: &mut (Votes<usize>, Votes<usize>)) {
        let (mut agree, mut not) = (1.0, 0.0);
        for (x, y, _) in cells {
            match (self.to[*x], self.from[*y]) {
                (Some(t), _) if t == *y => agree += 1.0,
                (None, None) => {}
                _ => not += 1.0,
            }
        }
        for (x, y, w) in cells {
            if self.open(*x, *y) && agree > not {
                let w = w * agree / (agree + not);
                vote(&mut out.0, &mut out.1, *x, *y, w);
            }
        }
    }

    /// The slots of two vtables of a class that hold the same method: those
    /// signed with one discriminator, else those at the same place between
    /// two that are matched, or, where there are more on one side, those
    /// most alike in their order.
    fn same_slots(&self, a: &Vtable, b: &Vtable) -> Vec<(usize, usize, f64)> {
        let index = |s: &Side, v: &Vtable| -> Vec<Option<usize>> {
            v.slots
                .iter()
                .map(|(f, _)| f.and_then(|f| s.at.get(&f).copied()))
                .collect()
        };
        let (fa, fb) = (index(&self.a, a), index(&self.b, b));
        let mut known: Vec<(usize, usize)> = Vec::new();
        let signed = |v: &Vtable| {
            let mut m: HashMap<u16, Option<usize>> = HashMap::new();
            for (i, d) in v
                .slots
                .iter()
                .enumerate()
                .filter_map(|(i, s)| Some((i, s.1?)))
            {
                m.entry(d).and_modify(|v| *v = None).or_insert(Some(i));
            }
            m
        };
        let there = signed(b);
        for (d, i) in signed(a) {
            if let (Some(i), Some(Some(j))) = (i, there.get(&d)) {
                known.push((i, *j));
            }
        }
        if known.is_empty() {
            let at: HashMap<usize, usize> = fb
                .iter()
                .enumerate()
                .filter_map(|(j, f)| Some(((*f)?, j)))
                .collect();
            for (i, f) in fa.iter().enumerate() {
                if let Some(j) = f.and_then(|f| self.to[f]).and_then(|y| at.get(&y)) {
                    known.push((i, *j));
                }
            }
        }
        known.sort_unstable();
        let mut out = Vec::new();
        let (mut i, mut j) = (0, 0);
        for (ni, nj) in align::increasing(&known)
            .into_iter()
            .chain([(fa.len(), fb.len())])
        {
            // as many slots before the next one that is known
            if ni - i == nj - j {
                out.extend((i..ni).zip(j..nj).map(|(i, j)| (i, j, 1.0)));
            } else if (ni - i) * (nj - j) <= MANY {
                let like = |k: usize, l: usize| match (fa[i + k], fb[j + l]) {
                    (Some(x), Some(y)) => self.like(x, y),
                    (None, None) => 0.4,
                    _ => 0.0,
                };
                let pairs = align::in_order(ni - i, nj - j, like);
                out.extend(pairs.into_iter().map(|(k, l)| (i + k, j + l, 0.5)));
            }
            if ni < fa.len() && nj < fb.len() {
                out.push((ni, nj, 1.0));
            }
            (i, j) = (ni + 1, nj + 1);
        }
        out.into_iter()
            .filter_map(|(i, j, w)| Some((fa[i]?, fb[j]?, w)))
            .collect()
    }
}
