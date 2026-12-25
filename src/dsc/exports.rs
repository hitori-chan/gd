//! The functions an image exports with a resolver, which picks one of
//! several at launch (`strcmp`, for the CPU). Calls go to a stub of the
//! image's own, which its symbols don't name: its table of exports does.

use std::collections::HashMap;

/// The export has a stub, then a resolver.
const RESOLVER: u64 = 0x10;

/// The number at `at` (ULEB128), and where it ends.
fn uleb(d: &[u8], mut at: usize) -> Option<(u64, usize)> {
    let mut v = 0;
    for shift in (0..64).step_by(7) {
        let b = *d.get(at)?;
        at += 1;
        v |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some((v, at));
        }
    }
    None
}

/// The names in the trie `d` of the resolvers' stubs, those `wanted`, by
/// address in the image at `image`; as many as there are before what is
/// broken in it.
pub(super) fn resolved(
    d: &[u8],
    image: u64,
    wanted: impl Fn(u64) -> bool,
) -> HashMap<u64, Vec<u8>> {
    let mut out = HashMap::new();
    let mut name = Vec::new();
    // a node, and its edge's text after so much of the name
    let mut nodes = vec![(0, 0, 0..0)];
    // each byte is of one node: a trie that goes in circles has more
    let mut left = d.len();
    while let Some((node, shared, edge)) = nodes.pop() {
        name.truncate(shared);
        name.extend_from_slice(&d[edge]);
        if let Some(a) = stub(d, node).map(|a| image.wrapping_add(a))
            && wanted(a)
        {
            out.entry(a).or_insert_with(|| name.clone());
        }
        let end = children(d, node, |to, edge| nodes.push((to, name.len(), edge)));
        let Some(rest) = end.and_then(|end| left.checked_sub(end - node)) else {
            break;
        };
        left = rest;
    }
    out
}

/// The offset of the stub of the export at `node`, one with a resolver.
fn stub(d: &[u8], node: usize) -> Option<u64> {
    let (size, at) = uleb(d, node)?;
    let (flags, at) = uleb(d, at)?;
    (size > 0 && flags & RESOLVER != 0).then(|| uleb(d, at).map(|(a, _)| a))?
}

/// Each edge out of `node`: the node it goes to, and where its text is.
/// Where the node ends.
fn children(
    d: &[u8],
    node: usize,
    mut each: impl FnMut(usize, std::ops::Range<usize>),
) -> Option<usize> {
    let (size, at) = uleb(d, node)?;
    let count = at.checked_add(usize::try_from(size).ok()?)?;
    let mut at = count.checked_add(1)?;
    for _ in 0..*d.get(count)? {
        let end = at + d.get(at..)?.iter().position(|b| *b == 0)?;
        let (to, next) = uleb(d, end + 1)?;
        each(usize::try_from(to).ok()?, at..end);
        at = next;
    }
    Some(at)
}
