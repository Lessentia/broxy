use super::Tree;
use super::privacy::{Changes, PathSeg, is_secret_key};
use std::collections::BTreeMap;

pub(super) fn compare_trees<'a>(
    path: &mut Vec<PathSeg<&'a str>>,
    key: &'a str,
    a: &'a Tree,
    b: &'a Tree,
    out: &mut Changes,
) {
    match (a, b) {
        (Tree::Map(ma), Tree::Map(mb)) => compare_maps(path, ma, mb, out),
        (Tree::Seq(sa), Tree::Seq(sb)) => compare_seqs(path, key, sa, sb, out),
        _ if a == b => {}
        _ => {
            let op =
                (std::mem::discriminant(a) != std::mem::discriminant(b)).then_some("type_changed");
            out.push(path, key, op, Some(a), Some(b));
        }
    }
}

fn compare_maps<'a>(
    path: &mut Vec<PathSeg<&'a str>>,
    ma: &'a BTreeMap<String, Tree>,
    mb: &'a BTreeMap<String, Tree>,
    out: &mut Changes,
) {
    let mut ib = mb.iter().peekable();
    let mut added = Vec::new();
    for (ka, va) in ma {
        while let Some((kb, vb)) = ib.next_if(|&(kb, _)| kb < ka) {
            if out.has_room(added.len()) {
                added.push((kb.as_str(), vb));
            } else {
                out.record_overflow();
            }
        }
        path.push(PathSeg::Key(ka.as_str()));
        if let Some((_, vb)) = ib.next_if(|&(kb, _)| kb == ka) {
            // Do not descend into credentials. Child names and numbers can be secrets too.
            if matches!(va, Tree::Map(_) | Tree::Seq(_)) && is_secret_key(ka) {
                if va != vb {
                    out.push(path, ka, None, Some(va), Some(vb));
                }
            } else {
                compare_trees(path, ka, va, vb, out);
            }
        } else {
            out.push(path, ka, Some("removed"), Some(va), None);
        }
        path.pop();
    }
    for (k, vb) in added.into_iter().chain(ib.map(|(k, v)| (k.as_str(), v))) {
        path.push(PathSeg::Key(k));
        out.push(path, k, Some("added"), None, Some(vb));
        path.pop();
    }
}

fn compare_seqs<'a>(
    path: &mut Vec<PathSeg<&'a str>>,
    key: &'a str,
    sa: &'a [Tree],
    sb: &'a [Tree],
    out: &mut Changes,
) {
    for (i, (va, vb)) in sa.iter().zip(sb.iter()).enumerate() {
        path.push(PathSeg::Index(i));
        compare_trees(path, key, va, vb, out);
        path.pop();
    }
    for (i, v) in sa.iter().enumerate().skip(sb.len()) {
        path.push(PathSeg::Index(i));
        out.push(path, key, Some("removed"), Some(v), None);
        path.pop();
    }
    for (i, v) in sb.iter().enumerate().skip(sa.len()) {
        path.push(PathSeg::Index(i));
        out.push(path, key, Some("added"), None, Some(v));
        path.pop();
    }
}
