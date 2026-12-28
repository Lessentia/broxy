use super::{LineMap, LogEntry, NonZeroUsize, RefHandle};
use broxy_vault::RefKind;

#[test]
fn literal_visitor_starts_on_the_first_retained_source_row()
-> Result<(), Box<dyn std::error::Error>> {
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    let mut entry = LogEntry::from_cleaned(handle, "雪\n雪\n雪雪\r\n雪".into(), 10);
    entry.map = LineMap::new(vec![(3, 97)], 4)?;
    for (from, expected) in [
        (1, vec![1, 2, 3, 4]),
        (2, vec![2, 3, 4]),
        (3, vec![3, 4]),
        (99, vec![3, 4]),
        (100, vec![3, 4]),
        (101, vec![4]),
        (102, vec![]),
        (usize::MAX, vec![]),
    ] {
        let mut visited = Vec::new();
        entry.search("雪", NonZeroUsize::try_from(from)?, |first, last| {
            assert_eq!(first, last);
            visited.push(first);
            true
        })?;
        assert_eq!(visited, expected);
    }
    Ok(())
}
