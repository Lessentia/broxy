//! Pair raw status and object IDs with binary numstat entries from one Git diff.
use std::collections::HashMap;

pub(in crate::shell::check) struct BinaryPath {
    pub(super) path: String,
    pub(super) change: Change,
}

pub(super) enum Change {
    Deleted,
    Present(String),
}

pub(super) fn parse(raw: &[u8]) -> Result<Vec<BinaryPath>, String> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let body = raw.strip_suffix(&[0]).ok_or("incomplete Git diff")?;
    let mut fields = body.split(|b| *b == 0).peekable();
    let mut changes = HashMap::new();
    while let Some(header) = fields.next_if(|f| f.starts_with(b":")) {
        let (name, change) = raw_change(header, &mut fields)?;
        if changes.insert(name, change).is_some() {
            return Err("ambiguous Git path status".into());
        }
    }
    let mut paths = Vec::new();
    while let Some(record) = fields.next() {
        // Only an empty third field signals a rename. A tab in the name is data.
        let mut columns = record.splitn(3, |b| *b == b'\t');
        let (Some(added), Some(removed), Some(name)) =
            (columns.next(), columns.next(), columns.next())
        else {
            return Err("incomplete Git numstat record".into());
        };
        let name = if name.is_empty() {
            take_name(&mut fields)?;
            take_name(&mut fields)?
        } else {
            name
        };
        let change = changes.remove(name).ok_or("missing Git path status")?;
        if added == b"-" || removed == b"-" {
            if added != removed {
                return Err("inconsistent binary status".into());
            }
            let path = std::str::from_utf8(name).map_err(|_| "non-UTF-8 binary path")?;
            paths.push(BinaryPath {
                path: path.to_owned(),
                change,
            });
        } else if [added, removed]
            .iter()
            .any(|count| count.is_empty() || !count.iter().all(u8::is_ascii_digit))
        {
            return Err("invalid Git numstat count".into());
        }
    }
    // NUL termination alone cannot detect truncation between whole records.
    if !changes.is_empty() {
        return Err("incomplete Git numstat output".into());
    }
    Ok(paths)
}

fn raw_change<'a>(
    header: &[u8],
    fields: &mut impl Iterator<Item = &'a [u8]>,
) -> Result<(Vec<u8>, Change), String> {
    let text = std::str::from_utf8(header).map_err(|_| "invalid raw diff header")?;
    let mut columns = text.split(' ');
    let (Some(_old), Some(mode), Some(_before), Some(oid), Some(status), None) = (
        columns.next(),
        columns.next(),
        columns.next(),
        columns.next(),
        columns.next(),
        columns.next(),
    ) else {
        return Err("invalid Git raw diff record".into());
    };
    if !matches!(oid.len(), 40 | 64) || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid Git object ID".into());
    }
    let mut name = take_name(fields)?;
    if status.starts_with(['R', 'C']) {
        name = take_name(fields)?;
    }
    let change = if status == "D" {
        if mode != "000000" || !oid.bytes().all(|b| b == b'0') {
            return Err("inconsistent Git deletion".into());
        }
        Change::Deleted
    } else {
        Change::Present(oid.to_owned())
    };
    Ok((name.to_vec(), change))
}

fn take_name<'a>(fields: &mut impl Iterator<Item = &'a [u8]>) -> Result<&'a [u8], String> {
    fields
        .next()
        .filter(|field| !field.is_empty())
        .ok_or_else(|| "missing Git path".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_tabs_renames_and_deletions() -> Result<(), String> {
        let oid = "d".repeat(40);
        let zero = "0".repeat(40);
        let data = format!(
            ":100644 100644 {oid} {oid} M\0text\t\0:100644 100644 {oid} {oid} R100\0old\0new\t\n\0:100644 000000 {oid} {zero} D\0gone\x001\t0\ttext\t\0-\t-\t\0old\0new\t\n\0-\t-\tgone\0"
        );
        let entries = parse(data.as_bytes())?;
        assert_eq!(entries.len(), 2);
        assert!(
            matches!(entries.first(), Some(BinaryPath {path, change: Change::Present(id)}) if path=="new\t\n" && id==&oid)
        );
        assert!(
            matches!(entries.get(1), Some(BinaryPath {path, change:Change::Deleted}) if path=="gone")
        );
        Ok(())
    }

    #[test]
    fn requires_one_valid_stat_per_raw_path() {
        let oid = "d".repeat(40);
        let header = format!(":100644 100755 {oid} {oid} M\0mode\0");
        let stat = "0\t0\tmode\0";
        assert!(matches!(parse(format!("{header}{stat}").as_bytes()), Ok(p) if p.is_empty()));
        for invalid in [
            "",
            "1\t0\tother\0",
            "x\t1\tmode\0",
            "1\t\tmode\0",
            "-\t0\tmode\0",
            "1\t1\tmode\x001\t1\tmode\0",
        ] {
            assert!(parse(format!("{header}{invalid}").as_bytes()).is_err());
        }
    }

    #[test]
    fn rejects_unrepresentable_paths_and_incomplete_records() {
        let oid = "d".repeat(40);
        let mut data = format!(":100644 100644 {oid} {oid} M\0").into_bytes();
        data.extend_from_slice(b"bad\xff\0-\t-\tbad\xff\0");
        assert!(parse(&data).is_err());
        assert!(parse(b"-\t-\tunknown\0").is_err());
        assert!(parse(b"-\t-\t\0old\0").is_err());
        assert!(parse(b":100644 000000 malformed\0file\0").is_err());
    }
}
