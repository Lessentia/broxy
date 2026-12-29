use super::{Command, Options, OsString, PathBuf, Store, Syntax, text};
use crate::domain::reconcile::Spec;

impl Options {
    pub(super) fn file_operation(
        &mut self,
        spec: &Syntax,
        words: &[OsString],
        store: Store,
    ) -> Result<Command, String> {
        Ok(match (spec.name, words) {
            ("diff", [a, b]) => Command::Diff {
                path_a: a.into(),
                path_b: b.into(),
                summary: self.0.contains_key("--summary"),
            },
            ("reconcile", [a, b]) => Command::Reconcile {
                before: a.into(),
                after: b.into(),
                spec: Spec::new(
                    self.string("--key")?,
                    self.string("--amount")?,
                    self.strings("--field")?,
                    self.string("--only")?.as_deref(),
                    self.string("--offset")?.as_deref(),
                )?,
            },
            ("validate", [f, rest @ ..]) if rest.len() <= 1 => Command::Validate {
                format: text(f)?,
                path: rest.first().map(PathBuf::from),
            },
            ("snapshot", [p]) => Command::Snapshot {
                path: p.into(),
                store,
            },
            ("rollback", rest) if rest.len() <= 1 => Command::Rollback {
                tx_id: rest.first().map(|w| text(w)).transpose()?,
                store,
            },
            _ => return Err(format!("usage: {spec}")),
        })
    }
}
