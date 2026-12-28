//! Opt-in log views. Raw grep has a transport ceiling in addition to numbered view budgets.
use super::super::archive::blocks::BlockCursor;
use super::{LogEntry, LogStore, LogZoomError, RawSlice};
use serde::{Deserialize, Serialize};
use std::num::NonZeroUsize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "usize")]
pub struct ByteBudget(usize);

impl ByteBudget {
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

impl TryFrom<usize> for ByteBudget {
    type Error = &'static str;
    fn try_from(n: usize) -> Result<Self, Self::Error> {
        if !(1..=262_144).contains(&n) {
            return Err("--max-bytes must be in 1..=262144");
        }
        Ok(Self(n))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "usize")]
pub struct Context(usize);

impl Context {
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

impl TryFrom<usize> for Context {
    type Error = &'static str;
    fn try_from(n: usize) -> Result<Self, Self::Error> {
        if n > 32 {
            return Err("--context must be in 0..=32");
        }
        Ok(Self(n))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "(usize, usize)")]
pub struct LineRange(usize, usize);

impl TryFrom<(usize, usize)> for LineRange {
    type Error = &'static str;
    fn try_from(bounds: (usize, usize)) -> Result<Self, Self::Error> {
        let (start, end) = bounds;
        if start == 0 || end < start {
            return Err("expected 1 <= start <= end");
        }
        Ok(Self(start, end))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewFormat {
    Raw,
    Numbered(ByteBudget),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LogView {
    Slice {
        lines: LineRange,
        budget: ByteBudget,
    },
    Grep {
        pattern: String,
        max_matches: usize,
        from: NonZeroUsize,
        context: Context,
        output: ViewFormat,
    },
}

impl LogView {
    /// A local path alias can expand an otherwise complete numbered page.
    pub fn limit_rendered(&self, page: &mut RawSlice) {
        let limit = match self {
            Self::Slice { budget, .. }
            | Self::Grep {
                output: ViewFormat::Numbered(budget),
                ..
            } => budget.0,
            Self::Grep {
                output: ViewFormat::Raw,
                ..
            } => return,
        };
        if page.text.len() <= limit {
            return;
        }
        // The newline is an ASCII boundary, even if the byte limit cuts UTF-8.
        let keep = page
            .text
            .as_bytes()
            .iter()
            .take(limit)
            .rposition(|&b| b == b'\n')
            .map_or(0, |pos| pos + 1);
        let first = page
            .text
            .get(keep..)
            .and_then(|s| s.split(['.', ':']).next())
            .map(str::parse::<NonZeroUsize>);
        let last = page
            .text
            .lines()
            .next_back()
            .and_then(|row| row.split_once(": "))
            .and_then(|(range, _)| range.rsplit('.').next())
            .map(str::parse::<NonZeroUsize>);
        let note = match first.zip(last) {
            Some((Ok(n), Ok(end))) if n <= end => format!(
                "agent byte limit at line {n} through {end}, next: broxy log slice --raw \"$log\" {n}..{n}"
            ),
            Some(_) | None => "agent byte limit, read a smaller range".to_owned(),
        };
        page.text.truncate(keep);
        page.truncation_notice = Some(match page.truncation_notice.take() {
            Some(previous) => format!("{note} | {previous}"),
            None => note,
        });
    }
}

impl LogStore {
    pub fn view_at(
        &mut self,
        handle: &str,
        view: LogView,
        now: u64,
    ) -> Result<RawSlice, LogZoomError> {
        self.lookup(handle, now)?.bounded_view(view)
    }
}

impl LogEntry {
    pub(super) fn bounded_view(&self, view: LogView) -> Result<RawSlice, LogZoomError> {
        match view {
            LogView::Slice { lines, budget } => self.slice_page(lines, budget),
            LogView::Grep {
                pattern,
                max_matches,
                from,
                context,
                output,
            } => self.grep_page(&pattern, max_matches, from, context, output),
        }
    }

    fn slice_page(&self, lines: LineRange, budget: ByteBudget) -> Result<RawSlice, LogZoomError> {
        let LineRange(start, end) = lines;
        let (mut first, last) = self.map.bounds(start, end, self.line_count());
        let mut notes = Vec::new();
        if self.omitted_lines > 0 {
            let unit = if self.omitted_lines == 1 {
                "line"
            } else {
                "lines"
            };
            notes.push(format!(
                "partial log: omitted {} malformed private JSON {unit}",
                self.omitted_lines
            ));
        }
        if self.missing(start, end, last + 1 - first) {
            notes.push("capture incomplete: requested lines missing or partial".to_owned());
        }
        let mut text = String::new();
        let mut cursor = BlockCursor::default();
        let mut first_row = String::new();
        while first <= last {
            first_row.clear();
            first_row.push_str(self.row_str(&mut cursor, first)?);
            let mut run = first;
            while run < last
                && self.map.source(run + 1) - self.map.source(run) == 1
                && self.row_str(&mut cursor, run + 1)? == first_row.as_str()
            {
                run += 1;
            }
            let body = first_row.trim_end_matches(['\r', '\n']);
            if !self.append_body(&mut text, first, run, body, ViewFormat::Numbered(budget)) {
                let n = self.map.source(first);
                let handle = self.handle().as_str();
                let next = if text.is_empty() {
                    format!("broxy log slice --raw '{handle}' {n}..{n} # requested through {end}")
                } else {
                    format!(
                        "broxy log slice --max-bytes {} '{handle}' {n}..{end}",
                        budget.0
                    )
                };
                notes.push(format!("byte limit at line {n}, next: {next}"));
                break;
            }
            first = run + 1;
        }
        Ok(RawSlice {
            text,
            truncation_notice: (!notes.is_empty()).then(|| notes.join(" | ")),
        })
    }

    fn grep_page(
        &self,
        pattern: &str,
        limit: usize,
        from: NonZeroUsize,
        context: Context,
        output: ViewFormat,
    ) -> Result<RawSlice, LogZoomError> {
        let mut notes = Vec::new();
        if self.omitted_lines > 0 {
            let unit = if self.omitted_lines == 1 {
                "line"
            } else {
                "lines"
            };
            notes.push(format!(
                "partial log: omitted {} malformed private JSON {unit}",
                self.omitted_lines
            ));
        }
        if let Some(note) = self.capture_notice() {
            notes.push(note.to_owned());
        }
        let mut text = String::new();
        let mut seen = 0;
        let mut next = 1;
        let mut incomplete_window = false;
        let handle = self.handle().as_str();
        let mut cursor = BlockCursor::default();
        self.search(pattern, from, |first, last| {
            let hit = self.map.source(first);
            if hit < from.get() { return Ok(true); }
            if incomplete_window || seen == limit {
                let mode = match output {
                    ViewFormat::Raw => "--raw".to_owned(),
                    ViewFormat::Numbered(ByteBudget(bytes)) => format!("--max-bytes {bytes}"),
                };
                let reason = if incomplete_window { "more matches" } else { "match limit" };
                notes.push(format!(
                    "{reason}, reuse pattern: broxy log grep --from {hit} -C {} {mode} --limit {} -- '{handle}' \"$pattern\"",
                    context.0, limit.max(1),
                ));
                return Ok(false);
            }
            seen += 1;
            let (left, right) = self.map.neighbors(first, last, context.0, self.line_count());
            for row in left.max(next)..=right {
                let body = self.row_str(&mut cursor, row)?.trim_end_matches(['\r', '\n']);
                if !self.append_body(&mut text, row, row, body, output) {
                    if output == ViewFormat::Raw && !text.is_empty() && context.0 == 0 && row == first {
                        notes.push(format!(
                            "response limit, reuse pattern: broxy log grep --from {hit} --raw --limit {limit} -- '{handle}' \"$pattern\""
                        ));
                        return Ok(false);
                    }
                    let n = self.map.source(row);
                    let end = self.map.source(right);
                    let mode = match output {
                        ViewFormat::Numbered(ByteBudget(bytes)) if n < end => format!("--max-bytes {bytes}"),
                        ViewFormat::Raw | ViewFormat::Numbered(_) => "--raw".to_owned(),
                    };
                    notes.push(format!(
                        "byte limit at line {n} (match {hit}), next: broxy log slice {mode} '{handle}' {n}..{end}"
                    ));
                    // Look ahead by one hit to offer an exact continuation,
                    // without consuming a hit from the next page.
                    incomplete_window = true;
                    return Ok(true);
                }
                next = row + 1;
            }
            Ok(true)
        })?;
        Ok(RawSlice {
            text,
            truncation_notice: (!notes.is_empty()).then(|| notes.join(" | ")),
        })
    }

    fn append_body(
        &self,
        text: &mut String,
        first: usize,
        last: usize,
        body: &str,
        output: ViewFormat,
    ) -> bool {
        if let ViewFormat::Numbered(ByteBudget(limit)) = output {
            let start = self.map.source(first);
            let prefix = if first == last {
                format!("{start}: ")
            } else {
                format!("{start}..{}: ", self.map.source(last))
            };
            if prefix.len() + body.len() + 1 > limit.saturating_sub(text.len()) {
                return false;
            }
            text.push_str(&prefix);
        } else if body.len() >= super::MAX_SLICE_RESPONSE_BYTES.saturating_sub(text.len()) {
            return false;
        }
        text.push_str(body);
        text.push('\n');
        true
    }
}
