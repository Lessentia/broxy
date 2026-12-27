//! Apply retention limits and return the handle confirmed by the store.

use super::super::archive::BlockLog;
use super::{Evidence, Extent, LogEntry, LogStore, RefHandle};

impl LogStore {
    pub(in super::super) fn record<T>(
        &mut self,
        handle: RefHandle,
        evidence: Evidence,
        now_ms: u64,
        present: impl FnOnce(&Evidence, &str) -> T,
    ) -> T {
        self.record_with_ref(handle, evidence, now_ms, present).0
    }

    pub(in super::super) fn record_with_ref<T>(
        &mut self,
        handle: RefHandle,
        mut evidence: Evidence,
        now_ms: u64,
        present: impl FnOnce(&Evidence, &str) -> T,
    ) -> (T, Option<RefHandle>) {
        let cap = if self.config.max_entries == 0 {
            0
        } else {
            self.config.max_total_bytes
        };
        let end = evidence
            .text
            .floor_char_boundary(cap.min(evidence.text.len()));
        if end < evidence.text.len() || cap == 0 {
            let (prefix, omitted) = evidence.text.split_at(end);
            let count = prefix.lines().count();
            let range = if count == 0 {
                "none".into()
            } else {
                format!("1..={count}")
            };
            evidence
                .note
                .push_str(&format!(" | store truncated, retained lines={range}"));
            let at_separator = omitted.starts_with('\n') || omitted.starts_with("\r\n");
            let partial_last = count > 0 && !prefix.ends_with('\n') && !at_separator;
            evidence.retained_lines = Some(count.saturating_sub(usize::from(partial_last)));
            evidence.extent = if partial_last {
                evidence.note.push_str(" (last line partial)");
                Extent::TruncatedPartialLastLine
            } else {
                Extent::Truncated
            };
        }
        let readable = now_ms.saturating_add(self.config.ttl_ms) > now_ms && cap > 0;
        let key = handle.lookup_key();
        let result = present(&evidence, if readable { handle.as_str() } else { "" });
        evidence.text.truncate(end);
        evidence.text.shrink_to_fit();
        self.retain(handle, evidence, now_ms);
        let stored = readable
            .then(|| self.entries.get(&key).map(|entry| entry.handle().clone()))
            .flatten();
        (result, stored)
    }

    pub(in super::super) fn record_archived_with_ref<T>(
        &mut self,
        handle: RefHandle,
        archive: BlockLog,
        mut excerpt_evidence: Evidence,
        now_ms: u64,
        present: impl FnOnce(&Evidence, &str) -> T,
    ) -> (T, Option<RefHandle>) {
        let cap = if self.config.max_entries == 0 {
            0
        } else {
            self.config.max_total_bytes
        };
        if cap == 0 || archive.ram_bytes() > cap {
            if excerpt_evidence.map.has_gaps() && excerpt_evidence.extent == Extent::Complete {
                excerpt_evidence.note = excerpt_evidence
                    .note
                    .replace(" | summary excerpt (full archive retained)", "");
                excerpt_evidence.extent = Extent::Truncated;
                excerpt_evidence.note.push_str(" | store truncated");
            }
            return self.record_with_ref(handle, excerpt_evidence, now_ms, present);
        }
        let readable = now_ms.saturating_add(self.config.ttl_ms) > now_ms;
        let key = handle.lookup_key();
        let result = present(
            &excerpt_evidence,
            if readable { handle.as_str() } else { "" },
        );
        let extent = if archive.is_truncated() {
            Extent::Truncated
        } else {
            Extent::Complete
        };
        let expires_at_ms = now_ms.saturating_add(self.config.ttl_ms);
        let mut entry = LogEntry::from_blocks(handle, archive, expires_at_ms, extent);
        entry.outcome = excerpt_evidence.outcome;
        entry.omitted_lines = excerpt_evidence.omitted_lines;
        self.insert_entry(entry, now_ms);
        let stored = readable
            .then(|| self.entries.get(&key).map(|e| e.handle().clone()))
            .flatten();
        (result, stored)
    }

    fn retain(&mut self, handle: RefHandle, evidence: Evidence, now_ms: u64) {
        let expires_at_ms = now_ms.saturating_add(self.config.ttl_ms);
        let mut entry = LogEntry::indexed(handle, evidence.text, expires_at_ms, evidence.extent);
        entry.map = evidence.map.retained(entry.line_count());
        entry.stderr_start = evidence.stderr_start.min(entry.byte_len());
        entry.outcome = evidence.outcome;
        entry.omitted_lines = evidence.omitted_lines;
        self.insert_entry(entry, now_ms);
    }

    fn insert_entry(&mut self, entry: LogEntry, now_ms: u64) {
        let _evicted = self.evict_expired(now_ms);
        let key = entry.handle().lookup_key();
        if let Some(prev) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.byte_len());
            self.order.retain(|k| k != &key);
        }
        if self.config.max_total_bytes == 0 || self.config.max_entries == 0 {
            return;
        }
        let entry_bytes = entry.byte_len();
        self.evict_for_budget(entry_bytes);
        self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
        self.entries.insert(key.clone(), entry);
        self.order.push_back(key);
    }
}
