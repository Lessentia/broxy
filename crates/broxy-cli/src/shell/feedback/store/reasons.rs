//! Keep both historical schemas closed. Write the optional UTF-8 subset only
//! after its reason total, under the same shard lock. Never replay either write.
use super::{
    ErrorText, RawStorePair, StorageError, StoreLayout, WriteMode, encode_json, parse_store_window,
    read_store_raw, update_store,
};
use crate::domain::efficiency::{Call, Delivery, ReasonDay, ReasonHistory, Utf8Day, Utf8History};
use std::path::Path;

#[derive(Clone, Copy)]
pub(in crate::shell) struct ReasonStore {
    pub(in crate::shell) totals: StoreLayout,
    pub(in crate::shell) utf8: StoreLayout,
}

pub(in crate::shell) struct RawReasons {
    totals: RawStorePair,
    utf8: RawStorePair,
}

pub(in crate::shell) const PRIMARY: ReasonStore = ReasonStore {
    totals: StoreLayout {
        prefix: concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-reasons"),
        archive_limit: 48 * 1024,
        active_limit: 4 * 1024,
        invalid_text: ErrorText::InvalidFeedback,
        oversized_text: ErrorText::OversizedEfficiency,
        clock_text: ErrorText::EfficiencyClock,
    },
    utf8: StoreLayout {
        prefix: concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-utf8"),
        // Four saturated counters per UTC day plus the JSON keys.
        archive_limit: 8 * 1024,
        active_limit: 512,
        invalid_text: ErrorText::InvalidFeedback,
        oversized_text: ErrorText::OversizedEfficiency,
        clock_text: ErrorText::EfficiencyClock,
    },
};

pub(in crate::shell) const FALLBACK: ReasonStore = ReasonStore {
    totals: StoreLayout {
        prefix: concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-reasons-overflow"),
        ..PRIMARY.totals
    },
    utf8: StoreLayout {
        prefix: concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-utf8-overflow"),
        ..PRIMARY.utf8
    },
};

impl ReasonStore {
    pub(in crate::shell) fn read(self, dir: &Path) -> Result<RawReasons, StorageError> {
        Ok(RawReasons {
            totals: read_store_raw(dir, self.totals)?,
            utf8: read_store_raw(dir, self.utf8)?,
        })
    }

    pub(in crate::shell) fn parse(
        self,
        raw: RawReasons,
        now: u64,
    ) -> Result<(ReasonHistory, Utf8History), StorageError> {
        let totals = parse_store_window(raw.totals, self.totals, now)?;
        let utf8 = parse_store_window(raw.utf8, self.utf8, now)?;
        Ok((totals, utf8))
    }

    pub(in crate::shell) fn record(
        self,
        dir: &Path,
        now: u64,
        call: &Call,
        delivery: Delivery,
    ) -> Result<(), StorageError> {
        update_store::<ReasonDay, _>(
            dir,
            self.totals,
            now,
            WriteMode::Automatic,
            |day| day.observe(call, delivery),
            encode_json,
        )?;
        if let Some(kind) = call.utf8_failure() {
            // A missing breakdown leaves a gap, not a lost aggregate reason.
            let _stored = update_store::<Utf8Day, _>(
                dir,
                self.utf8,
                now,
                WriteMode::Automatic,
                |day| day.observe(kind, call.child),
                encode_json,
            );
        }
        Ok(())
    }
}
