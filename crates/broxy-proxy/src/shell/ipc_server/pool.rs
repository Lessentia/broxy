use std::io;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::{BUSY_REPLY_TIMEOUT, MAX_IPC_WORKERS, handle_ipc_connection, write_ipc_response};
use crate::domain::ipc::{IpcErrorCode, IpcResponse};
use crate::shell::actor::SessionClient;

/// Brief yield attempts before spawning another worker so a finishing worker on a
/// 2-vCPU host can release its slot instead of inflating the pool to `MAX_IPC_WORKERS`.
const REUSE_YIELD_ATTEMPTS: usize = 2;
/// Extra yield attempts when all `MAX_IPC_WORKERS` slots are occupied before sleeping.
const BACKPRESSURE_YIELD_ATTEMPTS: usize = 8;
/// Bounded backpressure window to let finishing workers drain on saturated CPUs while
/// still rejecting genuinely stalled-client overload promptly.
const BUSY_BACKPRESSURE_TIMEOUT: Duration = Duration::from_millis(40);
const BUSY_BACKPRESSURE_POLL: Duration = Duration::from_millis(1);

struct WorkerSlot {
    busy: Arc<AtomicBool>,
    tx: SyncSender<UnixStream>,
    join: JoinHandle<()>,
}

enum PoolLoad {
    Normal,
    Saturated,
}

pub(super) struct WorkerPool {
    slots: Vec<WorkerSlot>,
    load: PoolLoad,
}

impl WorkerPool {
    pub(super) const fn new() -> Self {
        Self {
            slots: Vec::new(),
            load: PoolLoad::Normal,
        }
    }

    pub(super) fn dispatch(
        &mut self,
        stream: UnixStream,
        session: &SessionClient,
        stop: &Arc<AtomicBool>,
    ) -> io::Result<bool> {
        self.slots.retain(|slot| !slot.join.is_finished());
        let Some(stream) = self.try_reuse(stream) else {
            self.load = PoolLoad::Normal;
            return Ok(true);
        };
        match self.load {
            PoolLoad::Saturated if self.slots.len() >= MAX_IPC_WORKERS => {
                reply_busy(stream);
                return Ok(true);
            }
            PoolLoad::Normal | PoolLoad::Saturated => {}
        }
        let Some(stream) = self.try_reuse_after_yield(stream, stop, REUSE_YIELD_ATTEMPTS) else {
            self.load = PoolLoad::Normal;
            return Ok(true);
        };
        if stop.load(Ordering::Acquire) {
            return Ok(false);
        }
        if self.slots.len() < MAX_IPC_WORKERS {
            return self.spawn_slot(stream, session);
        }
        let Some(stream) = self.wait_for_free_slot(stream, stop) else {
            self.load = PoolLoad::Normal;
            return Ok(true);
        };
        if stop.load(Ordering::Acquire) {
            return Ok(false);
        }
        if self.slots.len() < MAX_IPC_WORKERS {
            return self.spawn_slot(stream, session);
        }
        self.load = PoolLoad::Saturated;
        reply_busy(stream);
        Ok(true)
    }

    fn spawn_slot(&mut self, stream: UnixStream, session: &SessionClient) -> io::Result<bool> {
        let slot = spawn_worker(stream, session.clone())?;
        self.slots.push(slot);
        self.load = PoolLoad::Normal;
        Ok(true)
    }

    fn try_reuse_after_yield(
        &mut self,
        mut stream: UnixStream,
        stop: &Arc<AtomicBool>,
        attempts: usize,
    ) -> Option<UnixStream> {
        if self.slots.is_empty() {
            return Some(stream);
        }
        for _ in 0..attempts {
            if stop.load(Ordering::Acquire) {
                return Some(stream);
            }
            thread::yield_now();
            stream = self.try_reuse(stream)?;
        }
        Some(stream)
    }

    fn wait_for_free_slot(
        &mut self,
        mut stream: UnixStream,
        stop: &Arc<AtomicBool>,
    ) -> Option<UnixStream> {
        stream = self.try_reuse_after_yield(stream, stop, BACKPRESSURE_YIELD_ATTEMPTS)?;
        let deadline = Instant::now() + BUSY_BACKPRESSURE_TIMEOUT;
        while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::sleep(BUSY_BACKPRESSURE_POLL);
            self.slots.retain(|slot| !slot.join.is_finished());
            stream = self.try_reuse(stream)?;
            if self.slots.len() < MAX_IPC_WORKERS {
                return Some(stream);
            }
        }
        Some(stream)
    }

    fn try_reuse(&mut self, mut stream: UnixStream) -> Option<UnixStream> {
        let mut idx = 0;
        while idx < self.slots.len() {
            let Some(slot) = self.slots.get(idx) else {
                break;
            };
            if slot
                .busy
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                idx += 1;
                continue;
            }
            let attempt = slot.tx.try_send(stream);
            match attempt {
                Ok(()) => return None,
                Err(TrySendError::Full(returned)) => {
                    slot.busy.store(false, Ordering::Release);
                    stream = returned;
                    idx += 1;
                }
                Err(TrySendError::Disconnected(returned)) => {
                    let _removed = self.slots.swap_remove(idx);
                    stream = returned;
                }
            }
        }
        Some(stream)
    }
}

fn spawn_worker(first: UnixStream, session: SessionClient) -> io::Result<WorkerSlot> {
    let (tx, rx) = mpsc::sync_channel(1);
    let busy = Arc::new(AtomicBool::new(true));
    let worker_busy = Arc::clone(&busy);
    let join = thread::Builder::new()
        .name("broxy-ipc-worker".to_string())
        .spawn(move || run_worker(first, rx, session, worker_busy))?;
    Ok(WorkerSlot { busy, tx, join })
}

fn run_worker(
    first: UnixStream,
    rx: Receiver<UnixStream>,
    session: SessionClient,
    busy: Arc<AtomicBool>,
) {
    let mut next = Some(first);
    while let Some(stream) = next.take().or_else(|| rx.recv().ok()) {
        if let Err(err) = handle_ipc_connection(stream, &session) {
            let _ignored = err;
        }
        busy.store(false, Ordering::Release);
    }
}

fn reply_busy(mut stream: UnixStream) {
    let _wt = stream.set_write_timeout(Some(BUSY_REPLY_TIMEOUT));
    let resp = IpcResponse::error(
        IpcErrorCode::IpcError,
        "IPC server busy: maximum concurrent workers reached",
    );
    let _sent = write_ipc_response(&mut stream, &resp);
}
