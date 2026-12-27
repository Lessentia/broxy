use super::*;

pub(super) fn accept_loop(
    listener: TcpListener,
    ctx: Arc<SharedGatewayCtx>,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Relaxed) {
        let Ok((mut stream, _peer)) = listener.accept() else {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            continue;
        };
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let prev = ctx.active_workers.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONTOUR_WORKERS {
            ctx.active_workers.fetch_sub(1, Ordering::AcqRel);
            if write_err(&mut stream, 503, "Service Unavailable", "contour busy").is_err() {
                continue;
            }
            continue;
        }
        let _nd = stream.set_nodelay(true);
        let worker_ctx = Arc::clone(&ctx);
        let spawned = thread::Builder::new()
            .name("broxy-contour-worker".into())
            .spawn(move || {
                let _res = handle_connection(stream, &worker_ctx);
                worker_ctx.active_workers.fetch_sub(1, Ordering::AcqRel);
            });
        if spawned.is_err() {
            ctx.active_workers.fetch_sub(1, Ordering::AcqRel);
        }
    }
}
