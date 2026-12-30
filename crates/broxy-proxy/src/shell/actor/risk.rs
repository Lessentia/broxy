//! Only the actor can turn an admitted SessionScope into a vault namespace.
//! The listener cannot select a scope from a header, cookie, or JSON field.
use super::{
    ActorCommand, IpcResponse, ProxyError, SessionClient, SessionScope, Sessions, SyncSender,
    Zeroizing, ipc_error,
};
use crate::domain::session_risk::{RiskSummary, Verdict, turns::Turn};
use ring::rand::{SecureRandom, SystemRandom};

pub(super) enum Request {
    Observe(Vec<Turn>, SyncSender<Result<Verdict, ProxyError>>),
    Summary(SyncSender<Option<RiskSummary>>),
}

impl SessionClient {
    pub(in crate::shell) fn observe_risk(&self, turns: Vec<Turn>) -> Result<Verdict, ProxyError> {
        self.request(|tx| ActorCommand::Risk(Request::Observe(turns, tx)))?
    }

    /// Scope-local diagnostics for the trusted caller. Never exposed on the HTTP wire.
    pub fn session_risk_summary(&self) -> Result<Option<RiskSummary>, ProxyError> {
        self.request(|tx| ActorCommand::Risk(Request::Summary(tx)))
    }
}

impl Sessions {
    pub(super) fn admit_turn(
        &mut self,
        scope: SessionScope,
        now: u64,
        text: String,
    ) -> IpcResponse {
        let text = Zeroizing::new(text);
        if !matches!(scope, SessionScope::Scoped(_)) || !self.has_protected_binding(&scope) {
            return ipc_error("protected session required");
        }
        let mut turn = Turn::new("user");
        turn.text = text;
        match self.observe_scope(scope, now, vec![turn]) {
            Ok(Verdict::Normal) => IpcResponse::Ok,
            Ok(Verdict::Escalate | Verdict::Saturated) => ipc_error("[BLOCKED_SESSION_RISK]"),
            Err(_) => ipc_error("session risk unavailable"),
        }
    }

    pub(super) fn dispatch_risk(&mut self, scope: SessionScope, req: Request, now: u64) {
        match req {
            Request::Summary(reply) => {
                let summary = self
                    .states
                    .get(&scope)
                    .and_then(|state| self.risk.summary(state.vault.namespace_id(), now));
                let _sent = reply.send(summary);
            }
            Request::Observe(turns, reply) => {
                let _sent = reply.send(self.observe_scope(scope, now, turns));
            }
        }
    }

    pub(super) fn observe_scope(
        &mut self,
        scope: SessionScope,
        now: u64,
        turns: Vec<Turn>,
    ) -> Result<Verdict, ProxyError> {
        let namespace = self.access(scope, now)?.vault.namespace_id();
        let mut salt = Zeroizing::new([0; 32]);
        SystemRandom::new().fill(salt.as_mut()).map_err(|_| {
            ProxyError::ServiceUnavailable("session risk entropy unavailable".into())
        })?;
        let acc = self
            .risk
            .access(namespace, now, *salt)
            .map_err(|reason| ProxyError::ServiceUnavailable(reason.into()))?;
        for turn in turns {
            let verdict = acc.observe_turn(&turn.role, &turn.text);
            if verdict != Verdict::Normal {
                return Ok(verdict);
            }
        }
        Ok(acc.summary().verdict)
    }
}
