use super::{EndpointError, FailureReason, ProxyError};

pub(super) fn classify_negotiation_error(error: ProxyError) -> EndpointError {
    let reason = match &error {
        ProxyError::IpcProtocol(msg) if msg.contains("advertise") && msg.contains("support") => {
            FailureReason::UnsupportedDaemon
        }
        ProxyError::IpcProtocol(_)
        | ProxyError::Io(_)
        | ProxyError::ActorClosed
        | ProxyError::InvalidHttp(_)
        | ProxyError::InvalidUpstream(_)
        | ProxyError::BodyTooLarge { .. }
        | ProxyError::Scanner(_)
        | ProxyError::Vault(_)
        | ProxyError::ResidualPii
        | ProxyError::ServiceUnavailable(_) => FailureReason::IpcError,
    };
    EndpointError::new(reason, error.to_string())
}

pub(super) fn classify_transport_error(error: ProxyError) -> EndpointError {
    let reason = match &error {
        ProxyError::IpcProtocol(msg) if msg.contains("advertise") && msg.contains("support") => {
            FailureReason::UnsupportedDaemon
        }
        ProxyError::BodyTooLarge { .. } => FailureReason::SizeLimit,
        ProxyError::InvalidHttp(_) => FailureReason::MalformedJson,
        ProxyError::ResidualPii | ProxyError::Scanner(_) | ProxyError::Vault(_) => {
            FailureReason::RedactionError
        }
        ProxyError::Io(_)
        | ProxyError::ActorClosed
        | ProxyError::IpcProtocol(_)
        | ProxyError::InvalidUpstream(_)
        | ProxyError::ServiceUnavailable(_) => FailureReason::IpcError,
    };
    EndpointError::new(reason, error.to_string())
}
