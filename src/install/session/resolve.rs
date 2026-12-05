//! Pure session-resolution logic shared with `session.rs` and compiled as an independent test target.

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ResolveError {
    UnknownUser,
    ServiceAccount,
}

pub(crate) fn is_service_sid(sid: &str) -> bool {
    matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
}

/// Deterministic user SID resolution across interactive sessions and Session-0 SSH invocations.
pub(crate) fn resolve_session(
    session: u32,
    token: &str,
    session_sid: Option<String>,
    console_sid: Option<String>,
) -> Result<(String, bool), ResolveError> {
    let sid = if session == 0 {
        session_sid.or(console_sid)
    } else {
        session_sid
            .or(console_sid)
            .or_else(|| (!is_service_sid(token)).then(|| token.to_string()))
    };
    let sid = sid.ok_or(ResolveError::UnknownUser)?;
    if is_service_sid(&sid) {
        return Err(ResolveError::ServiceAccount);
    }
    let other = sid != token;
    Ok((sid, other))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADMIN_SID: &str = "S-1-5-21-1000-2000-3000-500";
    const SSH_SID: &str = "S-1-5-21-1000-2000-3000-1001";

    #[test]
    fn session_zero_uses_active_console_user_not_ssh_token() {
        let got = resolve_session(0, SSH_SID, None, Some(ADMIN_SID.into()));
        assert_eq!(got, Ok((ADMIN_SID.into(), true)));
    }

    #[test]
    fn session_zero_rejects_when_no_console_user_is_signed_in() {
        let got = resolve_session(0, SSH_SID, None, None);
        assert_eq!(got, Err(ResolveError::UnknownUser));
    }

    #[test]
    fn interactive_session_falls_back_to_non_service_token() {
        let got = resolve_session(1, ADMIN_SID, None, None);
        assert_eq!(got, Ok((ADMIN_SID.into(), false)));
    }

    #[test]
    fn service_sids_are_always_rejected() {
        for svc in ["S-1-5-18", "S-1-5-19", "S-1-5-20"] {
            assert_eq!(resolve_session(1, svc, None, None), Err(ResolveError::UnknownUser));
            assert_eq!(resolve_session(0, SSH_SID, None, Some(svc.into())), Err(ResolveError::ServiceAccount));
        }
    }
}
