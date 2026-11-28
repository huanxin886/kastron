use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::config::{HARD_MAX_FRAME_BYTES, HARD_MAX_STREAMS};
use crate::directory::entries::{ActiveSessionEntry, PendingSessionEntry};
use crate::directory::types::{
    ChannelRegistration, DirectoryConfig, DispatchLease, RouteAuthorizationPolicy, SessionId,
    SessionRuntimeStats, SessionState, SessionTeardown, check_cert_not_expired,
};
use crate::error::{ClusterError, ClusterResult};
use crate::identity::{ChannelKind, NodeIdentity, RevocationReader};
use crate::protocol::{CloseReason, RouteBinding};

pub(crate) struct PurgeOutcome {
    pub(crate) revoked_active: Vec<(String, SessionId)>,
    pub(crate) revoked_pending: Vec<(String, SessionId)>,
    pub(crate) teardowns: Vec<SessionTeardown>,
}

pub(crate) fn validate_registration(
    reg: &ChannelRegistration,
    policy: &RouteAuthorizationPolicy,
) -> ClusterResult<()> {
    if reg.channel == ChannelKind::Control && reg.control_tx.is_none() {
        return Err(ClusterError::InvalidConfig(
            "control channel registration requires control_tx".to_string(),
        ));
    }
    if reg.max_data_streams == 0 || (reg.max_data_streams as usize) > HARD_MAX_STREAMS {
        return Err(ClusterError::ProtocolViolation(format!(
            "max_data_streams must be within 1..={HARD_MAX_STREAMS}"
        )));
    }
    if reg.max_frame_bytes < 1024 || (reg.max_frame_bytes as usize) > HARD_MAX_FRAME_BYTES {
        return Err(ClusterError::ProtocolViolation(format!(
            "max_frame_bytes must be within 1024..={HARD_MAX_FRAME_BYTES}"
        )));
    }
    validate_routes_against_policy(&reg.routes, policy)
}

pub(crate) fn validate_routes_against_policy(
    routes: &[RouteBinding],
    policy: &RouteAuthorizationPolicy,
) -> ClusterResult<()> {
    if routes.len() > policy.max_routes_per_node {
        return Err(ClusterError::ProtocolViolation(format!(
            "route binding count {} exceeds policy limit {}",
            routes.len(),
            policy.max_routes_per_node
        )));
    }
    for route in routes {
        if !route.prefix.starts_with('/') || route.prefix.contains("..") {
            return Err(ClusterError::ProtocolViolation(format!(
                "invalid route binding prefix `{}`",
                route.prefix
            )));
        }
        if !policy.allowed_prefixes.is_empty()
            && !policy
                .allowed_prefixes
                .iter()
                .any(|allowed| prefix_matches_segment(allowed, &route.prefix))
        {
            return Err(ClusterError::ProtocolViolation(format!(
                "route prefix `{}` is not authorized by master policy",
                route.prefix
            )));
        }
        if !policy.allowed_methods.is_empty() {
            if route.methods.is_empty() {
                return Err(ClusterError::ProtocolViolation(
                    "wildcard route methods are not allowed under restricted method policy"
                        .to_string(),
                ));
            }
            for method in &route.methods {
                if !policy
                    .allowed_methods
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(method))
                {
                    return Err(ClusterError::ProtocolViolation(format!(
                        "route method `{method}` is not authorized by master policy"
                    )));
                }
            }
        }
        if let Some(cap) = policy.max_route_inflight {
            if route.max_inflight > cap {
                return Err(ClusterError::ProtocolViolation(format!(
                    "route max_inflight {} exceeds policy cap {cap}",
                    route.max_inflight
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn match_best_route<'a>(
    routes: &'a [RouteBinding],
    method: &str,
    path: &str,
) -> Option<&'a RouteBinding> {
    let mut best: Option<&'a RouteBinding> = None;
    for route in routes {
        if !prefix_matches_segment(&route.prefix, path) {
            continue;
        }
        if !route.methods.is_empty()
            && !route.methods.iter().any(|m| m.eq_ignore_ascii_case(method))
        {
            continue;
        }
        let replace = match best {
            None => true,
            Some(prev) => route.prefix.len() > prev.prefix.len(),
        };
        if replace {
            best = Some(route);
        }
    }
    best
}

/// 按路径段边界做前缀匹配：`/` 匹配全部，`/api` 匹配 `/api` 与 `/api/...`，绝不误匹配 `/apiv2`。
pub(crate) fn prefix_matches_segment(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    let normalized = prefix.trim_end_matches('/');
    if !path.starts_with(normalized) {
        return false;
    }
    let rest = &path[normalized.len()..];
    rest.is_empty() || rest.starts_with('/')
}

pub(crate) fn effective_inflight_cap(max_data_streams: u32, route_max_inflight: u32) -> u32 {
    if route_max_inflight == 0 {
        max_data_streams.max(1)
    } else {
        max_data_streams.min(route_max_inflight).max(1)
    }
}

/// 主机实测驱动的调度打分（越低越优），完全忽略节点自报 `cpu_milli`。
pub(crate) fn compute_host_measured_score(
    stats: &SessionRuntimeStats,
    route: &RouteBinding,
    inflight: u32,
    cap: u32,
    unhealthy_consecutive_failures: u32,
) -> f64 {
    let load_ratio = ((inflight as f64) + 1.0) / (cap.max(1) as f64);
    let total = stats.total_requests.load(Ordering::Acquire);
    let failed = stats.failed_requests.load(Ordering::Acquire);
    let failure_rate = if total == 0 {
        0.0
    } else {
        (failed as f64) / (total as f64)
    };
    let consec = stats.consecutive_failures.load(Ordering::Acquire);
    let unhealthy_penalty = if consec >= unhealthy_consecutive_failures {
        50.0
    } else {
        0.0
    };
    let failure_factor = 1.0 + failure_rate * 4.0 + (consec as f64) * 2.0 + unhealthy_penalty;
    let latency_factor = 1.0 + stats.ewma_latency_ms() / 100.0;
    let weight_factor = 100.0 / (route.weight.max(1) as f64);
    load_ratio * failure_factor * latency_factor * weight_factor
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn select_best_lease(
    active_by_node: &HashMap<String, ActiveSessionEntry>,
    rr_cursor: &mut u64,
    revocations: &RevocationReader,
    config: &DirectoryConfig,
    method: &str,
    path: &str,
    target_node: Option<&str>,
    now: Instant,
) -> ClusterResult<DispatchLease> {
    let mut any_active_node = false;
    let mut any_route_matched = false;
    let mut best: Option<(String, f64, u64)> = None;
    let cursor_base = *rr_cursor;

    for (idx, (node_id, entry)) in active_by_node.iter().enumerate() {
        if let Some(wanted) = target_node {
            if node_id != wanted {
                continue;
            }
        }
        if entry.state != SessionState::Active
            || entry.stats.is_lease_expired(now)
            || entry.data_handle.is_closed()
            || entry.data_handle.is_aborted()
            || entry.control_handle.is_closed()
            || entry.control_handle.is_aborted()
        {
            continue;
        }
        if revocations.check_identity(&entry.identity).is_err()
            || check_cert_not_expired(&entry.identity).is_err()
        {
            continue;
        }

        any_active_node = true;
        let Some(matched_route) = match_best_route(&entry.routes, method, path) else {
            continue;
        };
        any_route_matched = true;

        let cap = effective_inflight_cap(entry.max_data_streams, matched_route.max_inflight);
        let inflight = entry.stats.inflight.load(Ordering::Acquire);
        if inflight >= cap {
            continue;
        }

        let score = compute_host_measured_score(
            &entry.stats,
            matched_route,
            inflight,
            cap,
            config.unhealthy_consecutive_failures,
        );
        let tie_breaker = (idx as u64).wrapping_sub(cursor_base);

        let replace = match &best {
            None => true,
            Some((_, best_score, best_tie)) => {
                (score + 1e-9) < *best_score
                    || ((score - *best_score).abs() <= 1e-9 && tie_breaker < *best_tie)
            }
        };
        if replace {
            best = Some((node_id.clone(), score, tie_breaker));
        }
    }

    let Some((chosen_node_id, _, _)) = best else {
        if any_route_matched {
            return Err(ClusterError::Overloaded {
                retry_after: Some(Duration::from_secs(1)),
            });
        }
        if any_active_node && target_node.is_none() {
            return Err(ClusterError::RouteNotFound {
                path: path.to_string(),
            });
        }
        return Err(ClusterError::NodeUnavailable {
            retry_after: Some(Duration::from_secs(1)),
            reason: match target_node {
                Some(node) => format!("target node `{node}` is unavailable"),
                None => "no healthy active worker node available".to_string(),
            },
        });
    };

    *rr_cursor = rr_cursor.wrapping_add(1);
    let entry =
        active_by_node
            .get(&chosen_node_id)
            .ok_or_else(|| ClusterError::NodeUnavailable {
                retry_after: Some(Duration::from_secs(1)),
                reason: "selected node vanished".to_string(),
            })?;

    entry.stats.inflight.fetch_add(1, Ordering::AcqRel);
    Ok(DispatchLease {
        node_id: entry.identity.node_id.clone(),
        session_id: entry.session_id.clone(),
        session_epoch: entry.session_epoch,
        identity: entry.identity.clone(),
        data_handle: entry.data_handle.clone(),
        max_frame_bytes: entry.max_frame_bytes,
        cancel_rx: entry.cancel_rx.clone(),
        revocation_rx: revocations.subscribe(),
        revocations: revocations.clone(),
        stats: Arc::clone(&entry.stats),
        started_at: now,
        recorded: false,
    })
}

pub(crate) fn purge_revoked_maps<F>(
    active_by_node: &mut HashMap<String, ActiveSessionEntry>,
    pending: &mut HashMap<SessionId, PendingSessionEntry>,
    predicate: F,
) -> PurgeOutcome
where
    F: Fn(&NodeIdentity) -> bool,
{
    let mut teardowns = Vec::new();
    let mut revoked_active = Vec::new();
    let mut revoked_pending = Vec::new();

    let matching_nodes: Vec<String> = active_by_node
        .iter()
        .filter(|(_, entry)| predicate(&entry.identity))
        .map(|(node_id, _)| node_id.clone())
        .collect();
    for node_id in matching_nodes {
        if let Some(active) = active_by_node.remove(&node_id) {
            revoked_active.push((active.identity.node_id.clone(), active.session_id.clone()));
            teardowns.push(active.terminate_into_teardown(
                SessionState::Revoked,
                CloseReason::CertRevoked,
                true,
            ));
        }
    }

    let matching_pending: Vec<SessionId> = pending
        .iter()
        .filter(|(_, entry)| predicate(&entry.identity))
        .map(|(sid, _)| sid.clone())
        .collect();
    for sid in matching_pending {
        if let Some(entry) = pending.remove(&sid) {
            revoked_pending.push((entry.identity.node_id.clone(), entry.session_id.clone()));
            teardowns.push(entry.terminate_into_teardown(CloseReason::CertRevoked, true));
        }
    }

    PurgeOutcome {
        revoked_active,
        revoked_pending,
        teardowns,
    }
}
