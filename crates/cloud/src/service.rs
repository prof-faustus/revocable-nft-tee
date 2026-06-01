//! Federated service surface (REQ-CLD-V2-011/012, REQ-TEN-V2-003, REQ-SEC-V2-043/044).
//! Readiness fails closed when quorum (or the chain, or tee-hsm) is unreachable; it
//! never reports ready below quorum. Per-tenant quotas bound each tenant's resource
//! use so one tenant cannot exhaust another's.

use crate::tenant::TenantId;
use crate::CloudError;
use std::collections::HashMap;

/// The observed reachability inputs to the readiness check.
#[derive(Clone, Copy, Debug)]
pub struct Readiness {
    /// Whether the BSV chain (the shared source of truth) is reachable.
    pub chain_reachable: bool,
    /// Whether this party's tee-hsm custody backend is reachable.
    pub tee_hsm_reachable: bool,
    /// How many operator parties are currently online.
    pub parties_online: usize,
}

/// Why the service is not ready.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotReadyReason {
    /// The chain is unreachable.
    ChainUnreachable,
    /// The tee-hsm custody backend is unreachable.
    TeeHsmUnreachable,
    /// Fewer than k parties are online — below quorum (fail closed).
    BelowQuorum,
}

/// The readiness outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadyState {
    /// Ready to serve authority operations.
    Ready,
    /// Not ready, with the reason. The service refuses authority operations.
    NotReady(NotReadyReason),
}

/// Compute readiness (REQ-CLD-V2-011). Order matters only for the reported reason;
/// any failing condition yields `NotReady`. Below quorum is always `NotReady` — the
/// service never fails open (REQ-CLD-V2-012, REQ-SEC-V2-044).
#[must_use]
pub fn readiness(r: &Readiness, k: usize) -> ReadyState {
    if !r.chain_reachable {
        ReadyState::NotReady(NotReadyReason::ChainUnreachable)
    } else if !r.tee_hsm_reachable {
        ReadyState::NotReady(NotReadyReason::TeeHsmUnreachable)
    } else if r.parties_online < k {
        ReadyState::NotReady(NotReadyReason::BelowQuorum)
    } else {
        ReadyState::Ready
    }
}

/// Per-tenant resource quotas (REQ-TEN-V2-003, REQ-SEC-V2-043). Each tenant has its
/// own limit and counter, so one tenant's consumption never affects another's.
#[derive(Default)]
pub struct QuotaEnforcer {
    limits: HashMap<TenantId, u64>,
    used: HashMap<TenantId, u64>,
}

impl QuotaEnforcer {
    /// An empty enforcer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set a tenant's resource limit.
    pub fn set_limit(&mut self, tenant: TenantId, limit: u64) {
        let _ = self.limits.insert(tenant, limit);
    }

    /// Try to consume `n` units for `tenant`. Fails (without consuming) if it would
    /// exceed the tenant's limit. A tenant with no limit set is treated as zero.
    ///
    /// # Errors
    /// [`CloudError::QuotaExceeded`] if the request would exceed the tenant's limit.
    pub fn try_consume(&mut self, tenant: TenantId, n: u64) -> Result<(), CloudError> {
        let limit = self.limits.get(&tenant).copied().unwrap_or(0);
        let used = self.used.get(&tenant).copied().unwrap_or(0);
        let next = used.checked_add(n).ok_or(CloudError::QuotaExceeded)?;
        if next > limit {
            return Err(CloudError::QuotaExceeded);
        }
        let _ = self.used.insert(tenant, next);
        Ok(())
    }

    /// How much a tenant has consumed.
    #[must_use]
    pub fn used(&self, tenant: TenantId) -> u64 {
        self.used.get(&tenant).copied().unwrap_or(0)
    }
}
