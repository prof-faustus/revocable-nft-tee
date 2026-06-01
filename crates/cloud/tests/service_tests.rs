//! Federated service tests (TST-CLD-V2-011/012, TST-TEN-V2-002/003, TST-SEC-V2-043/044).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cloud::{
    readiness, CloudError, NotReadyReason, QuotaEnforcer, Readiness, ReadyState, TenantAudit,
};

// TST-CLD-V2-011/012 / TST-SEC-V2-044: readiness fails closed when the chain, tee-hsm,
// or quorum is unreachable; ready only when all hold. Never fails open below quorum.
#[test]
fn tst_cld_v2_011_readiness_fails_closed() {
    let k = 3;
    let ok = Readiness {
        chain_reachable: true,
        tee_hsm_reachable: true,
        parties_online: 3,
    };
    assert_eq!(readiness(&ok, k), ReadyState::Ready);

    let no_chain = Readiness {
        chain_reachable: false,
        ..ok
    };
    assert_eq!(
        readiness(&no_chain, k),
        ReadyState::NotReady(NotReadyReason::ChainUnreachable)
    );

    let no_hsm = Readiness {
        tee_hsm_reachable: false,
        ..ok
    };
    assert_eq!(
        readiness(&no_hsm, k),
        ReadyState::NotReady(NotReadyReason::TeeHsmUnreachable)
    );

    // below quorum is always NotReady — the service never fails open.
    for online in 0..k {
        let sub = Readiness {
            parties_online: online,
            ..ok
        };
        assert_eq!(
            readiness(&sub, k),
            ReadyState::NotReady(NotReadyReason::BelowQuorum)
        );
    }
}

// TST-TEN-V2-003 / TST-SEC-V2-043: per-tenant quotas — one tenant exhausting its quota
// does not affect another tenant's.
#[test]
fn tst_ten_v2_003_per_tenant_quota_isolation() {
    let mut q = QuotaEnforcer::new();
    q.set_limit(1, 5);
    q.set_limit(2, 100);

    // tenant 1 consumes up to its limit, then is refused.
    assert!(q.try_consume(1, 5).is_ok());
    assert_eq!(q.try_consume(1, 1), Err(CloudError::QuotaExceeded));
    assert_eq!(q.used(1), 5);

    // tenant 2 is unaffected by tenant 1's exhaustion.
    assert!(q.try_consume(2, 40).is_ok());
    assert_eq!(q.used(2), 40);
    // an unconfigured tenant has zero quota.
    assert_eq!(q.try_consume(99, 1), Err(CloudError::QuotaExceeded));
}

// TST-TEN-V2-002: per-tenant tamper-evident audit log; tampering breaks the chain;
// tenants are isolated.
#[test]
fn tst_ten_v2_002_audit_tamper_evident_isolated() {
    let mut audit = TenantAudit::new();
    audit.append(1, "mint token A");
    audit.append(1, "transfer token A");
    audit.append(2, "mint token B");

    assert!(audit.verify(1) && audit.verify(2));
    assert_eq!(audit.entries(1).len(), 2);
    assert_eq!(audit.entries(2).len(), 1, "tenant logs are isolated");

    // an unknown tenant verifies trivially (empty) and has no entries.
    assert!(audit.verify(42));
    assert!(audit.entries(42).is_empty());

    // each entry chains to a non-genesis hash (the actual tamper-detection — flipping
    // a stored entry breaks verify() — is the unit test inside the audit module, which
    // can mutate the private chain).
    assert_ne!(audit.entries(1)[0].hash, [0u8; 32]);
}
