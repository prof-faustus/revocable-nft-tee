//! Multi-tenant isolation (REQ-TEN-V2-001/002). Each tenant has its own federation
//! (its own group key and threshold shares — a distinct key domain). An authorisation
//! produced under one tenant's federation does not verify under another's, so no
//! tenant can authorise operations in, or access the authority of, another tenant.

use crate::threshold::Federation;
use crate::CloudError;
use custody::threshold::ThresholdSignature;
use std::collections::HashMap;

/// A tenant identifier.
pub type TenantId = u64;

/// A registry of per-tenant federations (key domains).
#[derive(Default)]
pub struct TenantRegistry {
    tenants: HashMap<TenantId, Federation>,
}

impl TenantRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a tenant's federation. Each tenant's key domain is cryptographically
    /// isolated by virtue of having its own group key.
    pub fn register(&mut self, id: TenantId, federation: Federation) {
        let _ = self.tenants.insert(id, federation);
    }

    /// The federation for a tenant, if registered.
    #[must_use]
    pub fn federation(&self, id: TenantId) -> Option<&Federation> {
        self.tenants.get(&id)
    }

    /// Whether two tenants have distinct key domains (different group keys).
    #[must_use]
    pub fn domains_isolated(&self, a: TenantId, b: TenantId) -> bool {
        match (self.tenants.get(&a), self.tenants.get(&b)) {
            (Some(fa), Some(fb)) => fa.group_public() != fb.group_public(),
            _ => false,
        }
    }

    /// Check that `signature` authorises `message` FOR tenant `id`. A signature minted
    /// under another tenant's federation does not verify here and is rejected as a
    /// cross-tenant access (REQ-TEN-V2-001, REQ-SEC-V2-042).
    ///
    /// # Errors
    /// [`CloudError::CrossTenant`] if the tenant is unknown or the signature was not
    /// produced by this tenant's federation.
    pub fn authorized_for(
        &self,
        id: TenantId,
        message: &[u8],
        signature: &ThresholdSignature,
    ) -> Result<(), CloudError> {
        let federation = self.tenants.get(&id).ok_or(CloudError::CrossTenant)?;
        if federation.verifies(message, signature) {
            Ok(())
        } else {
            Err(CloudError::CrossTenant)
        }
    }
}
