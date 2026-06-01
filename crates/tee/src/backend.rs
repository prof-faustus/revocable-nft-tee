//! Backend selection (REQ-TEE-V2-001). Four concrete backends, all behind the
//! [`Tee`] trait and selectable by validated config. The default deployment pins
//! `tee-hsm` for key custody and `cvm-sev-snp` for bulk content (recorded in
//! ARCHITECTURE.md). For offline tests/dev the software reference backend models the
//! logic; live hardware is selected when no software params are given.

use crate::software::SoftwareTee;
use crate::syscall::HardwareBackend;
use crate::tee::{Tee, TeeError};
use secmem::SecretBytes;

/// The four concrete TEE backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    /// AMD SEV-SNP confidential VM (bulk content).
    CvmSevSnp,
    /// Intel TDX confidential VM (bulk content).
    CvmTdx,
    /// Intel SGX enclave (small content / key custody).
    EnclaveSgx,
    /// TEE-backed HSM / cloud confidential-compute KMS (key custody; default).
    TeeHsm,
}

impl Backend {
    pub(crate) fn to_byte(self) -> u8 {
        match self {
            Self::CvmSevSnp => 1,
            Self::CvmTdx => 2,
            Self::EnclaveSgx => 3,
            Self::TeeHsm => 4,
        }
    }

    /// A stable identifier string for config/logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CvmSevSnp => "cvm-sev-snp",
            Self::CvmTdx => "cvm-tdx",
            Self::EnclaveSgx => "enclave-sgx",
            Self::TeeHsm => "tee-hsm",
        }
    }
}

/// Parameters for the software reference backend (offline tests/dev). NOT a hardware
/// security boundary; see the crate docs.
#[derive(Debug)]
pub struct SoftwareParams {
    /// The measurement this software instance reports/seals to.
    pub measurement: [u8; 32],
    /// The attestation root signing key (the platform's role in the model).
    pub attest_root_priv: SecretBytes,
}

/// Validated backend configuration.
#[derive(Debug)]
pub struct TeeConfig {
    /// Which backend.
    pub backend: Backend,
    /// Software-model parameters; `Some` selects the software reference backend,
    /// `None` selects the live hardware seam (which needs a real SDK/hardware).
    pub software: Option<SoftwareParams>,
}

/// Build a TEE for the given config (REQ-TEE-V2-001). With software params, returns
/// the deterministic reference backend; otherwise the live hardware backend.
///
/// # Errors
/// [`TeeError::BadLength`] if a software key is malformed.
pub fn build_tee(config: TeeConfig) -> Result<Box<dyn Tee>, TeeError> {
    match config.software {
        Some(params) => {
            let tee =
                SoftwareTee::new(config.backend, params.measurement, params.attest_root_priv)?;
            Ok(Box::new(tee))
        }
        None => Ok(Box::new(HardwareBackend::new(config.backend))),
    }
}
