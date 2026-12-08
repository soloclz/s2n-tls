// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use s2n_tls_sys::*;

use crate::error::{Error, Fallible};
use core::ptr::NonNull;

/// A Certificate Revocation List.
///
/// Corresponds to [`s2n_crl`].
pub struct Crl {
    crl: NonNull<s2n_crl>,
}

/// # Safety
///
/// An s2n_crl owns its X509_CRL and has no thread affinity.
unsafe impl Send for Crl {}

/// # Safety
///
/// No Rust method mutates the s2n_crl after [`Crl::from_pem`] returns. During
/// verification the libcrypto sorts the revoked list and adjusts the X509_CRL
/// refcount, both under its own synchronization, so one CRL can serve
/// concurrent handshakes.
unsafe impl Sync for Crl {}

impl Crl {
    /// Corresponds to [`s2n_crl_new`] followed by [`s2n_crl_load_pem`].
    pub fn from_pem(pem: &[u8]) -> Result<Self, Error> {
        crate::init::init();
        let crl = unsafe { s2n_crl_new().into_result() }?;
        let crl = Self { crl };
        unsafe {
            // s2n_crl_load_pem only reads from the pem buffer
            s2n_crl_load_pem(crl.crl.as_ptr(), pem.as_ptr() as *mut u8, pem.len()).into_result()
        }?;
        Ok(crl)
    }

    /// Corresponds to [`s2n_crl_get_issuer_hash`].
    pub fn issuer_hash(&self) -> Result<u64, Error> {
        let mut hash = 0;
        unsafe { s2n_crl_get_issuer_hash(self.crl.as_ptr(), &mut hash).into_result() }?;
        Ok(hash)
    }

    /// Corresponds to [`s2n_crl_validate_active`].
    pub fn validate_active(&self) -> Result<(), Error> {
        unsafe { s2n_crl_validate_active(self.crl.as_ptr()).into_result() }?;
        Ok(())
    }

    /// Corresponds to [`s2n_crl_validate_not_expired`].
    pub fn validate_not_expired(&self) -> Result<(), Error> {
        unsafe { s2n_crl_validate_not_expired(self.crl.as_ptr()).into_result() }?;
        Ok(())
    }

    pub(crate) fn as_ptr(&self) -> *mut s2n_crl {
        self.crl.as_ptr()
    }
}

impl Drop for Crl {
    fn drop(&mut self) {
        let mut crl = self.crl.as_ptr();
        // ignore failures since there's not much we can do about it
        let _ = unsafe { s2n_crl_free(&mut crl).into_result() };
    }
}

/// The certificate that a [`CrlLookupCallbackSync`] is asked to find a CRL for.
///
/// Corresponds to [`s2n_crl_lookup`].
pub struct CrlLookup {
    lookup: NonNull<s2n_crl_lookup>,
}

impl CrlLookup {
    pub(crate) fn from_ptr(lookup: *mut s2n_crl_lookup) -> Self {
        let lookup = NonNull::new(lookup).expect("lookup pointer should not be null");
        Self { lookup }
    }

    /// Corresponds to [`s2n_crl_lookup_get_cert_issuer_hash`].
    pub fn cert_issuer_hash(&self) -> Result<u64, Error> {
        let mut hash = 0;
        unsafe {
            s2n_crl_lookup_get_cert_issuer_hash(self.lookup.as_ptr(), &mut hash).into_result()
        }?;
        Ok(hash)
    }

    pub(crate) fn as_ptr(&self) -> *mut s2n_crl_lookup {
        self.lookup.as_ptr()
    }
}

/// A trait to provide s2n-tls with the CRL for each received certificate.
///
/// Use in conjunction with
/// [`config::Builder::set_crl_lookup_callback_sync`](`crate::config::Builder::set_crl_lookup_callback_sync`).
pub trait CrlLookupCallbackSync: 'static + Send + Sync {
    /// Return the CRL issued by the issuer of the certificate, or `None` to
    /// provide no CRL for it. If that certificate is in the chain of trust,
    /// validation then fails with `S2N_ERR_CRL_LOOKUP_FAILED`.
    ///
    /// The returned CRL borrows from the callback, which the config owns, so
    /// the CRL outlives every handshake that uses the config.
    ///
    /// This callback is invoked from an FFI context, so it must not panic.
    fn lookup(&self, lookup: &CrlLookup) -> Option<&Crl>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{security, testing::*};

    const CRL_PEMS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../../tests/pems/crl/");

    fn crl(name: &str) -> Crl {
        let pem = std::fs::read(format!("{CRL_PEMS}{name}.pem")).unwrap();
        Crl::from_pem(&pem).unwrap()
    }

    struct CrlStore {
        crls: Vec<Crl>,
        invoked: Counter,
    }

    impl CrlLookupCallbackSync for CrlStore {
        fn lookup(&self, lookup: &CrlLookup) -> Option<&Crl> {
            self.invoked.increment();
            let hash = lookup.cert_issuer_hash().ok()?;
            self.crls
                .iter()
                .find(|crl| crl.issuer_hash().ok() == Some(hash))
        }
    }

    fn handshake(chain: &str, crls: &[&str]) -> (Result<(), Error>, usize) {
        let certs = CertKeyPair::from_path(
            "crl/",
            &format!("{chain}_cert_chain"),
            &format!("{chain}_key"),
            "root_cert",
        );
        let invoked = Counter::default();
        let store = CrlStore {
            crls: crls.iter().map(|name| crl(name)).collect(),
            invoked: invoked.clone(),
        };

        let server_config = {
            let mut config = crate::config::Builder::new();
            config
                .set_security_policy(&security::DEFAULT_TLS13)
                .unwrap();
            config.load_pem(certs.cert(), certs.key()).unwrap();
            config.build().unwrap()
        };
        let client_config = {
            let mut config = crate::config::Builder::new();
            config
                .set_security_policy(&security::DEFAULT_TLS13)
                .unwrap();
            config.with_system_certs(false).unwrap();
            config.trust_pem(certs.ca_cert()).unwrap();
            config.set_crl_lookup_callback_sync(store).unwrap();
            config.build().unwrap()
        };

        let mut pair = TestPair::from_configs(&client_config, &server_config);
        pair.client.set_server_name("localhost").unwrap();
        let result = pair.handshake();
        (result, invoked.count())
    }

    #[test]
    fn invalid_pem() {
        assert!(Crl::from_pem(b"not a crl").is_err());
    }

    #[test]
    fn timestamps() {
        let valid = crl("intermediate_crl");
        valid.validate_active().unwrap();
        valid.validate_not_expired().unwrap();

        let not_yet_active = crl("intermediate_invalid_this_update_crl");
        let error = not_yet_active.validate_active().unwrap_err();
        assert_eq!(error.name(), "S2N_ERR_CRL_NOT_YET_VALID");
        not_yet_active.validate_not_expired().unwrap();

        let expired = crl("intermediate_invalid_next_update_crl");
        expired.validate_active().unwrap();
        let error = expired.validate_not_expired().unwrap_err();
        assert_eq!(error.name(), "S2N_ERR_CRL_EXPIRED");
    }

    #[test]
    fn issuer_hash() {
        let root = crl("root_crl").issuer_hash().unwrap();
        let intermediate = crl("intermediate_crl").issuer_hash().unwrap();
        assert_ne!(root, 0);
        assert_ne!(root, intermediate);
    }

    #[test]
    fn none_revoked() {
        let (result, invoked) = handshake("none_revoked", &["root_crl", "intermediate_crl"]);
        result.unwrap();
        // one lookup per certificate on the wire: leaf + intermediate
        assert_eq!(invoked, 2);
    }

    #[test]
    fn leaf_revoked() {
        let (result, _) = handshake("leaf_revoked", &["root_crl", "intermediate_crl"]);
        assert_eq!(result.unwrap_err().name(), "S2N_ERR_CERT_REVOKED");
    }

    #[test]
    fn intermediate_revoked() {
        let (result, _) = handshake(
            "intermediate_revoked",
            &["root_crl", "intermediate_revoked_crl"],
        );
        assert_eq!(result.unwrap_err().name(), "S2N_ERR_CERT_REVOKED");
    }

    #[test]
    fn missing_crl() {
        let (result, _) = handshake("none_revoked", &["root_crl"]);
        assert_eq!(result.unwrap_err().name(), "S2N_ERR_CRL_LOOKUP_FAILED");
    }
}
