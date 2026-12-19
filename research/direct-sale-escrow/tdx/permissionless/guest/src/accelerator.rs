//! Replace only P-256 verification with RISC Zero's guest accelerator.
//! Keep dcap-qvl's production root, X.509 checks and DER signature encoding.
use dcap_qvl::{
    config::{Config, CryptoProvider},
    configs::RustCryptoConfig,
    crypto::RustCryptoCrypto,
};
use p256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use risc0_zkvm::sha::{Impl, Sha256};
use rustls_pki_types::{
    alg_id, AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm,
};

#[derive(Debug)]
pub struct Accelerated;

impl Config for Accelerated {
    type X509 = <RustCryptoConfig as Config>::X509;
    type SigEncoder = <RustCryptoConfig as Config>::SigEncoder;
    type Crypto = Self;
}

impl CryptoProvider for Accelerated {
    fn sig_algo() -> &'static dyn SignatureVerificationAlgorithm {
        &Accelerated
    }
    fn sha256(message: &[u8]) -> [u8; 32] {
        Impl::hash_bytes(message).as_bytes().try_into().unwrap()
    }
    fn sha384(message: &[u8]) -> [u8; 48] {
        RustCryptoCrypto::sha384(message)
    }
}

impl SignatureVerificationAlgorithm for Accelerated {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA256
    }
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if !matches!(public_key.first(), Some(0x02..=0x04)) {
            return Err(InvalidSignature);
        }
        let key = VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
        let sig = Signature::from_der(signature).map_err(|_| InvalidSignature)?;
        key.verify_prehash(&Self::sha256(message), &sig)
            .map_err(|_| InvalidSignature)
    }
}
