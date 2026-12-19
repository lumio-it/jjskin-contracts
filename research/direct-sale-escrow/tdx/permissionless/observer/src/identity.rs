//! An observer gets a new key at every boot. Order reconstruction depends on
//! the two accounts and original Steam assets, never on the observer's key.
use crate::pending::{Offer, Word, keccak, n};
use anyhow::{Result, ensure};
use k256::ecdsa::SigningKey;
use rand::rngs::OsRng;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;

const CHAIN: u64 = 1;
type Address = [u8; 20];

#[derive(Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: Word,
    pub epoch: u64,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    // Legacy fixture generation alone omits this field. Request::parse requires it.
    pub policy: Option<Policy>,
    pub hash: Word,
    pub timestamp: u64,
}

pub struct Machine {
    key: SigningKey,
    registry: Address,
}

pub struct Witness<'a> {
    machine: &'a Machine,
    anchor: Anchor,
}

pub struct Identity<'a> {
    pub chain_id: u64,
    pub signer: Witness<'a>,
    scope: Word,
}

impl Machine {
    pub fn boot(registry: Address) -> Result<Self> {
        ensure!(registry != [0; 20]);
        Ok(Self {
            key: SigningKey::random(&mut OsRng),
            registry,
        })
    }

    #[cfg(test)]
    pub fn fixture(seed: u8) -> Self {
        Self {
            key: SigningKey::from_slice(&[seed; 32]).unwrap(),
            registry: keccak(b"tdx synthetic test only: registry")[12..]
                .try_into()
                .unwrap(),
        }
    }

    pub fn address(&self) -> Address {
        let pubkey = self.key.verifying_key().to_encoded_point(false);
        keccak(&pubkey.as_bytes()[1..])[12..].try_into().unwrap()
    }

    pub fn report_data(&self, cert: Word, challenge: Word) -> Result<[u8; 64]> {
        ensure!(challenge != [0; 32] && cert != [0; 32]);
        let identity = Sha256::new()
            .chain_update(b"JJSKIN/TDX/register/v1")
            .chain_update(n(CHAIN))
            .chain_update(self.registry)
            .chain_update(self.address())
            .chain_update(cert)
            .finalize();
        let mut data = [0u8; 64];
        data[..32].copy_from_slice(&identity);
        data[32..].copy_from_slice(&challenge);
        Ok(data)
    }

    pub fn observe(&self, anchor: Anchor, offer: &Offer) -> Result<Identity<'_>> {
        ensure!(anchor.hash != [0; 32] && anchor.timestamp > 0);
        ensure!(offer.buyer != offer.seller && offer.id > 0);
        ensure!((1..=64).contains(&offer.items.len()) && offer.items[0] != 0);
        ensure!(offer.items.windows(2).all(|w| w[0] < w[1]));
        // The canonical pair is fixed by authenticated Steam responses. No
        // operator, order nonce, price, address, or user-selected salt enters it.
        let mut hash = Sha256::new()
            .chain_update(b"JJSKIN/TDX/opening/v1")
            .chain_update(n(CHAIN))
            .chain_update(self.registry)
            .chain_update(offer.buyer.to_be_bytes())
            .chain_update(offer.seller.to_be_bytes());
        for item in &offer.items {
            hash.update(item.to_be_bytes());
        }
        Ok(Identity {
            chain_id: CHAIN,
            signer: Witness {
                machine: self,
                anchor,
            },
            scope: hash.finalize().into(),
        })
    }

    fn sign(&self, hash: Word) -> Result<String> {
        let (sig, v) = self.key.sign_prehash_recoverable(&hash)?;
        ensure!(v.to_byte() < 2);
        Ok(format!(
            "0x{}{:02x}",
            hex::encode(sig.to_bytes()),
            27 + v.to_byte()
        ))
    }

    pub fn retirement(&self) -> Result<String> {
        self.sign(keccak(
            &[
                b"JJSKIN/TDX/retire/v1".as_slice(),
                &n(CHAIN),
                &self.registry,
                &self.address(),
            ]
            .concat(),
        ))
    }
}

impl Identity<'_> {
    pub fn salt(&self, offer: u64) -> Word {
        Sha256::new()
            .chain_update(self.scope)
            .chain_update(offer.to_be_bytes())
            .finalize()
            .into()
    }

    #[cfg(test)]
    pub fn fixture(seed: u8, _: u8) -> Identity<'static> {
        static TEST_MACHINE: std::sync::OnceLock<Machine> = std::sync::OnceLock::new();
        let machine = TEST_MACHINE.get_or_init(|| Machine::fixture(seed));
        Identity {
            chain_id: CHAIN,
            scope: [1; 32],
            signer: Witness {
                machine,
                anchor: Anchor {
                    policy: None,
                    hash: [1; 32],
                    timestamp: 100,
                },
            },
        }
    }
}

pub fn signature(witness: &Witness<'_>, statement: &Word) -> Result<serde_json::Value> {
    let anchor = witness.anchor;
    let mut domain = Vec::new();
    if let Some(policy) = anchor.policy {
        ensure!(policy.version != [0; 32]);
        domain.extend_from_slice(b"JJSKIN/TDX/observe/r7");
        domain.extend_from_slice(&policy.version);
        domain.extend_from_slice(&policy.epoch.to_be_bytes());
    } else {
        // Reproduce historical vectors without shipping a legacy signing mode.
        #[cfg(test)]
        domain.extend_from_slice(b"JJSKIN/TDX/observe/v1");
        #[cfg(not(test))]
        anyhow::bail!("R7 policy required");
    }
    let digest = keccak(
        &[
            &domain[..],
            &n(CHAIN),
            &witness.machine.registry,
            &anchor.hash,
            &anchor.timestamp.to_be_bytes(),
            statement,
        ]
        .concat(),
    );
    Ok(witness.machine.sign(digest)?.into())
}

/// Linux TSM interface. The caller cannot substitute a quote from a file or
/// choose either key. Missing configfs, wrong provider and short reports fail.
pub fn quote(report_data: [u8; 64]) -> Result<Vec<u8>> {
    let path = std::path::Path::new("/sys/kernel/config/tsm/report")
        .join(format!("steam-{}", hex::encode(rand::random::<[u8; 16]>())));
    fs::create_dir(&path)?;
    let result = (|| -> Result<Vec<u8>> {
        ensure!(fs::read_to_string(path.join("provider"))?.trim() == "tdx_guest");
        fs::write(path.join("inblob"), report_data)?;
        let raw = fs::read(path.join("outblob"))?;
        // TDX v4: 48-byte header + 584-byte report body, REPORTDATA last.
        ensure!(raw.starts_with(&[4, 0]) && raw.get(568..632) == Some(&report_data[..]));
        Ok(raw)
    })();
    fs::remove_dir(path)?;
    result
}
