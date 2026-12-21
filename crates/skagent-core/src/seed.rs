//! The private key of a derived SSH key: its type, and the seed it is
//! derived as from a security key's answer. The labels here (HKDF's `info`)
//! decide every derived key and never change.

use std::fmt;
use std::str::FromStr;

use anyhow::{Context as _, Result, anyhow, ensure};
use hkdf::Hkdf;
use sha2::Sha256;
use signature::RandomizedSigner as _;
use signature::Signer as _;
use skagent_secret::SecretBuffer;
use ssh_key::Signature;
use ssh_key::private::{
    Ed25519Keypair, MlDsa44Ed25519Keypair, MlDsa87P384Keypair, MlDsa87P384PrivateKey,
};
use ssh_key::public::KeyData;
use zeroize::Zeroizing;

/// Bytes of a security key's answer a seed is derived from: hmac-secret's
/// output, as the agent's FIDO layer returns it (`DERIVED_SECRET_BYTES`
/// there, which a check holds to this).
pub const DEVICE_OUTPUT_BYTES: usize = 32;

/// Bytes of a per-host key's mix, the HMAC this machine's TPM gives
/// (`SALT_BYTES` in the agent, held to this).
pub const MIX_BYTES: usize = 32;

/// HKDF's `info` from the security key's answer to an `ssh-ed25519` key's
/// 32-byte seed.
const ED25519_INFO: &[u8] = b"skagent/ssh/v1/ed25519";

/// HKDF's `info` from the security key's answer to an `ssh-mldsa44-ed25519`
/// key's 64 bytes: ML-DSA-44's key generation seed, then an Ed25519 seed.
const MLDSA44_ED25519_INFO: &[u8] = b"skagent/ssh/v1/mldsa44-ed25519";

/// The ML-DSA-87 seed followed by a fixed-width, big-endian P-384 scalar.
const MLDSA87_P384_INFO: &[u8] = b"skagent/ssh/v1/mldsa87-p384";
const MAX_SEED_BYTES: usize = 80;

/// What a derived key is on the wire, which is part of the key: another type
/// is another salt, and so another key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyType {
    /// Plain `ssh-ed25519` for compatibility.
    Ed25519,
    /// `ssh-mldsa44-ed25519`, OpenSSH's post-quantum composite of ML-DSA-44
    /// and Ed25519.
    MlDsa44Ed25519,
    /// OpenSSH's composite of ML-DSA-87 and ECDSA on P-384.
    MlDsa87P384,
}

impl KeyType {
    /// Every derived key type.
    pub const ALL: [Self; 3] = [Self::Ed25519, Self::MlDsa44Ed25519, Self::MlDsa87P384];

    /// Whether SSH verification requires a post-quantum signature.
    #[must_use]
    pub const fn post_quantum(self) -> bool {
        matches!(self, Self::MlDsa44Ed25519 | Self::MlDsa87P384)
    }

    /// Its name in `--type`, salts and descriptors.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa44Ed25519 => "mldsa44-ed25519",
            Self::MlDsa87P384 => "mldsa87-p384",
        }
    }

    /// Its name on the wire and in public key lines.
    #[must_use]
    pub fn ssh_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519",
            Self::MlDsa44Ed25519 => "ssh-mldsa44-ed25519",
            Self::MlDsa87P384 => "ssh-mldsa87-p384",
        }
    }

    /// The type of `key`, if a derived key can be of it.
    #[must_use]
    pub fn of(key: &KeyData) -> Option<Self> {
        match key {
            KeyData::Ed25519(_) => Some(Self::Ed25519),
            KeyData::MlDsa44Ed25519(_) => Some(Self::MlDsa44Ed25519),
            KeyData::MlDsa87P384(_) => Some(Self::MlDsa87P384),
            _ => None,
        }
    }

    /// HKDF's `info` for its seed.
    fn info(self) -> &'static [u8] {
        match self {
            Self::Ed25519 => ED25519_INFO,
            Self::MlDsa44Ed25519 => MLDSA44_ED25519_INFO,
            Self::MlDsa87P384 => MLDSA87_P384_INFO,
        }
    }

    /// Bytes of its seed (fixed width, unlike SSH's P-384 mpint).
    fn seed_bytes(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::MlDsa44Ed25519 => 64,
            Self::MlDsa87P384 => MAX_SEED_BYTES,
        }
    }
}

impl fmt::Display for KeyType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

impl FromStr for KeyType {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|key_type| key_type.label() == text)
            .with_context(|| format!("{text:?} is no type of a derived key"))
    }
}

/// The private key of a derived key, in locked memory, for as long as one
/// signature takes, or an unlock or a batch keeps it. For composite keys
/// the first 32 bytes seed ML-DSA, followed by either the Ed25519 seed
/// or the P-384 scalar. Both signing operations run on the host.
///
/// Locked memory holds the seed only. Deriving it and signing with it pass
/// it through ordinary memory. Wiped on drop for certain, where a buffer is
/// skagent's or a type wipes itself: the HKDF output (`Zeroizing`), the key
/// pair `ssh-key` builds for one signature (its own `Drop`, `Zeroizing` for
/// the ML-DSA seed), the ML-DSA signing key and its expanded key (`ml-dsa`'s
/// `zeroize` feature) and the signing key `ed25519-dalek` expands from a
/// seed (its `zeroize` feature). The workspace turns both features on, and
/// this crate doesn't build without them. Not wiped, so best effort: what
/// `hkdf` keeps inside while it derives (its pseudorandom key, the
/// expansion blocks) and what the hash functions leave on the stack. None of
/// it is locked: it may be swapped out while it lives. No core dump has it:
/// the agent turns them off (`skagent_secret::harden_process`).
pub struct DerivedSeed {
    key_type: KeyType,
    seed: SecretBuffer,
}

// `ssh-key` signs with keys it builds from the seed for one signature, of
// `ed25519-dalek` and `ml-dsa`, which wipe themselves only with their
// `zeroize` features: `ssh-key` turns on `ml-dsa`'s and not
// `ed25519-dalek`'s, the workspace both. Without them, this doesn't build.
const _: () = {
    const fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wiped_on_drop::<ed25519_dalek::SigningKey>();
    wiped_on_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa44>>();
    wiped_on_drop::<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa44>>();
    wiped_on_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa87>>();
    wiped_on_drop::<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa87>>();
    wiped_on_drop::<p384::SecretKey>();
    wiped_on_drop::<p384::ecdsa::SigningKey>();
};

impl DerivedSeed {
    /// The seed of a portable key of `key_type` derived from a security
    /// key's answer `output`, see [`DerivedSeed::derive`].
    ///
    /// # Errors
    ///
    /// Returns an error where [`DerivedSeed::derive`] does.
    pub fn from_device_output(key_type: KeyType, output: &SecretBuffer) -> Result<Self> {
        Self::derive(key_type, output, None)
    }

    /// The seed of a key of `key_type` derived from a security key's answer
    /// `output`: `HKDF-SHA-256(ikm = output, salt = mix or "", info =
    /// "skagent/ssh/v1/<type>")`, as many bytes as the type's private key
    /// has. `mix`: a per-host key's (`Inputs::mix` in the agent).
    ///
    /// # Errors
    ///
    /// Returns an error if `output` or `mix` isn't 32 bytes, or locked
    /// memory can't be had.
    pub fn derive(
        key_type: KeyType,
        output: &SecretBuffer,
        mix: Option<&SecretBuffer>,
    ) -> Result<Self> {
        ensure!(
            output.len() == DEVICE_OUTPUT_BYTES,
            "a security key's answer has {DEVICE_OUTPUT_BYTES} bytes, not {}",
            output.len()
        );
        ensure!(
            mix.is_none_or(|mix| mix.len() == MIX_BYTES),
            "a per-host key's mix has {MIX_BYTES} bytes"
        );
        let mut expanded = Zeroizing::new([0_u8; MAX_SEED_BYTES]);
        let seed = expanded
            .get_mut(..key_type.seed_bytes())
            .context("a seed longer than any")?;
        Hkdf::<Sha256>::new(mix.map(SecretBuffer::expose), output.expose())
            .expand(key_type.info(), seed)
            .map_err(|error| anyhow!("deriving the key: {error}"))?;
        Ok(Self {
            key_type,
            seed: SecretBuffer::from_slice(seed).context("keeping the key in locked memory")?,
        })
    }

    /// The same seed in a buffer of `backend`'s memory: for an unlock, which
    /// keeps it ([`crate::unlocked`]).
    ///
    /// # Errors
    ///
    /// Returns an error if such memory can't be had.
    pub fn copy_in(&self, backend: skagent_secret::Backend) -> Result<Self> {
        SecretBuffer::from_slice_in(self.seed.expose(), backend)
            .map(|seed| Self {
                key_type: self.key_type,
                seed,
            })
            .context("keeping the key in protected memory")
    }

    /// The type of the key it is the seed of.
    #[must_use]
    pub fn key_type(&self) -> KeyType {
        self.key_type
    }

    /// The `ssh-ed25519` key pair, for as long as it is used. Its private
    /// half is wiped when it is dropped.
    fn ed25519(&self) -> Result<Ed25519Keypair> {
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
            self.seed
                .expose()
                .try_into()
                .map_err(|_short| anyhow!("an Ed25519 seed has 32 bytes"))?,
        );
        Ok(Ed25519Keypair::from_seed(&seed))
    }

    /// The `ssh-mldsa44-ed25519` key pair, for as long as it is used. Its
    /// private half is wiped when it is dropped.
    fn mldsa44_ed25519(&self) -> Result<MlDsa44Ed25519Keypair> {
        let seed: Zeroizing<[u8; 64]> = Zeroizing::new(
            self.seed
                .expose()
                .try_into()
                .map_err(|_short| anyhow!("an ML-DSA-44 and Ed25519 seed has 64 bytes"))?,
        );
        MlDsa44Ed25519Keypair::from_seed(&seed)
            .map_err(|error| anyhow!("making the key from its seed: {error}"))
    }

    /// No reduction, padding or fallback: an invalid scalar fails this
    /// derivation, including during creation, before recording a public key.
    fn mldsa87_p384(&self) -> Result<MlDsa87P384Keypair> {
        let (seed, scalar) = self
            .seed
            .expose()
            .split_first_chunk::<32>()
            .context("missing ML-DSA-87 seed")?;
        let scalar: &[u8; 48] = scalar
            .try_into()
            .context("expected a 48-byte P-384 scalar")?;
        let key = p384::SecretKey::from_slice(scalar)
            .map_err(|_| anyhow!("derived an invalid P-384 scalar; cannot use this descriptor"))?;
        Ok(MlDsa87P384PrivateKey::new((*seed).into(), key).into())
    }

    /// The public key.
    ///
    /// # Errors
    ///
    /// Returns an error on an invalid seed length or P-384 scalar.
    pub fn public_key(&self) -> Result<KeyData> {
        Ok(match self.key_type {
            KeyType::Ed25519 => KeyData::Ed25519(self.ed25519()?.public),
            KeyType::MlDsa44Ed25519 => KeyData::MlDsa44Ed25519(self.mldsa44_ed25519()?.public),
            KeyType::MlDsa87P384 => KeyData::MlDsa87P384(self.mldsa87_p384()?.as_ref().clone()),
        })
    }

    /// Signs `data`, hedging both kinds of composite signature with
    /// randomness from the kernel for ML-DSA.
    ///
    /// # Errors
    ///
    /// Returns an error if signing fails, or the kernel gives no randomness.
    pub fn sign(&self, data: &[u8]) -> Result<Signature> {
        match self.key_type {
            KeyType::Ed25519 => self.ed25519()?.try_sign(data),
            KeyType::MlDsa44Ed25519 => self
                .mldsa44_ed25519()?
                .try_sign_with_rng(&mut getrandom::SysRng, data),
            KeyType::MlDsa87P384 => self
                .mldsa87_p384()?
                .try_sign_with_rng(&mut getrandom::SysRng, data),
        }
        .map_err(|error| anyhow!("signing with a derived key: {error}"))
    }
}

impl fmt::Debug for DerivedSeed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "DerivedSeed({}, <redacted>)", self.key_type)
    }
}
