use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use data_encoding::BASE32_NOPAD;
use directories::ProjectDirs;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, PKCS_ED25519,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use x509_parser::parse_x509_certificate;

const NODE_ID_PREFIX: &str = "pearl1";
const ED25519_OID: &str = "1.3.101.112";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeId([u8; 32]);

impl NodeId {
    pub fn from_public_key(public_key: &[u8]) -> Result<Self> {
        let bytes: [u8; 32] = public_key
            .try_into()
            .context("Ed25519 public key must contain 32 bytes")?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let encoded = BASE32_NOPAD.encode(&self.0).to_ascii_lowercase();
        write!(f, "{NODE_ID_PREFIX}{encoded}")
    }
}

impl FromStr for NodeId {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let encoded = value
            .strip_prefix(NODE_ID_PREFIX)
            .context("NodeID must start with pearl1")?;
        if encoded.len() != 52 {
            bail!("NodeID must contain 52 base32 characters");
        }
        let decoded = BASE32_NOPAD
            .decode(encoded.to_ascii_uppercase().as_bytes())
            .context("NodeID contains invalid base32 characters")?;
        Self::from_public_key(&decoded)
    }
}

impl Serialize for NodeId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for NodeId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone)]
pub struct Identity {
    node_id: NodeId,
    certificate: CertificateDer<'static>,
    private_key_der: Vec<u8>,
}

impl Identity {
    pub fn load_or_create(path: Option<&Path>) -> Result<Self> {
        let path = match path {
            Some(path) => path.to_path_buf(),
            None => default_identity_path()?,
        };

        let private_key_der = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => create_key_file(&path)?,
            Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
        };
        Self::from_private_key_der(private_key_der)
            .with_context(|| format!("load identity from {}", path.display()))
    }

    pub fn generate() -> Result<Self> {
        let key_pair = KeyPair::generate_for(&PKCS_ED25519).context("generate Ed25519 key")?;
        Self::from_key_pair(key_pair)
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn certificate(&self) -> CertificateDer<'static> {
        self.certificate.clone()
    }

    pub fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(self.private_key_der.clone()).into()
    }

    fn from_private_key_der(private_key_der: Vec<u8>) -> Result<Self> {
        let key = PrivatePkcs8KeyDer::from(private_key_der.clone());
        let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(&key, &PKCS_ED25519)
            .context("parse Ed25519 PKCS#8 key")?;
        Self::from_key_pair(key_pair)
    }

    fn from_key_pair(key_pair: KeyPair) -> Result<Self> {
        let node_id = NodeId::from_public_key(key_pair.public_key_raw())?;
        let mut params = CertificateParams::new(vec!["pearl.local".to_owned()])?;
        let mut distinguished_name = DistinguishedName::new();
        distinguished_name.push(DnType::CommonName, node_id.to_string());
        params.distinguished_name = distinguished_name;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let certificate = params.self_signed(&key_pair)?.der().clone();
        let private_key_der = key_pair.serialize_der();
        Ok(Self {
            node_id,
            certificate,
            private_key_der,
        })
    }
}

pub fn node_id_from_certificate(certificate: &[u8]) -> Result<NodeId> {
    let (_, certificate) = parse_x509_certificate(certificate)
        .map_err(|error| anyhow::anyhow!("parse X.509 certificate: {error}"))?;
    let public_key = certificate.public_key();
    if public_key.algorithm.algorithm.to_id_string() != ED25519_OID {
        bail!("certificate public key algorithm must be Ed25519");
    }
    NodeId::from_public_key(public_key.subject_public_key.data.as_ref())
}

fn default_identity_path() -> Result<PathBuf> {
    let project = ProjectDirs::from("dev", "pearl", "Pearl")
        .context("platform does not provide a configuration directory")?;
    Ok(project.config_dir().join("identity.der"))
}

fn create_key_file(path: &Path) -> Result<Vec<u8>> {
    let identity = Identity::generate()?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            file.write_all(&identity.private_key_der)
                .with_context(|| format!("write {}", path.display()))?;
            file.sync_all()
                .with_context(|| format!("sync {}", path.display()))?;
            Ok(identity.private_key_der)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            fs::read(path).with_context(|| format!("read concurrently created {}", path.display()))
        }
        Err(error) => Err(error).with_context(|| format!("create {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_id_round_trips() {
        let node_id = NodeId([7; 32]);
        assert_eq!(node_id.to_string().parse::<NodeId>().unwrap(), node_id);
        assert_eq!(node_id.to_string().len(), 58);
    }

    #[test]
    fn certificate_contains_the_identity_public_key() {
        let identity = Identity::generate().unwrap();
        assert_eq!(
            node_id_from_certificate(identity.certificate.as_ref()).unwrap(),
            identity.node_id()
        );
    }

    #[test]
    fn identity_persists_across_loads() {
        let directory =
            std::env::temp_dir().join(format!("pearl-identity-{}", rand::random::<u64>()));
        let path = directory.join("identity.der");
        let first = Identity::load_or_create(Some(&path)).unwrap();
        let second = Identity::load_or_create(Some(&path)).unwrap();
        assert_eq!(first.node_id(), second.node_id());
        fs::remove_dir_all(directory).unwrap();
    }
}
