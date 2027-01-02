//! Signed client input for the locked 1.21.1 release. The pins were measured
//! with java/tools/VerifyJarSigners.java over every entry, including the full
//! Class list. Only this artifact has a known single, untimestamped signer.
//! This is an input identity check, not a trust store or a general JAR verifier.
use super::{
    batch_catalog::{Header, MethodHeader},
    client_process::java,
    original_replay::ReplaySession,
    symbolic::JavaType,
};
use crate::{files, lock::LockedFile};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    io::{Cursor, Read},
};

pub(super) const GAME: &str = "client-game";
const ARCHIVE: &str = "499f6897d1837516680f3114072d8106e11c9adcd933fe5cf051b551089b0c99";
const SIGNATURE: &str = "7d56079bfed63a120a15cbc9ae2fc2cca1b0b6807055df291e33c2e3bec0636a";
const CLASSES: &str = "046b8bb03f33955c4fb71f65e9cfce359bbf3cc53233cc9dd78b05ac39c9b36a";
// Offsets in the exact MOJANGCS.RSA entry, ordered by CodeSigner.getSignerCertPath().
const CHAIN: [(usize, usize, &str); 4] = [
    (
        1872,
        1355,
        "a1d45e044fd3d6e07b3797cf77b0dead4a47ce8c96495f0acf8caeb26d4b8a3f",
    ),
    (
        3227,
        1550,
        "0cfc19db681b014bfe3f23cb3a78b67208b4e3d8d7b6a7b1807f7cd6ecb2a54e",
    ),
    (
        636,
        1236,
        "8420dfbe376f414bf4c0a81e6936d24ccc03f304835b86c7a39142fca723a689",
    ),
    (
        60,
        576,
        "a4b6b3996fc2f306b3fd8681bd63413d8c5009cc4fa329c2ccf0e2fa1b140305",
    ),
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Signer([Vec<u8>; 4]);

impl Signer {
    pub(super) fn read(file: &LockedFile) -> Result<Self> {
        ensure!(
            file.id == GAME
                && file.role == GAME
                && file.digest.sha256 == ARCHIVE
                && file.digest.size == 26836906,
            "Unsupported signed client archive"
        );
        let raw = std::fs::read(&file.path)?;
        ensure!(
            files::digest_bytes(&raw) == file.digest,
            "Client archive changed"
        );
        let mut zip = zip::ZipArchive::new(Cursor::new(raw))?;
        let mut block = Vec::new();
        zip.by_name("META-INF/MOJANGCS.RSA")?
            .take(5454)
            .read_to_end(&mut block)?;
        Self::extract(&block)
    }

    fn extract(block: &[u8]) -> Result<Self> {
        ensure!(
            block.len() == 5453 && files::digest_bytes(block).sha256 == SIGNATURE,
            "Different client signature block"
        );
        let result = Self(CHAIN.map(|(off, size, _)| block[off..off + size].to_vec()));
        result.verify()?;
        Ok(result)
    }

    fn verify(&self) -> Result<()> {
        for (der, (_, size, hash)) in self.0.iter().zip(CHAIN) {
            ensure!(
                der.len() == size && files::digest_bytes(der).sha256 == hash,
                "Changed client signer certificate"
            );
        }
        Ok(())
    }

    pub(super) fn emit(&self, text: &mut String) -> Result<()> {
        self.verify()?;
        text.push_str("ALIGN 8\ncd_client_chain LABEL QWORD\n QWORD 4\n");
        for (i, cert) in self.0.iter().enumerate() {
            writeln!(text, " QWORD {}, OFFSET cd_certificate_{i}", cert.len())?;
        }
        for (i, cert) in self.0.iter().enumerate() {
            writeln!(text, "cd_certificate_{i} LABEL BYTE")?;
            for row in cert.chunks(16) {
                write!(text, " BYTE {}", row[0])?;
                for byte in &row[1..] {
                    write!(text, ",{byte}")?;
                }
                text.push('\n');
            }
        }
        Ok(())
    }
}

// Bind the signer to exactly the signed entries, not to a package prefix
// or to classes added by another loader. Rebuilt for cold and cached loads.
#[derive(Default)]
pub(super) struct Entries(BTreeMap<String, [u8; 32]>);

impl Entries {
    pub(super) fn capture(&mut self, h: &Header) -> Result<()> {
        let origin = &h.origin;
        if origin.source_id != GAME {
            return Ok(());
        }
        ensure!(
            origin.generated.is_none()
                && origin.loader == "vanilla-application"
                && origin.jar_entry == format!("{}.class", h.name)
                && origin.binary_name == h.name.replace('/', ".")
                && origin.sha256.len() == 64
                && origin.sha256.is_ascii(),
            "Invalid signed class identity"
        );
        let mut digest = [0; 32];
        for (out, pair) in digest
            .iter_mut()
            .zip(origin.sha256.as_bytes().chunks_exact(2))
        {
            *out = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
        }
        ensure!(
            self.0.insert(origin.jar_entry.clone(), digest).is_none(),
            "Duplicate signed client entry"
        );
        Ok(())
    }

    pub(super) fn verify(self) -> Result<()> {
        ensure!(self.0.len() == 8269, "Incomplete signed client class list");
        let mut hash = Sha256::new();
        for (name, digest) in self.0 {
            hash.update(u32::try_from(name.len())?.to_le_bytes());
            hash.update(name.as_bytes());
            hash.update(digest);
        }
        ensure!(
            format!("{:x}", hash.finalize()) == CLASSES,
            "Different signed client entries"
        );
        Ok(())
    }
}

pub(super) const X509: &str = "sun/security/x509/X509CertImpl";
pub(super) const PATH: &str = "sun/security/provider/certpath/X509CertPath";
pub(super) const SIGNER: &str = "java/security/CodeSigner";
pub(super) const CALLBACKS: std::ops::Range<usize> = 45..49;

// CertificateExtensions.parseExtension uses the public (Boolean, Object)
// constructor. X500Name.asX500Principal uses getDeclaredConstructor for
// the package-private (X500Name) overload. Keep the JDK's own access checks.
pub(super) const EXTENSION_CTOR: &str = "(Ljava/lang/Boolean;Ljava/lang/Object;)V";
pub(super) const PRINCIPAL: &str = "javax/security/auth/x500/X500Principal";
pub(super) const PRINCIPAL_CTOR: &str = "(Lsun/security/x509/X500Name;)V";

pub(super) fn certificate_constructor(h: &Header, m: &MethodHeader) -> bool {
    if h.origin.source_id != "jdk:java.base"
        || h.origin.loader != "bootstrap"
        || h.origin.generated.is_some()
        || h.access & 0x601 != 1
        || h.diagnostic.is_some()
        || m.name != "<init>"
        || m.code_sha256.is_none()
    {
        return false;
    }
    if h.name == PRINCIPAL {
        return h.origin.binary_name == PRINCIPAL.replace('/', ".")
            && h.superclass == "java/lang/Object"
            && h.access == 0x31
            && m.descriptor == PRINCIPAL_CTOR
            && m.access == 0;
    }
    h.name.starts_with("sun/security/x509/")
        && h.name.ends_with("Extension")
        && m.descriptor == EXTENSION_CTOR
        && m.access & 0x50f == 1
}

pub(super) fn kernel(session: &ReplaySession<'_>, ids: &[usize]) -> Result<String> {
    let c = session.catalog();
    let array = |desc: &str| {
        session
            .universe()
            .array_id(c, "bootstrap", &JavaType::field(desc)?)
    };
    render(
        [java(c, X509)?, java(c, PATH)?, java(c, SIGNER)?],
        [
            array("[B")?,
            array("[Ljava/security/cert/Certificate;")?,
            array("[Ljava/security/CodeSigner;")?,
        ],
        ids.get(CALLBACKS)
            .context("Missing client signer callbacks")?,
    )
}

pub(super) fn render(classes: [usize; 3], arrays: [usize; 3], methods: &[usize]) -> Result<String> {
    ensure!(methods.len() == 4, "Expected four client signer callbacks");
    let mut body = include_str!("../../native/kernels/client_signers.asm.inc").to_owned();
    let names = [
        "X509",
        "PATH",
        "SIGNER",
        "BYTES",
        "CERT_ARRAY",
        "SIGNER_ARRAY",
        "NEW_X509",
        "NEW_PATH",
        "NEW_SIGNER",
        "LIST",
    ];
    for (name, id) in names.into_iter().zip(
        classes
            .into_iter()
            .chain(arrays)
            .chain(methods.iter().copied()),
    ) {
        body = body.replace(&format!("@CS_{name}@"), &id.to_string());
    }
    ensure!(!body.contains("@CS_"), "Incomplete client signer kernel");
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytecode::ClassOrigin;

    fn header() -> Result<Header> {
        let origin = ClassOrigin {
            loader: "vanilla-application".into(),
            binary_name: "sample.Timer".into(),
            source_id: GAME.into(),
            jar_entry: "sample/Timer.class".into(),
            java_class_major: 65,
            sha256: "ab".repeat(32),
            generated: None,
        };
        Ok(serde_json::from_value(serde_json::json!({
            "schema":1, "class_id":0, "origin":origin, "name":"sample/Timer", "access":33,
            "superclass":"java/lang/Object", "interfaces":[], "fields":[], "methods":[],
            "diagnostic":null
        }))?)
    }

    #[test]
    fn signed_entries_reject_loader_name_or_identity_changes() -> Result<()> {
        let mut entries = Entries::default();
        let mut h = header()?;
        entries.capture(&h)?;
        assert!(entries.capture(&h).is_err());
        assert!(entries.verify().is_err());
        h.origin.loader = "bootstrap".into();
        assert!(Entries::default().capture(&h).is_err());
        h.origin.loader = "vanilla-application".into();
        h.origin.jar_entry = "other.class".into();
        assert!(Entries::default().capture(&h).is_err());
        h.origin.jar_entry = "sample/Timer.class".into();
        h.origin.sha256 = "zz".repeat(32);
        assert!(Entries::default().capture(&h).is_err());
        Ok(())
    }

    #[test]
    fn certificates_are_bound_to_the_measured_signature_and_order() {
        assert!(Signer::extract(&[0; 5453]).is_err());
        assert!(Signer::extract(&[]).is_err());
        let signer = Signer(CHAIN.map(|(_, size, _)| vec![0; size]));
        let mut text = String::new();
        assert!(signer.emit(&mut text).is_err());
        assert!(text.is_empty());
    }

    #[test]
    fn only_the_original_x500_name_overload_is_a_principal_root() -> Result<()> {
        let mut h = header()?;
        h.origin.loader = "bootstrap".into();
        h.origin.source_id = "jdk:java.base".into();
        h.name = PRINCIPAL.into();
        h.origin.binary_name = PRINCIPAL.replace('/', ".");
        h.access = 0x31;
        let mut m = MethodHeader {
            id: 29,
            access: 0,
            name: "<init>".into(),
            descriptor: PRINCIPAL_CTOR.into(),
            code_sha256: Some("cd".repeat(32)),
        };
        assert!(certificate_constructor(&h, &m));
        m.descriptor = "(Ljava/lang/String;)V".into();
        assert!(!certificate_constructor(&h, &m));
        m.descriptor = PRINCIPAL_CTOR.into();
        m.access = 1;
        assert!(!certificate_constructor(&h, &m));
        m.access = 0;
        h.origin.loader = "vanilla-application".into();
        assert!(!certificate_constructor(&h, &m));
        h.origin.loader = "bootstrap".into();
        h.origin.binary_name = "other.Name".into();
        assert!(!certificate_constructor(&h, &m));
        Ok(())
    }

    #[test]
    fn only_public_jdk_extension_constructors_match() -> Result<()> {
        let mut h = header()?;
        h.origin.loader = "bootstrap".into();
        h.origin.source_id = "jdk:java.base".into();
        h.name = "sun/security/x509/BasicConstraintsExtension".into();
        let mut m = MethodHeader {
            id: 17,
            access: 1,
            name: "<init>".into(),
            descriptor: "(Ljava/lang/Boolean;Ljava/lang/Object;)V".into(),
            code_sha256: Some("ab".repeat(32)),
        };
        assert!(certificate_constructor(&h, &m));
        m.access = 2;
        assert!(!certificate_constructor(&h, &m));
        m.access = 1;
        h.origin.source_id = GAME.into();
        assert!(!certificate_constructor(&h, &m));
        h.origin.source_id = "jdk:java.base".into();
        m.code_sha256 = None;
        assert!(!certificate_constructor(&h, &m));
        Ok(())
    }
}
