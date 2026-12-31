//! Keep constructors referenced by the locked Log4j plugin cache. Runtime
//! discovery, plugin ordering, enablement and instantiation stay in Log4j.
use crate::bytecode::ClassOrigin;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};

pub(super) const SOURCE: &str =
    "libraries/org/apache/logging/log4j/log4j-core/2.22.1/log4j-core-2.22.1.jar";
pub(super) const RESOURCE: &str =
    "META-INF/org/apache/logging/log4j/core/config/plugins/Log4j2Plugins.dat";

#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Lookups {
    pub digest: Option<String>,
    pub keys: BTreeMap<String, String>,
    pub constructors: BTreeMap<usize, usize>,
}

// Big-endian counts, DataInputStream UTF strings, two booleans. All
// fields in the locked registry are nonempty, printable ASCII. Decline
// foreign encodings instead of replacing characters in class identities.
fn count(input: &mut &[u8]) -> Result<usize> {
    let mut word = [0; 4];
    input.read_exact(&mut word)?;
    let value = u32::from_be_bytes(word) as usize;
    ensure!(value <= input.len(), "Invalid Log4j registry count");
    Ok(value)
}
fn field<'a>(input: &mut &'a [u8]) -> Result<&'a str> {
    let mut len = [0; 2];
    input.read_exact(&mut len)?;
    let (text, rest) = input
        .split_at_checked(u16::from_be_bytes(len) as usize)
        .context("Truncated Log4j field")?;
    *input = rest;
    ensure!(
        !text.is_empty() && text.iter().all(|&b| matches!(b, 0x20..=0x7e)),
        "Invalid Log4j field"
    );
    Ok(std::str::from_utf8(text)?)
}
impl Lookups {
    pub fn read(reader: impl Read) -> Result<Self> {
        const MAX: usize = 1 << 20;
        let mut bytes = Vec::new();
        reader.take(MAX as u64 + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= MAX, "Excessive Log4j registry");
        let mut input = bytes.as_slice();
        let mut groups = BTreeSet::new();
        let mut keys = BTreeMap::new();
        for _ in 0..count(&mut input)? {
            let category = field(&mut input)?;
            ensure!(groups.insert(category), "Repeated Log4j plugin category");
            for _ in 0..count(&mut input)? {
                let key = field(&mut input)?;
                let name = field(&mut input)?;
                let _element = field(&mut input)?;
                let mut flags = [0; 2];
                input.read_exact(&mut flags)?;
                ensure!(flags.iter().all(|&b| b <= 1), "Invalid Log4j flags");
                if category == "lookup" {
                    ensure!(
                        super::client_services::binary(name)
                            && keys
                                .insert(key.to_owned(), name.replace('.', "/"))
                                .is_none(),
                        "Invalid or repeated Log4j lookup"
                    );
                }
            }
        }
        ensure!(
            input.is_empty() && !keys.is_empty(),
            "Incomplete Log4j plugin registry"
        );
        Ok(Self {
            digest: Some(crate::files::digest_bytes(&bytes).sha256),
            keys,
            constructors: BTreeMap::new(),
        })
    }

    pub fn declared(&self, name: &str, origin: &ClassOrigin) -> bool {
        origin.source_id == SOURCE
            && origin.generated.is_none()
            && origin.loader == super::client_services::LOADERS[2]
            && origin.binary_name == name.replace('/', ".")
            && origin.jar_entry == format!("{name}.class")
            && self.keys.values().any(|entry| entry == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn registry(groups: &[(&str, &[(&str, &str)])]) -> Vec<u8> {
        let mut out = (groups.len() as u32).to_be_bytes().to_vec();
        let text = |out: &mut Vec<u8>, s: &str| {
            out.extend((s.len() as u16).to_be_bytes());
            out.extend(s.as_bytes());
        };
        for &(cat, items) in groups {
            text(&mut out, cat);
            out.extend((items.len() as u32).to_be_bytes());
            for &(key, class) in items {
                text(&mut out, key);
                text(&mut out, class);
                text(&mut out, key);
                out.extend([0, 1]);
            }
        }
        out
    }

    #[test]
    fn lookup_keys_do_not_register_other_categories() -> Result<()> {
        let bytes = registry(&[
            ("core", &[("a", "pkg.NotLookup")]),
            ("lookup", &[("a", "pkg.Bundle"), ("alias", "pkg.Bundle")]),
        ]);
        let parsed = Lookups::read(bytes.as_slice())?;
        assert_eq!(parsed.keys.len(), 2);
        assert_eq!(parsed.keys["a"], "pkg/Bundle");
        assert_eq!(parsed.keys["alias"], "pkg/Bundle");
        assert!(parsed.constructors.is_empty());
        for end in 0..bytes.len() {
            assert!(Lookups::read(&bytes[..end]).is_err());
        }
        Ok(())
    }

    #[test]
    fn class_must_come_from_the_declaring_jar_and_the_application_loader() -> Result<()> {
        let bytes = registry(&[("lookup", &[("a", "pkg.Bundle")])]);
        let parsed = Lookups::read(bytes.as_slice())?;
        let mut origin = ClassOrigin {
            loader: super::super::client_services::LOADERS[2].into(),
            binary_name: "pkg.Bundle".into(),
            source_id: SOURCE.into(),
            jar_entry: "pkg/Bundle.class".into(),
            java_class_major: 52,
            sha256: "ab".repeat(32),
            generated: None,
        };
        assert!(parsed.declared("pkg/Bundle", &origin));
        assert!(!parsed.declared("pkg/Other", &origin));
        origin.source_id = "other.jar".into();
        assert!(!parsed.declared("pkg/Bundle", &origin));
        origin.source_id = SOURCE.into();
        origin.loader = "mod-loader".into();
        assert!(!parsed.declared("pkg/Bundle", &origin));
        origin.loader = super::super::client_services::LOADERS[2].into();
        origin.jar_entry = "pkg/Other.class".into();
        assert!(!parsed.declared("pkg/Bundle", &origin));
        Ok(())
    }

    #[test]
    fn registry_rejects_duplicate_keys_bad_flags_and_invalid_names() {
        let valid = registry(&[("lookup", &[("a", "pkg.A")])]);
        let mut flags = valid.clone();
        *flags.last_mut().unwrap() = 2;
        for bytes in [
            flags,
            [valid, vec![0]].concat(),
            registry(&[("lookup", &[("k", "pkg.A"), ("k", "pkg.B")])]),
            registry(&[("lookup", &[("k", "pkg/A")])]),
            registry(&[("lookup", &[("k", "pkg.A")]), ("lookup", &[("n", "pkg.B")])]),
            vec![255; 4],
        ] {
            assert!(Lookups::read(bytes.as_slice()).is_err());
        }
    }
}
