//! Reflective entry points selected from the locked client class path.
//! The JDK still reads the service files and performs discovery and access
//! checks at run time. This scan only retains code that has no ordinary edge.
use super::{
    batch_catalog::{Header, MethodHeader},
    client_log4j,
};
use crate::lock::InputLock;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
};
use zip::ZipArchive;

const PREFIX: &str = "META-INF/services/";
pub(super) const CLASS_LOADER: &str = "java/lang/ClassLoader";
pub(super) const LOAD_DESC: &str = "(Ljava/lang/String;)Ljava/lang/Class;";
pub(super) const LOADERS: [&str; 3] = ["bootstrap", "platform", "vanilla-application"];

pub(super) fn slot(loader: &str) -> Option<u32> {
    LOADERS.iter().position(|&s| s == loader).map(|i| i as u32)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Providers {
    // Preserve class path order, including names missing from this input.
    pub services: BTreeMap<String, Vec<String>>,
    pub classes: BTreeMap<usize, String>,
    pub methods: BTreeSet<usize>,
    pub unavailable: BTreeSet<String>,
    // Candidate IDs only. A literal import is required to make a non-service
    // constructor a graph root. This list does not register any new services.
    pub literal_constructors: BTreeMap<usize, usize>,
    pub log4j: client_log4j::Registry,
    pub log4j_extensions: BTreeMap<String, client_log4j::Registry>,
}

pub(super) fn binary(name: &str) -> bool {
    !name.is_empty()
        && name.split('.').all(|p| {
            !p.is_empty()
                && !p
                    .chars()
                    .any(|c| c.is_whitespace() || matches!(c, '/' | '[' | ';' | '\0' | '\\'))
        })
}
fn declarations(out: &mut Providers, service: &str, contents: &str) {
    if !binary(service) {
        return;
    }
    for raw in contents.lines() {
        let name = raw
            .split('#')
            .next()
            .unwrap_or("")
            .trim_matches(|c: char| c <= ' ');
        if !binary(name) {
            continue;
        }
        let names = out.services.entry(service.replace('.', "/")).or_default();
        let class = name.replace('.', "/");
        if !names.contains(&class) {
            names.push(class);
        }
    }
}

#[derive(Default)]
pub(super) struct Scan {
    pub(super) domains: super::client_domains::Plan,
    result: Providers,
    visible: BTreeSet<String>,
    candidates: BTreeMap<String, Candidate>,
    pending_plugins: BTreeMap<String, String>,
    pending_core: BTreeMap<String, Vec<u8>>,
}

struct Candidate {
    id: usize,
    sha: String,
    parents: Vec<String>,
    ctor: usize,
    init: Option<usize>,
    lookup: bool,
}

pub(super) fn constructor(access: u16, methods: &[MethodHeader]) -> Option<usize> {
    if access & 0x601 != 1 {
        return None;
    }
    methods
        .iter()
        .find(|m| {
            m.name == "<init>"
                && m.descriptor == "()V"
                && m.access & 0x50f == 1
                && m.code_sha256.is_some()
        })
        .map(|m| m.id)
}

impl Scan {
    fn plugin_cache<R: std::io::Read + std::io::Seek>(
        &mut self,
        source: &str,
        archive: &mut ZipArchive<R>,
        index: usize,
    ) -> Result<()> {
        let primary = source == client_log4j::SOURCE;
        let registry = if primary {
            ensure!(
                self.result.log4j.digest.is_none(),
                "Duplicate Log4j registry"
            );
            let mut r = client_log4j::Registry::read(archive.by_index(index)?)?;
            r.annotation_providers(archive)?;
            self.pending_plugins = r.plugin_sources(archive)?;
            r
        } else {
            ensure!(
                !self.result.log4j_extensions.contains_key(source),
                "Duplicate Log4j registry in {source}"
            );
            client_log4j::Registry::read_from(source, archive.by_index(index)?)?
        };
        let inputs = registry.core_sources(archive)?;
        for name in inputs.keys() {
            ensure!(
                !self.pending_core.contains_key(name),
                "Ambiguous Log4j plugin class {name}"
            );
        }
        self.pending_core.extend(inputs);
        if primary {
            self.result.log4j = registry;
        } else {
            self.result
                .log4j_extensions
                .insert(source.to_owned(), registry);
        }
        Ok(())
    }

    pub fn read(input: &InputLock) -> Result<Self> {
        let mut scan = Self::default();
        for file in &input.classpath {
            let entry = input.file(file)?;
            let mut z = ZipArchive::new(File::open(&entry.path)?)?;
            let mut signed = false;
            for i in 0..z.len() {
                let member = z.by_index_raw(i)?;
                signed |= super::client_domains::signature_entry(&member.name()?);
                if entry.role == "library" && member.name()? == client_log4j::RESOURCE {
                    drop(member);
                    scan.plugin_cache(&entry.id, &mut z, i)?;
                    continue;
                }
                let Some(service) = member
                    .name()?
                    .strip_prefix(PREFIX)
                    .filter(|s| binary(s))
                    .map(str::to_owned)
                else {
                    continue;
                };
                drop(member);
                let mut contents = String::new();
                z.by_index(i)?
                    .read_to_string(&mut contents)
                    .with_context(|| format!("Invalid service declaration in {file}"))?;
                declarations(&mut scan.result, &service, &contents);
            }
            scan.domains.archive(entry, signed)?;
        }
        scan.result.unavailable = scan.result.services.values().flatten().cloned().collect();
        Ok(scan)
    }
    pub fn capture(&mut self, h: &Header) -> Result<()> {
        self.visible.insert(h.name.clone());
        if h.origin.loader != LOADERS[2] {
            return Ok(());
        }
        if let Some(data) = self.pending_core.get(&h.name) {
            let registry = if h.origin.source_id == client_log4j::SOURCE {
                &mut self.result.log4j
            } else {
                self.result
                    .log4j_extensions
                    .get_mut(&h.origin.source_id)
                    .with_context(|| format!("Unexpected Log4j class source for {}", h.name))?
            };
            registry.capture_core(h, data)?;
            self.pending_core.remove(&h.name);
        }
        if let Some(digest) = self.pending_plugins.get(&h.name) {
            self.result.log4j.capture_plugin(h, digest)?;
            self.pending_plugins.remove(&h.name);
        }
        if h.diagnostic.is_some() {
            return Ok(());
        }
        let Some(ctor) = constructor(h.access, &h.methods) else {
            return Ok(());
        };
        let c = Candidate {
            id: h.class_id,
            sha: h.origin.sha256.clone(),
            parents: std::iter::once(&h.superclass)
                .chain(&h.interfaces)
                .filter(|n| !n.is_empty())
                .cloned()
                .collect(),
            ctor,
            lookup: self.result.log4j.declared(&h.name, &h.origin),
            init: h
                .methods
                .iter()
                .find(|m| {
                    m.name == "<clinit>"
                        && m.descriptor == "()V"
                        && m.access & 0x508 == 8
                        && m.code_sha256.is_some()
                })
                .map(|m| m.id),
        };
        ensure!(
            self.candidates.insert(h.name.clone(), c).is_none(),
            "Duplicate application constructor candidate"
        );
        Ok(())
    }
    pub fn finish(mut self) -> Result<Providers> {
        if let Some(missing) = self
            .pending_plugins
            .keys()
            .chain(self.pending_core.keys())
            .next()
        {
            anyhow::bail!("Missing registered Log4j plugin {missing}");
        }
        for (name, c) in self.candidates {
            if c.parents.iter().any(|p| !self.visible.contains(p)) {
                continue;
            }
            if c.lookup {
                self.result.log4j.constructors.insert(c.id, c.ctor);
            }
            if self.result.unavailable.remove(&name) {
                self.result.classes.insert(c.id, c.sha);
                self.result.methods.insert(c.ctor);
                self.result.methods.extend(c.init);
            } else {
                self.result.literal_constructors.insert(c.id, c.ctor);
            }
        }
        Ok(self.result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn loader_slots_match_the_prelinked_mirror_table() {
        assert_eq!(slot("bootstrap"), Some(0));
        assert_eq!(slot("platform"), Some(1));
        assert_eq!(slot("vanilla-application"), Some(2));
        assert_eq!(slot("mod-loader"), None);
    }
    #[test]
    fn declaration_order_and_comments_follow_the_class_path() {
        let mut p = Providers::default();
        declarations(
            &mut p,
            "api.Foo",
            " # comment\r\n acme.Z$One # old\r\nacme.Z$One\nacme.Two\n",
        );
        declarations(&mut p, "api.Foo", "acme.Two\nacme.Three\n");
        declarations(&mut p, "api/sub/Foo", "acme.Bad");
        assert_eq!(p.services.len(), 1);
        assert_eq!(
            p.services["api/Foo"],
            ["acme/Z$One", "acme/Two", "acme/Three"]
        );
    }
    #[test]
    fn spi_roots_require_public_concrete_ordinary_classes() {
        let mut m = MethodHeader {
            id: 71,
            name: "<init>".into(),
            descriptor: "()V".into(),
            access: 1,
            code_sha256: Some("code".into()),
        };
        assert_eq!(constructor(0x21, std::slice::from_ref(&m)), Some(71));
        for flags in [0x20, 0x421, 0x601] {
            assert_eq!(constructor(flags, std::slice::from_ref(&m)), None)
        }
        m.access = 2;
        assert_eq!(constructor(0x21, &[m]), None);
    }
    #[test]
    fn library_plugin_registries_keep_separate_owners_and_require_their_own_class_files()
    -> Result<()> {
        use std::io::{Cursor, Write};
        fn jar(name: &str, include_class: bool) -> Result<ZipArchive<Cursor<Vec<u8>>>> {
            let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file(client_log4j::RESOURCE, options)?;
            writer.write_all(&[0, 0, 0, 1, 0, 4, b'c', b'o', b'r', b'e', 0, 0, 0, 1])?;
            for value in ["same", name, "appender"] {
                writer.write_all(&(value.len() as u16).to_be_bytes())?;
                writer.write_all(value.as_bytes())?;
            }
            writer.write_all(&[0, 1])?;
            if include_class {
                writer.start_file(format!("{}.class", name.replace('.', "/")), options)?;
                writer.write_all(b"pending class")?;
            }
            Ok(ZipArchive::new(writer.finish()?)?)
        }
        let mut scan = Scan::default();
        scan.plugin_cache("libraries/a.jar", &mut jar("pkg.First", true)?, 0)?;
        assert!(
            scan.plugin_cache("libraries/a.jar", &mut jar("pkg.Second", true)?, 0)
                .is_err()
        );
        assert!(
            scan.plugin_cache("libraries/b.jar", &mut jar("pkg.First", true)?, 0)
                .is_err()
        );
        assert!(
            scan.plugin_cache("libraries/b.jar", &mut jar("pkg.Second", false)?, 0)
                .is_err()
        );
        scan.plugin_cache("libraries/b.jar", &mut jar("pkg.Second", true)?, 0)?;
        let extra = &scan.result.log4j_extensions;
        assert_eq!(extra["libraries/a.jar"].core["same"], "pkg/First");
        assert_eq!(extra["libraries/b.jar"].core["same"], "pkg/Second");
        assert_eq!(scan.pending_core.len(), 2);
        assert!(scan.result.log4j.digest.is_none());
        assert!(scan.finish().is_err());
        Ok(())
    }

    #[test]
    fn missing_plugin_prevents_cache_replay() {
        let mut scan = Scan::default();
        scan.pending_plugins
            .insert("pkg/Time".into(), "digest".into());
        assert!(scan.finish().is_err());
        let mut scan = Scan::default();
        scan.pending_core.insert("pkg/Plugin".into(), vec![]);
        assert!(scan.finish().is_err());
    }

    #[test]
    fn absent_supertypes_do_not_become_linked_providers() {
        let mut scan = Scan::default();
        for (idx, n) in ["A", "B", "C", "D"].into_iter().enumerate() {
            if idx < 2 {
                scan.result.unavailable.insert(n.into());
            }
            scan.candidates.insert(
                n.into(),
                Candidate {
                    id: idx,
                    sha: String::new(),
                    parents: vec![format!("S{idx}")],
                    ctor: 2 * idx,
                    lookup: idx >= 2,
                    init: Some(2 * idx + 1),
                },
            );
        }
        scan.visible.extend(["S1".into(), "S3".into()]);
        let p = scan.finish().unwrap();
        assert_eq!(p.literal_constructors, BTreeMap::from([(3, 6)]));
        assert_eq!(p.log4j.constructors, BTreeMap::from([(3, 6)]));
        assert_eq!(p.classes.keys().copied().collect::<Vec<_>>(), [1]);
        assert_eq!(p.methods, BTreeSet::from([2, 3]));
        assert_eq!(p.unavailable, BTreeSet::from(["A".into()]));
    }
}
