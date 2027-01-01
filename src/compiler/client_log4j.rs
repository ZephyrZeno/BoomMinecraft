//! Keep constructors and factories referenced by the locked Log4j plugin cache. Runtime
//! discovery, plugin ordering, enablement and instantiation stay in Log4j.
use super::{
    batch_catalog::Header,
    symbolic::{JavaType, MethodType},
};
use crate::bytecode::ClassOrigin;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};

const PLUGINS: &str = "org/apache/logging/log4j/core/config/plugins/";
const BUILDER_FACTORY: &str = "Lorg/apache/logging/log4j/core/config/plugins/PluginBuilderFactory;";
const PLUGIN_FACTORY: &str = "Lorg/apache/logging/log4j/core/config/plugins/PluginFactory;";
const STRATEGY: &str = "org/apache/logging/log4j/core/config/plugins/PluginVisitorStrategy";
const VISITORS: &str = "org/apache/logging/log4j/core/config/plugins/visitors/";
const CONSTRAINT: &str = "org/apache/logging/log4j/core/config/plugins/validation/Constraint";
const CONSTRAINTS: &str = "org/apache/logging/log4j/core/config/plugins/validation/constraints/";
const VALIDATORS: &str = "org/apache/logging/log4j/core/config/plugins/validation/validators/";
const VALIDATOR: &str =
    "org/apache/logging/log4j/core/config/plugins/validation/ConstraintValidator";
const VISITOR_BASE: &str =
    "org/apache/logging/log4j/core/config/plugins/visitors/AbstractPluginVisitor";
const CONFIGURATION_FACTORY: &str = "org/apache/logging/log4j/core/config/ConfigurationFactory";
const TYPE_CONVERTER: &str = "org/apache/logging/log4j/core/config/plugins/convert/TypeConverter";
const PATTERN_CONVERTER: &str = "org/apache/logging/log4j/core/pattern/PatternConverter";

pub(super) const SOURCE: &str =
    "libraries/org/apache/logging/log4j/log4j-core/2.22.1/log4j-core-2.22.1.jar";
pub(super) const RESOURCE: &str =
    "META-INF/org/apache/logging/log4j/core/config/plugins/Log4j2Plugins.dat";

#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Registry {
    pub source_id: String,
    pub digest: Option<String>,
    pub keys: BTreeMap<String, String>,
    pub constructors: BTreeMap<usize, usize>,
    pub converters: BTreeMap<String, String>,
    pub factories: BTreeMap<usize, BTreeSet<usize>>,
    pub configuration_factories: BTreeMap<String, String>,
    pub type_converters: BTreeMap<String, String>,
    pub file_converters: BTreeMap<String, String>,
    pub configuration_methods: BTreeMap<usize, BTreeSet<usize>>,
    pub strategies: BTreeMap<String, String>,
    pub visitor_methods: BTreeMap<usize, BTreeSet<usize>>,
    pub core: BTreeMap<String, String>,
    pub plugin_methods: BTreeMap<usize, BTreeSet<usize>>,
    pub constraints: BTreeMap<String, String>,
    pub validator_methods: BTreeMap<usize, BTreeSet<usize>>,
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
impl Registry {
    pub fn read(reader: impl Read) -> Result<Self> {
        Self::read_from(SOURCE, reader)
    }

    // Additional locked libraries can declare Core factories without supplying
    // Log4j's own lookups or infrastructure. Keep each cache and origin distinct.
    pub fn read_from(source: &str, reader: impl Read) -> Result<Self> {
        ensure!(
            source.starts_with("libraries/") && source.ends_with(".jar"),
            "Invalid Log4j library identity"
        );
        const MAX: usize = 1 << 20;
        let mut bytes = Vec::new();
        reader.take(MAX as u64 + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= MAX, "Excessive Log4j registry");
        let mut input = bytes.as_slice();
        let mut groups = BTreeSet::new();
        let mut registry = Self {
            source_id: source.to_owned(),
            ..Self::default()
        };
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
                if source != SOURCE && category != "core" {
                    continue;
                }
                let entries = match category {
                    "core" => &mut registry.core,
                    "lookup" => &mut registry.keys,
                    "converter" => &mut registry.converters,
                    "configurationfactory" => &mut registry.configuration_factories,
                    "typeconverter" => &mut registry.type_converters,
                    "fileconverter" => &mut registry.file_converters,
                    _ => continue,
                };
                ensure!(
                    super::client_services::binary(name)
                        && entries
                            .insert(key.to_owned(), name.replace('.', "/"))
                            .is_none(),
                    "Invalid or repeated Log4j {category}"
                );
            }
        }
        ensure!(
            input.is_empty()
                && if source == SOURCE {
                    !registry.keys.is_empty()
                } else {
                    !registry.core.is_empty()
                },
            "Incomplete Log4j plugin registry"
        );
        registry.digest = Some(crate::files::digest_bytes(&bytes).sha256);
        Ok(registry)
    }

    // PluginVisitors and ConstraintValidators look up implementation classes
    // through annotation values. Neither lookup has an explicit constructor edge.
    pub fn annotation_providers<R: Read + std::io::Seek>(
        &mut self,
        archive: &mut zip::ZipArchive<R>,
    ) -> Result<()> {
        self.strategies = Self::annotation_targets(archive, STRATEGY, PLUGINS, VISITORS)?;
        self.constraints = Self::annotation_targets(archive, CONSTRAINT, CONSTRAINTS, VALIDATORS)?;
        Ok(())
    }

    fn annotation_targets<R: Read + std::io::Seek>(
        archive: &mut zip::ZipArchive<R>,
        marker: &str,
        annotations: &str,
        providers: &str,
    ) -> Result<BTreeMap<String, String>> {
        let mut targets = BTreeMap::new();
        let mut declared = false;
        let descriptor = format!("L{marker};");
        for i in 0..archive.len() {
            let member = archive.by_index_raw(i)?;
            let path = member.name()?;
            let Some(name) = path.strip_suffix(".class").filter(|s| {
                *s == marker
                    || s.strip_prefix(annotations)
                        .is_some_and(|leaf| !leaf.contains('/'))
            }) else {
                continue;
            };
            let name = name.to_owned();
            drop(member);
            let data = Self::class_bytes(archive.by_index(i)?, &name)?;
            let class = super::classfile::ClassFile::parse(&data)?;
            ensure!(class.name == name, "Wrong Log4j plugin declaration {name}");
            if name == marker {
                ensure!(
                    !declared
                        && matches!(class.methods.as_slice(), [m]
                    if m.name == "value" && m.descriptor == "()Ljava/lang/Class;"
                    && m.access == 0x401 && m.code.is_none()),
                    "Invalid Log4j annotation declaration {marker}"
                );
                declared = true;
            } else if let Some(value) = class.annotation_class(&descriptor)? {
                let target = Self::annotation_target(&value, providers)?;
                ensure!(
                    targets.insert(name.clone(), target).is_none(),
                    "Duplicate Log4j plugin annotation {name}"
                );
            } else {
                continue;
            }
            ensure!(
                class.access == 0x2601
                    && class.interface_names == ["java/lang/annotation/Annotation"],
                "Expected a public Log4j annotation type for {name}"
            );
        }
        ensure!(
            declared && !targets.is_empty(),
            "Incomplete Log4j declarations for {marker}"
        );
        Ok(targets)
    }

    fn annotation_target(value: &str, providers: &str) -> Result<String> {
        let JavaType::Object(name) = JavaType::field(value)? else {
            anyhow::bail!("Log4j annotation provider must be a class");
        };
        ensure!(
            name.strip_prefix(providers)
                .is_some_and(|leaf| !leaf.contains('.') && super::client_services::binary(leaf)),
            "Unexpected Log4j annotation provider {name}"
        );
        Ok(name)
    }

    fn class_bytes<R: Read>(member: zip::read::ZipFile<'_, R>, name: &str) -> Result<Vec<u8>> {
        const MAX: u64 = 1024 * 1024;
        let mut data = Vec::new();
        let size = member.size();
        ensure!((1..=MAX).contains(&size), "Invalid Log4j plugin class size");
        member.take(MAX + 1).read_to_end(&mut data)?;
        ensure!(data.len() as u64 == size, "Truncated Log4j plugin {name}");
        Ok(data)
    }

    pub fn plugin_sources<R: Read + std::io::Seek>(
        &self,
        archive: &mut zip::ZipArchive<R>,
    ) -> Result<BTreeMap<String, String>> {
        let mut sources = BTreeMap::new();
        for name in self
            .converters
            .values()
            .chain(self.configuration_factories.values())
            .chain(self.type_converters.values())
            .chain(self.file_converters.values())
            .chain(self.strategies.keys())
            .chain(self.strategies.values())
            .chain(self.constraints.keys())
            .chain(self.constraints.values())
            .map(String::as_str)
            .chain((!self.strategies.is_empty()).then_some(STRATEGY))
            .chain((!self.constraints.is_empty()).then_some(CONSTRAINT))
        {
            if sources.contains_key(name) {
                continue;
            }
            let data = Self::class_bytes(archive.by_name(&format!("{name}.class"))?, name)?;
            sources.insert(name.to_owned(), crate::files::digest_bytes(&data).sha256);
        }
        Ok(sources)
    }

    // PluginBuilder selects methods by runtime annotations, not by their names.
    // Preserve the exact ClassFile slots, including methods of aliased plugins.
    pub fn core_sources<R: Read + std::io::Seek>(
        &self,
        archive: &mut zip::ZipArchive<R>,
    ) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut sources = BTreeMap::new();
        for name in self.core.values() {
            if !sources.contains_key(name) {
                let member = archive.by_name(&format!("{name}.class"))?;
                sources.insert(name.clone(), Self::class_bytes(member, name)?);
            }
        }
        Ok(sources)
    }

    pub fn capture_core(&mut self, h: &Header, bytes: &[u8]) -> Result<()> {
        ensure!(
            self.core.values().any(|name| name == &h.name)
                && Self::from_source(&self.source_id, &h.name, &h.origin)
                && h.origin.sha256 == crate::files::digest_bytes(bytes).sha256
                && h.diagnostic.is_none()
                && !self.plugin_methods.contains_key(&h.class_id),
            "Invalid Log4j Core plugin source for {}",
            h.name
        );
        let class = super::classfile::ClassFile::parse(bytes)?;
        ensure!(
            class.name == h.name
                && class.access == h.access
                && class.methods.len() == h.methods.len(),
            "Different Log4j Core class for {}",
            h.name
        );
        let mut ids = BTreeSet::new();
        for (method, header) in class.methods.iter().zip(&h.methods) {
            let marked = |tag: &str| method.runtime_visible_annotations.iter().any(|a| a == tag);
            let builder = marked(BUILDER_FACTORY);
            let factory = marked(PLUGIN_FACTORY);
            if !builder && !factory {
                continue;
            }
            let ty = MethodType::parse(&method.descriptor)?;
            ensure!(
                builder != factory
                    && class.access & 0x601 == 1
                    && method.access & 0x50f == 9
                    && !method.name.starts_with('<')
                    && if builder {
                        ty.parameters.is_empty() && matches!(ty.result, JavaType::Object(_))
                    } else {
                        matches!(ty.result, JavaType::Object(_) | JavaType::Array { .. })
                    },
                "Invalid Log4j factory {}.{}",
                h.name,
                method.name
            );
            let code = method.code.as_ref().context("Missing Log4j factory code")?;
            ensure!(
                header.name == method.name
                    && header.descriptor == method.descriptor
                    && header.access == method.access
                    && header.code_sha256.as_ref()
                        == Some(&crate::files::digest_bytes(&code.bytes).sha256)
                    && ids.insert(header.id),
                "Different Log4j factory slot for {}.{}",
                h.name,
                method.name
            );
        }
        // Some registered types (e.g. Advertisers) have neither factory annotation.
        if !ids.is_empty() {
            self.plugin_methods.insert(h.class_id, ids);
        }
        Ok(())
    }

    // A plugin may have several aliases. Keep its declaration once and leave
    // selection, optional dependencies and activation to the original code.
    pub fn capture_plugin(&mut self, h: &Header, digest: &str) -> Result<()> {
        ensure!(
            Self::original(&h.name, &h.origin)
                && h.origin.sha256 == digest
                && h.diagnostic.is_none(),
            "Invalid Log4j plugin source for {}",
            h.name
        );
        if self.strategies.contains_key(&h.name)
            || (h.name == STRATEGY && !self.strategies.is_empty())
            || self.constraints.contains_key(&h.name)
            || (h.name == CONSTRAINT && !self.constraints.is_empty())
        {
            ensure!(
                h.access == 0x2601 && h.interfaces == ["java/lang/annotation/Annotation"],
                "Different Log4j annotation type for {}",
                h.name
            );
            return Ok(());
        }
        let contains = |names: &BTreeMap<String, String>| names.values().any(|n| n == &h.name);
        let pattern = contains(&self.converters);
        let file = contains(&self.file_converters);
        let config = contains(&self.configuration_factories);
        let convert = contains(&self.type_converters);
        let visitor = contains(&self.strategies);
        let validator = contains(&self.constraints);
        ensure!(
            (pattern || file || config || convert || visitor || validator)
                && !self.validator_methods.contains_key(&h.class_id)
                && !self.visitor_methods.contains_key(&h.class_id)
                && h.access & 0x601 == 1
                && !self.factories.contains_key(&h.class_id)
                && !self.configuration_methods.contains_key(&h.class_id),
            "Invalid or duplicate Log4j plugin source for {}",
            h.name
        );
        let mut entries = BTreeSet::new();
        if config || convert || visitor || validator {
            // These are the direct provider contracts in the locked Core JAR.
            ensure!(
                (!config || h.superclass == CONFIGURATION_FACTORY)
                    && (!visitor || h.superclass == VISITOR_BASE)
                    && (!validator || h.interfaces.iter().any(|i| i == VALIDATOR))
                    && (!convert || h.interfaces.iter().any(|i| i == TYPE_CONVERTER)),
                "Different Log4j configuration plugin type for {}",
                h.name
            );
            let ctor = super::client_services::constructor(h.access, &h.methods)
                .with_context(|| format!("Missing Log4j plugin constructor for {}", h.name))?;
            if visitor {
                self.visitor_methods
                    .insert(h.class_id, BTreeSet::from([ctor]));
            }
            if validator {
                self.validator_methods
                    .insert(h.class_id, BTreeSet::from([ctor]));
            }
            if config || convert {
                entries.insert(ctor);
            }
        }
        if file {
            entries.extend(Self::factory_methods(h, true)?);
        }
        if pattern {
            self.factories
                .insert(h.class_id, Self::factory_methods(h, false)?);
        }
        if !entries.is_empty() {
            self.configuration_methods.insert(h.class_id, entries);
        }
        Ok(())
    }

    // PatternParser uses getDeclaredMethods and selects an overload at runtime.
    // The file date factory declares the PatternConverter interface as its result.
    fn factory_methods(h: &Header, file: bool) -> Result<BTreeSet<usize>> {
        let mut methods = BTreeSet::new();
        let mut signatures = BTreeSet::new();
        for m in &h.methods {
            if m.name != "newInstance" || m.access & 0xf != 9 {
                continue;
            }
            let ty = MethodType::parse(&m.descriptor)?;
            if !matches!(ty.result, JavaType::Object(ref name) if name == &h.name || (file && name == PATTERN_CONVERTER))
            {
                continue;
            }
            ensure!(
                m.access & 0x500 == 0
                    && m.code_sha256.is_some()
                    && signatures.insert(&m.descriptor)
                    && methods.insert(m.id),
                "Invalid Log4j converter factory in {}",
                h.name
            );
        }
        ensure!(
            !methods.is_empty(),
            "Missing Log4j converter factory for {}",
            h.name
        );
        Ok(methods)
    }

    pub fn declared(&self, name: &str, origin: &ClassOrigin) -> bool {
        Self::original(name, origin) && self.keys.values().any(|entry| entry == name)
    }

    fn original(name: &str, origin: &ClassOrigin) -> bool {
        Self::from_source(SOURCE, name, origin)
    }

    fn from_source(source: &str, name: &str, origin: &ClassOrigin) -> bool {
        !source.is_empty()
            && origin.source_id == source
            && origin.generated.is_none()
            && origin.loader == super::client_services::LOADERS[2]
            && origin.binary_name == name.replace('/', ".")
            && origin.jar_entry == format!("{name}.class")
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
        let parsed = Registry::read(bytes.as_slice())?;
        assert_eq!(parsed.keys.len(), 2);
        assert_eq!(parsed.keys["a"], "pkg/Bundle");
        assert_eq!(parsed.keys["alias"], "pkg/Bundle");
        assert!(parsed.constructors.is_empty());
        for end in 0..bytes.len() {
            assert!(Registry::read(&bytes[..end]).is_err());
        }
        Ok(())
    }

    #[test]
    fn class_must_come_from_the_declaring_jar_and_the_application_loader() -> Result<()> {
        let bytes = registry(&[("lookup", &[("a", "pkg.Bundle")])]);
        let parsed = Registry::read(bytes.as_slice())?;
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

    fn converter() -> Header {
        use super::super::batch_catalog::MethodHeader;
        let factory = |id, desc: &str, access| MethodHeader {
            id,
            name: "newInstance".into(),
            descriptor: desc.into(),
            access,
            code_sha256: Some("code".into()),
        };
        Header {
            schema: 1,
            class_id: 17,
            origin: ClassOrigin {
                loader: super::super::client_services::LOADERS[2].into(),
                binary_name: "pkg.Time".into(),
                source_id: SOURCE.into(),
                jar_entry: "pkg/Time.class".into(),
                java_class_major: 52,
                sha256: crate::files::digest_bytes(b"class data").sha256,
                generated: None,
            },
            name: "pkg/Time".into(),
            access: 0x31,
            superclass: "pkg/Base".into(),
            interfaces: vec![],
            fields: vec![],
            nest_host: None,
            nest_members: None,
            methods: vec![
                factory(90, "([Ljava/lang/String;)Lpkg/Time;", 9),
                factory(91, "(Lpkg/Config;[Ljava/lang/String;)Lpkg/Time;", 9),
                factory(92, "()Lpkg/Time;", 1),
                factory(93, "(I)Lpkg/Time;", 10),
                factory(94, "()Ljava/lang/String;", 9),
            ],
            diagnostic: None,
            constants: Default::default(),
        }
    }

    fn core_fixture(access: u16, descriptor: &str) -> Result<(Registry, Header, Vec<u8>)> {
        use super::super::batch_catalog::MethodHeader;
        let bytes = registry(&[
            ("lookup", &[("clock", "pkg.Clock")]),
            ("core", &[("time", "pkg.Time"), ("alias", "pkg.Time")]),
        ]);
        let parsed = Registry::read(bytes.as_slice())?;
        let mut class = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52, 0, 14];
        for text in [
            "pkg/Time",
            "java/lang/Object",
            "Code",
            "RuntimeVisibleAnnotations",
            BUILDER_FACTORY,
            PLUGIN_FACTORY,
            "create",
            "newBuilder",
            descriptor,
            "([Lpkg/Time;)[Lpkg/Time;",
            "()Lpkg/Time;",
        ] {
            class.push(1);
            class.extend((text.len() as u16).to_be_bytes());
            class.extend(text.as_bytes());
        }
        class.extend([7, 0, 1, 7, 0, 2]);
        for value in [0x31u16, 12, 13, 0, 0, 3] {
            class.extend(value.to_be_bytes());
        }
        let mut h = converter();
        h.superclass = "java/lang/Object".into();
        h.methods.clear();
        for (flags, name, desc, annotation) in [(access, 7, 9, 5), (0x89, 7, 10, 6), (9, 8, 11, 0)]
        {
            for value in [flags, name, desc, if annotation == 0 { 1 } else { 2 }] {
                class.extend(value.to_be_bytes());
            }
            // Code with aconst_null, areturn. The unmarked method is named newBuilder.
            class.extend([
                0, 3, 0, 0, 0, 14, 0, 1, 0, 1, 0, 0, 0, 2, 1, 0xb0, 0, 0, 0, 0,
            ]);
            if annotation != 0 {
                class.extend([0, 4, 0, 0, 0, 6, 0, 1, 0, annotation, 0, 0]);
            }
        }
        class.extend([0, 0]);
        for (id, name, desc, flags) in [
            (93, "create", descriptor, access),
            (94, "create", "([Lpkg/Time;)[Lpkg/Time;", 0x89),
            (95, "newBuilder", "()Lpkg/Time;", 9),
        ] {
            h.methods.push(MethodHeader {
                id,
                name: name.into(),
                descriptor: desc.into(),
                access: flags,
                code_sha256: Some(crate::files::digest_bytes(&[1, 0xb0]).sha256),
            });
        }
        h.origin.sha256 = crate::files::digest_bytes(&class).sha256;
        Ok((parsed, h, class))
    }

    #[test]
    fn core_aliases_keep_exact_annotated_overloads_without_calling_plugins() -> Result<()> {
        use std::io::{Cursor, Write};
        let (mut r, h, bytes) = core_fixture(9, "()Lpkg/Builder;")?;
        let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
        z.start_file("pkg/Time.class", zip::write::SimpleFileOptions::default())?;
        z.write_all(&bytes)?;
        let mut jar = zip::ZipArchive::new(z.finish()?)?;
        let inputs = r.core_sources(&mut jar)?;
        assert_eq!(inputs.len(), 1);
        r.capture_core(&h, &inputs[&h.name])?;
        assert_eq!(
            r.plugin_methods,
            BTreeMap::from([(17, BTreeSet::from([93, 94]))])
        );
        assert!(r.constructors.is_empty() && r.factories.is_empty());
        assert!(r.capture_core(&h, &bytes).is_err());
        r.core.insert("missing".into(), "pkg/Absent".into());
        assert!(r.core_sources(&mut jar).is_err());
        Ok(())
    }

    #[test]
    fn core_only_library_cannot_claim_log4j_sources_or_unmarked_methods() -> Result<()> {
        let (_, mut h, bytes) = core_fixture(9, "()Lpkg/Builder;")?;
        let catalog = registry(&[("core", &[("time", "pkg.Time"), ("alias", "pkg.Time")])]);
        assert!(Registry::read(catalog.as_slice()).is_err());
        assert!(Registry::read_from("client-game", catalog.as_slice()).is_err());
        let jar = "libraries/vendor/logging.jar";
        let mut extension = Registry::read_from(jar, catalog.as_slice())?;
        assert_eq!(extension.core.len(), 2);
        assert!(extension.keys.is_empty());
        assert!(extension.capture_core(&h, &bytes).is_err());
        h.origin.source_id = "libraries/other.jar".into();
        assert!(extension.capture_core(&h, &bytes).is_err());
        h.origin.source_id = jar.into();
        assert!(!extension.declared(&h.name, &h.origin));
        extension.capture_core(&h, &bytes)?;
        assert_eq!(
            extension.plugin_methods,
            BTreeMap::from([(17, BTreeSet::from([93, 94]))])
        );
        let mixed = registry(&[
            ("lookup", &[("x", "pkg.Stranger")]),
            ("core", &[("x", "pkg.Time")]),
        ]);
        let parsed = Registry::read_from(jar, mixed.as_slice())?;
        assert!(parsed.keys.is_empty() && parsed.core.len() == 1);
        Ok(())
    }

    #[test]
    fn core_factories_reject_changed_slots_sources_and_invalid_builders() -> Result<()> {
        for (access, desc) in [(1, "()Lpkg/Builder;"), (9, "(I)Lpkg/Builder;"), (9, "()I")] {
            let (mut r, h, bytes) = core_fixture(access, desc)?;
            assert!(r.capture_core(&h, &bytes).is_err());
        }
        for change in 0..7 {
            let (mut r, mut h, bytes) = core_fixture(9, "()Lpkg/Builder;")?;
            match change {
                0 => h.origin.sha256.clear(),
                1 => h.origin.loader = "other".into(),
                2 => h.methods[1].code_sha256 = None,
                3 => h.methods.swap(0, 1),
                4 => h.methods[1].id = h.methods[0].id,
                5 => h.methods[1].access = 1,
                _ => r.core.clear(),
            }
            assert!(r.capture_core(&h, &bytes).is_err());
            assert!(r.plugin_methods.is_empty());
        }
        Ok(())
    }

    #[test]
    fn converter_aliases_share_a_class_and_preserve_factory_overloads() -> Result<()> {
        use std::io::{Cursor, Write};
        let bytes = registry(&[
            ("lookup", &[("time", "pkg.Clock")]),
            ("converter", &[("time", "pkg.Time"), ("alias", "pkg.Time")]),
            ("core", &[("other", "pkg.Other")]),
        ]);
        let mut parsed = Registry::read(bytes.as_slice())?;
        assert_eq!(parsed.keys.len(), 1);
        assert_eq!(parsed.converters.len(), 2);
        let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
        z.start_file("pkg/Time.class", zip::write::SimpleFileOptions::default())?;
        z.write_all(b"class data")?;
        let mut jar = zip::ZipArchive::new(z.finish()?)?;
        let sources = parsed.plugin_sources(&mut jar)?;
        assert_eq!(sources.len(), 1);
        let h = converter();
        let digest = &sources[&h.name];
        parsed.capture_plugin(&h, digest)?;
        assert!(!parsed.declared(&h.name, &h.origin));
        assert_eq!(
            parsed.factories,
            BTreeMap::from([(17, BTreeSet::from([90, 91]))])
        );
        assert!(parsed.capture_plugin(&h, digest).is_err());
        parsed
            .converters
            .insert("missing".into(), "pkg/Missing".into());
        assert!(parsed.plugin_sources(&mut jar).is_err());
        Ok(())
    }

    #[test]
    fn changed_or_incomplete_converters_cannot_register() -> Result<()> {
        let bytes = registry(&[
            ("lookup", &[("time", "pkg.Clock")]),
            ("converter", &[("time", "pkg.Time")]),
        ]);
        let mut parsed = Registry::read(bytes.as_slice())?;
        let mut h = converter();
        let digest = h.origin.sha256.clone();
        assert!(parsed.capture_plugin(&h, "changed").is_err());
        h.origin.source_id = "another.jar".into();
        assert!(parsed.capture_plugin(&h, &digest).is_err());
        h = converter();
        h.methods[1].code_sha256 = None;
        assert!(parsed.capture_plugin(&h, &digest).is_err());
        h = converter();
        h.methods[0].descriptor = h.methods[1].descriptor.clone();
        assert!(parsed.capture_plugin(&h, &digest).is_err());
        h.methods.drain(0..2);
        assert!(parsed.capture_plugin(&h, &digest).is_err());
        assert!(parsed.factories.is_empty());
        Ok(())
    }

    #[test]
    fn configuration_plugins_bind_only_their_public_default_constructor() -> Result<()> {
        use super::super::batch_catalog::MethodHeader;
        for category in ["configurationfactory", "typeconverter"] {
            let bytes = registry(&[
                ("lookup", &[("x", "pkg.Other")]),
                (category, &[("x", "pkg.Time"), ("alias", "pkg.Time")]),
            ]);
            let mut registry = Registry::read(bytes.as_slice())?;
            let mut h = converter();
            let digest = h.origin.sha256.clone();
            h.methods.push(MethodHeader {
                id: 99,
                name: "<init>".into(),
                descriptor: "()V".into(),
                access: 1,
                code_sha256: Some("code".into()),
            });
            assert!(registry.capture_plugin(&h, &digest).is_err());
            match category {
                "configurationfactory" => h.superclass = CONFIGURATION_FACTORY.into(),
                _ => h.interfaces.push(TYPE_CONVERTER.into()),
            }
            for (access, desc) in [(2, "()V"), (1, "(I)V"), (9, "()V")] {
                let m = h.methods.last_mut().unwrap();
                m.access = access;
                m.descriptor = desc.into();
                assert!(registry.capture_plugin(&h, &digest).is_err());
            }
            h.methods.last_mut().unwrap().access = 1;
            assert!(registry.capture_plugin(&h, "other").is_err());
            registry.capture_plugin(&h, &digest)?;
            assert_eq!(
                registry.configuration_methods,
                BTreeMap::from([(17, BTreeSet::from([99]))])
            );
            assert!(registry.factories.is_empty() && registry.constructors.is_empty());
            assert!(registry.capture_plugin(&h, &digest).is_err());
        }
        Ok(())
    }

    fn add_annotation(
        writer: &mut zip::ZipWriter<std::io::Cursor<Vec<u8>>>,
        marker: &str,
        tag: &str,
        target: &str,
    ) -> Result<()> {
        use std::io::Write;
        for name in [marker, tag] {
            let mut class = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52, 0, 13];
            for item in [
                name,
                "java/lang/Object",
                "java/lang/annotation/Annotation",
                "value",
                "()Ljava/lang/Class;",
                "RuntimeVisibleAnnotations",
                &format!("L{marker};"),
                &format!("L{target};"),
                "unrelated",
            ] {
                class.push(1);
                class.extend((item.len() as u16).to_be_bytes());
                class.extend(item.as_bytes());
            }
            class.extend([7, 0, 1, 7, 0, 2, 7, 0, 3]);
            for item in [0x2601u16, 10, 11, 1, 12, 0] {
                class.extend(item.to_be_bytes());
            }
            if name == marker {
                for item in [1u16, 0x401, 4, 5, 0, 0] {
                    class.extend(item.to_be_bytes());
                }
            } else {
                // One RuntimeVisibleAnnotations attribute with a class literal.
                class.extend([
                    0, 0, 0, 1, 0, 6, 0, 0, 0, 11, 0, 1, 0, 7, 0, 1, 0, 4, b'c', 0, 8,
                ]);
            }
            writer.start_file(
                format!("{name}.class"),
                zip::write::SimpleFileOptions::default(),
            )?;
            writer.write_all(&class)?;
        }
        writer.start_file(
            format!("{target}.class"),
            zip::write::SimpleFileOptions::default(),
        )?;
        writer.write_all(b"provider")?;
        Ok(())
    }

    #[test]
    fn visitors_and_constraints_retain_their_own_annotation_providers() -> Result<()> {
        let tag = format!("{PLUGINS}MyAnnotation");
        let target = format!("{VISITORS}MyVisitor");
        let check = format!("{CONSTRAINTS}MyConstraint");
        let validator = format!("{VALIDATORS}MyValidator");
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        add_annotation(&mut writer, STRATEGY, &tag, &target)?;
        add_annotation(&mut writer, CONSTRAINT, &check, &validator)?;
        let mut archive = zip::ZipArchive::new(writer.finish()?)?;
        let mut registry = Registry::default();
        registry.annotation_providers(&mut archive)?;
        assert_eq!(
            registry.strategies,
            BTreeMap::from([(tag.clone(), target.clone())])
        );
        assert_eq!(
            registry.constraints,
            BTreeMap::from([(check.clone(), validator.clone())])
        );
        let sources = registry.plugin_sources(&mut archive)?;
        assert_eq!(sources.len(), 6);
        for marker in [STRATEGY, CONSTRAINT, &tag, &check] {
            assert!(sources.contains_key(marker));
        }
        for provider in [&target, &validator] {
            assert_eq!(
                sources[provider],
                crate::files::digest_bytes(b"provider").sha256
            );
        }
        for bad in [
            "I",
            "Lother/Visitor;",
            &format!("[L{target};"),
            &format!("L{target}/Inner;"),
            &format!("L{target}.Inner;"),
            &format!("L{validator};"),
        ] {
            assert!(Registry::annotation_target(bad, VISITORS).is_err());
        }
        Ok(())
    }

    #[test]
    fn constraints_reject_visitors_and_unrelated_annotation_packages() -> Result<()> {
        for (tag, provider) in [
            (format!("{CONSTRAINTS}Bad"), format!("{VISITORS}Other")),
            (
                format!("{CONSTRAINTS}extra/Bad"),
                format!("{VALIDATORS}Nested"),
            ),
            (format!("{PLUGINS}Bad"), format!("{VALIDATORS}Other")),
        ] {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            add_annotation(&mut writer, CONSTRAINT, &tag, &provider)?;
            let mut archive = zip::ZipArchive::new(writer.finish()?)?;
            assert!(
                Registry::annotation_targets(&mut archive, CONSTRAINT, CONSTRAINTS, VALIDATORS)
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn validator_requires_its_interface_and_a_verified_public_no_arg_constructor() -> Result<()> {
        use super::super::batch_catalog::MethodHeader;
        let mut registry = Registry::default();
        let mut h = converter();
        h.name = format!("{VALIDATORS}MyValidator");
        h.origin.jar_entry = format!("{}.class", h.name);
        h.origin.binary_name = h.name.replace('/', ".");
        let digest = h.origin.sha256.clone();
        registry
            .constraints
            .insert(format!("{CONSTRAINTS}Check"), h.name.clone());
        h.methods = vec![MethodHeader {
            id: 77,
            name: "<init>".into(),
            descriptor: "()V".into(),
            access: 1,
            code_sha256: Some("code".into()),
        }];
        assert!(registry.capture_plugin(&h, &digest).is_err());
        h.interfaces = vec![VALIDATOR.into()];
        for (access, descriptor) in [(2, "()V"), (9, "()V"), (1, "(I)V")] {
            h.methods[0].access = access;
            h.methods[0].descriptor = descriptor.into();
            assert!(registry.capture_plugin(&h, &digest).is_err());
        }
        h.methods[0].descriptor = "()V".into();
        assert!(registry.capture_plugin(&h, "stale").is_err());
        assert!(registry.validator_methods.is_empty());
        registry.capture_plugin(&h, &digest)?;
        assert_eq!(
            registry.validator_methods,
            BTreeMap::from([(17, BTreeSet::from([77]))])
        );
        assert!(registry.visitor_methods.is_empty() && registry.constructors.is_empty());
        assert!(registry.capture_plugin(&h, &digest).is_err());
        Ok(())
    }

    #[test]
    fn visitor_constructor_and_its_annotation_require_matching_origins() -> Result<()> {
        use super::super::batch_catalog::MethodHeader;
        let mut registry = Registry::default();
        let tag = format!("{PLUGINS}MyAnnotation");
        let target = format!("{VISITORS}MyVisitor");
        registry.strategies.insert(tag.clone(), target.clone());
        let mut h = converter();
        let digest = h.origin.sha256.clone();
        let rename = |h: &mut Header, name: &str| {
            h.name = name.to_owned();
            h.origin.jar_entry = format!("{name}.class");
            h.origin.binary_name = name.replace('/', ".");
        };
        rename(&mut h, &tag);
        assert!(registry.capture_plugin(&h, &digest).is_err());
        h.access = 0x2601;
        h.interfaces.push("java/lang/annotation/Annotation".into());
        assert!(registry.capture_plugin(&h, "stale").is_err());
        registry.capture_plugin(&h, &digest)?;
        assert!(registry.visitor_methods.is_empty());
        let mut h = converter();
        rename(&mut h, &target);
        h.methods = vec![MethodHeader {
            id: 99,
            name: "<init>".into(),
            descriptor: "()V".into(),
            access: 1,
            code_sha256: Some("body".into()),
        }];
        assert!(registry.capture_plugin(&h, &digest).is_err());
        h.superclass = VISITOR_BASE.into();
        for (access, desc) in [(2, "()V"), (9, "()V"), (1, "(I)V")] {
            h.methods[0].access = access;
            h.methods[0].descriptor = desc.into();
            assert!(registry.capture_plugin(&h, &digest).is_err());
        }
        h.methods[0].descriptor = "()V".into();
        assert!(registry.capture_plugin(&h, "stale").is_err());
        h.origin.source_id = "other.jar".into();
        assert!(registry.capture_plugin(&h, &digest).is_err());
        h.origin.source_id = SOURCE.into();
        registry.capture_plugin(&h, &digest)?;
        assert_eq!(
            registry.visitor_methods,
            BTreeMap::from([(17, BTreeSet::from([99]))])
        );
        assert!(registry.configuration_methods.is_empty() && registry.factories.is_empty());
        assert!(registry.capture_plugin(&h, &digest).is_err());
        Ok(())
    }

    #[test]
    fn file_pattern_factories_can_return_the_pattern_converter_interface() -> Result<()> {
        let mut h = converter();
        let digest = h.origin.sha256.clone();
        h.methods[0].descriptor = format!("([Ljava/lang/String;)L{PATTERN_CONVERTER};");
        h.methods.truncate(1);
        for category in ["converter", "fileconverter"] {
            let bytes = registry(&[
                ("lookup", &[("x", "pkg.Other")]),
                (category, &[("time", "pkg.Time")]),
            ]);
            let mut r = Registry::read(bytes.as_slice())?;
            if category == "converter" {
                assert!(r.capture_plugin(&h, &digest).is_err());
                continue;
            }
            r.capture_plugin(&h, &digest)?;
            assert_eq!(r.configuration_methods[&17], BTreeSet::from([90]));
            assert!(r.factories.is_empty());
        }
        Ok(())
    }

    #[test]
    fn configuration_categories_have_independent_names_and_require_the_original_classes()
    -> Result<()> {
        use std::io::{Cursor, Write};
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer.start_file("pkg/Time.class", zip::write::SimpleFileOptions::default())?;
        writer.write_all(b"class data")?;
        let mut z = zip::ZipArchive::new(writer.finish()?)?;
        let bytes = registry(&[
            ("lookup", &[("same", "pkg.Clock")]),
            ("configurationfactory", &[("same", "pkg.Time")]),
            ("typeconverter", &[("same", "pkg.Time")]),
            ("fileconverter", &[("same", "pkg.Time")]),
        ]);
        let mut r = Registry::read(bytes.as_slice())?;
        assert_eq!(r.plugin_sources(&mut z)?.len(), 1);
        r.type_converters.insert("new".into(), "pkg/Missing".into());
        assert!(r.plugin_sources(&mut z).is_err());
        for group in [
            "configurationfactory",
            "typeconverter",
            "fileconverter",
            "core",
        ] {
            let duplicate = registry(&[
                ("lookup", &[("a", "pkg.A")]),
                (group, &[("x", "pkg.Time"), ("x", "pkg.Time")]),
            ]);
            assert!(Registry::read(duplicate.as_slice()).is_err());
        }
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
            registry(&[
                ("lookup", &[("a", "pkg.A")]),
                ("converter", &[("k", "pkg.A"), ("k", "pkg.B")]),
            ]),
            vec![255; 4],
        ] {
            assert!(Registry::read(bytes.as_slice()).is_err());
        }
    }
}
