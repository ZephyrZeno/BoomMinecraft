//! Compilation roots for reflective lookup and class path services.
//! Retaining an initialization record does not run its initializer. Only the
//! MASM lookup kernel can request initialization at the Java call site.
use super::{
    batch_catalog::{Header, MethodHeader},
    client_calls,
    client_graph::LinkInputs,
    client_invoke, client_module_services, client_process, client_services,
    translation_ir::Store,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use zip::ZipArchive;

type Ids = BTreeSet<usize>;

const VALUE_CONVERSIONS: &str = "sun/invoke/util/ValueConversions";
pub(super) const RANDOM_CTOR: &str = "(Ljava/security/SecureRandomParameters;)V";

// ValueConversions constructs the names passed to Lookup.findStatic at run
// time. The wrapper suffix differs from the primitive name for int and char.
// Keep exact JDK descriptors here, before MethodHandle's basic type erasure.
fn conversion_signatures() -> Vec<(String, String)> {
    const TYPES: [(&str, &str, &str); 8] = [
        ("Z", "Boolean", "Boolean"),
        ("B", "Byte", "Byte"),
        ("C", "Char", "Character"),
        ("S", "Short", "Short"),
        ("I", "Int", "Integer"),
        ("J", "Long", "Long"),
        ("F", "Float", "Float"),
        ("D", "Double", "Double"),
    ];
    let mut signatures = vec![("ignore".into(), "(Ljava/lang/Object;)V".into())];
    for (src, primitive, wrapper) in TYPES {
        signatures.push((
            format!("box{wrapper}"),
            format!("({src})Ljava/lang/{wrapper};"),
        ));
        signatures.push((
            format!("unbox{wrapper}"),
            format!("(Ljava/lang/{wrapper};){src}"),
        ));
        signatures.push((
            format!("unbox{wrapper}"),
            format!("(Ljava/lang/Object;Z){src}"),
        ));
        let from = primitive.to_ascii_lowercase();
        for (dst, to, _) in TYPES {
            if src != dst {
                signatures.push((format!("{from}To{to}"), format!("({src}){dst}")));
            }
        }
    }
    signatures
}

// Method initializes its AccessibleObject superclass. That superclass installs
// JavaLangReflectAccess before ReflectionFactory reads it for the first time.
pub(super) const EARLY: [&str; 8] = [
    "java/lang/String",
    "java/lang/System",
    "java/lang/Class",
    "java/lang/ThreadGroup",
    "java/lang/Thread",
    "java/lang/Module",
    "jdk/internal/misc/UnsafeConstants",
    "java/lang/reflect/Method",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Roots {
    pub classes: BTreeMap<usize, String>,
    pub builtin_names: BTreeMap<usize, (u32, String, String)>,
    pub providers: client_services::Providers,
    pub module_providers: client_module_services::Targets,
    pub locale_bundles: BTreeMap<usize, Ids>,
    pub domains: super::client_domains::Plan,
    pub load_class: Option<usize>,
    pub early: [usize; EARLY.len()],
    pub initializers: Ids,
    pub constructors: Ids,
    pub enum_values: Ids,
    pub hidden_methods: Ids,
    pub holder_methods: Ids,
    pub species_factories: Ids,
    pub species: Ids,
    pub mxbean_getters: BTreeMap<usize, client_invoke::Target>,
    pub value_conversions: Ids,
    #[serde(alias = "certificate_extensions")]
    pub certificate_constructors: Ids,
    pub random_constructors: BTreeMap<usize, usize>,
    pub variable_methods: Ids,
    pub jna_methods: Ids,
    #[serde(
        serialize_with = "write_callbacks",
        deserialize_with = "read_callbacks"
    )]
    pub callbacks: [usize; client_process::CALLBACKS.len()],
}

impl Default for Roots {
    fn default() -> Self {
        Self {
            classes: BTreeMap::new(),
            builtin_names: BTreeMap::new(),
            providers: client_services::Providers::default(),
            module_providers: Default::default(),
            locale_bundles: BTreeMap::new(),
            domains: Default::default(),
            load_class: None,
            early: [0; EARLY.len()],
            initializers: Ids::new(),
            constructors: Ids::new(),
            enum_values: Ids::new(),
            hidden_methods: Ids::new(),
            holder_methods: Ids::new(),
            species_factories: Ids::new(),
            species: Ids::new(),
            mxbean_getters: BTreeMap::new(),
            value_conversions: Ids::new(),
            certificate_constructors: Ids::new(),
            random_constructors: BTreeMap::new(),
            variable_methods: Ids::new(),
            jna_methods: Ids::new(),
            callbacks: [0; client_process::CALLBACKS.len()],
        }
    }
}

// Serde's built-in array implementations stop at 32 elements. Keep the cache
// as a list, but require an exact row for every slot in the assembly ABI.
fn write_callbacks<S: serde::Serializer>(ids: &[usize], s: S) -> Result<S::Ok, S::Error> {
    ids.serialize(s)
}

fn read_callbacks<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<[usize; client_process::CALLBACKS.len()], D::Error> {
    Vec::<usize>::deserialize(d)?
        .try_into()
        .map_err(|_: Vec<usize>| serde::de::Error::custom("Unexpected VM callback table length"))
}

pub(super) fn addressable(loader: &str, generated: bool, name: &str, access: u16) -> bool {
    loader == "bootstrap" && !generated && name != "module-info" && access & 0x8000 == 0
}

// ManagementFactoryHelper discovers the logging bean through Class.getMethod.
// Keep the matching public factories even when no invokestatic names them.
// Class ids and classfile slots come from the locked headers, in any shard order.
#[derive(Default)]
struct MxBeans {
    interfaces: BTreeMap<String, usize>,
    getters: BTreeMap<usize, client_invoke::Target>,
}

impl MxBeans {
    fn capture(&mut self, h: &Header) -> Result<()> {
        if h.access & 1 == 0
            || !addressable(
                &h.origin.loader,
                h.origin.generated.is_some(),
                &h.name,
                h.access,
            )
        {
            return Ok(());
        }
        let Some((package, owner)) = h.name.rsplit_once('/') else {
            return Ok(());
        };
        let result_package = match (h.origin.source_id.as_str(), package) {
            ("jdk:java.logging", "java/util/logging") => package,
            ("jdk:java.management", "java/lang/management" | "sun/management") => {
                "java/lang/management"
            }
            _ => return Ok(()),
        };
        if h.access & 0x200 != 0 {
            if package == result_package && h.access & 0x400 != 0 && owner.ends_with("MXBean") {
                ensure!(
                    self.interfaces
                        .insert(format!("()L{};", h.name), h.class_id)
                        .is_none(),
                    "Duplicate MXBean interface {}",
                    h.name
                );
            }
            return Ok(());
        }
        if !matches!(
            (package, owner),
            ("java/util/logging", "LogManager")
                | ("java/lang/management", "ManagementFactory")
                | ("sun/management", "ManagementFactoryHelper")
        ) {
            return Ok(());
        }
        for (slot, m) in h.methods.iter().enumerate() {
            let Some(bean) = m.name.strip_prefix("get") else {
                continue;
            };
            if !matches!(m.access, 0x09 | 0x29)
                || !bean.ends_with("MXBean")
                || m.descriptor != format!("()L{result_package}/{bean};")
            {
                continue;
            }
            ensure!(
                m.code_sha256.is_some(),
                "Missing MXBean factory body {}.{}",
                h.name,
                m.name
            );
            let target = client_invoke::Target {
                class_id: h.class_id,
                slot,
                method: m.id,
                modifiers: m.access,
                name: m.name.clone(),
                descriptor: m.descriptor.clone(),
                result: usize::MAX, // resolved after all interfaces have been read
            };
            ensure!(
                self.getters.insert(m.id, target).is_none(),
                "Duplicate MXBean factory {}",
                m.id
            );
        }
        Ok(())
    }

    fn finish(mut self) -> Result<BTreeMap<usize, client_invoke::Target>> {
        for t in self.getters.values_mut() {
            t.result = *self.interfaces.get(&t.descriptor).ok_or_else(|| {
                anyhow::anyhow!("Missing MXBean result interface {}", t.descriptor)
            })?;
        }
        ensure!(
            self.getters.values().any(|t| t.name == "getLoggingMXBean"
                && t.descriptor == "()Ljava/util/logging/LoggingMXBean;"),
            "Missing reflective logging factory"
        );
        Ok(self.getters)
    }
}

// LocaleDataProvider builds a bundle name at runtime and uses
// Class.forName(module, name) and Class.newInstance(). Follow real JDK
// superclasses after all shards have been read, independent of host locale.
#[derive(Default)]
struct LocaleBundles {
    parents: BTreeMap<String, String>,
    candidates: Vec<(String, usize, usize)>,
}

impl LocaleBundles {
    const BASE: &str = "java/util/ResourceBundle";

    fn capture(&mut self, h: &Header) -> Result<()> {
        if h.origin.generated.is_some() || h.diagnostic.is_some() {
            return Ok(());
        }
        match (h.origin.loader.as_str(), h.origin.source_id.as_str()) {
            ("bootstrap", "jdk:java.base") => {}
            ("platform", "jdk:jdk.localedata") => {
                ensure!(
                    h.name != Self::BASE,
                    "Invalid platform ResourceBundle owner"
                );
                if let Some(ctor) = client_services::constructor(h.access, &h.methods) {
                    self.candidates.push((h.name.clone(), h.class_id, ctor));
                }
            }
            _ => return Ok(()),
        }
        ensure!(
            self.parents
                .insert(h.name.clone(), h.superclass.clone())
                .is_none(),
            "Duplicate JDK locale hierarchy class {}",
            h.name
        );
        Ok(())
    }

    fn finish(self) -> Result<BTreeMap<usize, Ids>> {
        let mut result = BTreeMap::new();
        for (name, owner, ctor) in self.candidates {
            let mut seen = BTreeSet::new();
            let mut current = name.as_str();
            while let Some(parent) = self.parents.get(current) {
                ensure!(seen.insert(current), "Cyclic locale ancestry for {name}");
                if current == Self::BASE {
                    ensure!(
                        result.insert(owner, Ids::from([ctor])).is_none(),
                        "Repeated locale constructor owner {owner}"
                    );
                    break;
                }
                current = parent;
            }
        }
        Ok(result)
    }
}

impl Roots {
    // Reconstruct the same inventory on cold and cached launches. Reading the
    // headers checks the shard and individual payload digests at the same time.
    pub(super) fn read(
        store: &Store,
        input: &crate::lock::InputLock,
        mut module_services: client_module_services::Scan,
    ) -> Result<Self> {
        let mut providers = client_services::Scan::read(input)?;
        let mut jna = super::client_jna::Scan::new(input)?;
        let mut beans = MxBeans::default();
        let mut locale = LocaleBundles::default();
        let mut signed = super::client_signers::Entries::default();
        let mut result = Self::default();
        let mut early = [None; EARLY.len()];
        let mut variables = super::client_varhandles::Callbacks::default();
        let mut callbacks = [None; client_process::CALLBACKS.len()];
        let mut next = 0;
        for shard in &store.shards {
            let headers = store.read_shard::<Header>(shard.id)?;
            ensure!(
                headers.len() == shard.entries.len(),
                "Missing lookup source"
            );
            for (h, e) in headers.into_iter().zip(&shard.entries) {
                ensure!(
                    h.class_id == e.class_id && h.origin.sha256 == e.class_sha256,
                    "Different lookup source"
                );
                jna.capture(&h)?;
                providers.domains.capture(&h)?;
                if providers.domains.signed_client(h.class_id) {
                    signed.capture(&h)?;
                }
                for m in &h.methods {
                    ensure!(m.id == next, "Noncontiguous lookup method ids");
                    next += 1;
                }
                if h.origin.generated.is_none() && h.name != "module-info" && h.access & 0x8000 == 0
                {
                    let slot = client_services::slot(&h.origin.loader)
                        .ok_or_else(|| anyhow::anyhow!("Unknown built-in class loader"))?;
                    providers.capture(&h)?;
                    module_services.capture(&h)?;
                    locale.capture(&h)?;
                    ensure!(
                        result
                            .builtin_names
                            .insert(
                                h.class_id,
                                (slot, h.name.replace('/', "."), h.origin.sha256.clone())
                            )
                            .is_none(),
                        "Duplicate named class"
                    );
                    if slot == 0 && h.name == client_services::CLASS_LOADER {
                        for m in &h.methods {
                            if m.name == "loadClass" && m.descriptor == client_services::LOAD_DESC {
                                ensure!(
                                    h.origin.source_id == "jdk:java.base"
                                        && m.access == 1
                                        && m.code_sha256.is_some()
                                        && result.load_class.replace(m.id).is_none(),
                                    "Changed ClassLoader callback"
                                );
                            }
                        }
                    }
                }
                // Class.getEnumConstantsShared looks up values() by name.
                // This applies to original application and library enums too.
                if h.access & 0x4000 != 0 && h.origin.generated.is_none() {
                    result.enums(&h.name, &h.methods)?;
                }
                if !addressable(
                    &h.origin.loader,
                    h.origin.generated.is_some(),
                    &h.name,
                    h.access,
                ) {
                    continue;
                }
                beans.capture(&h)?;
                result.capture_random_provider(&h)?;
                client_process::capture(&h, &mut callbacks)?;
                for m in &h.methods {
                    if super::client_signers::certificate_constructor(&h, m) {
                        result.certificate_constructors.insert(m.id);
                    }
                }
                variables.capture(&h);
                if h.name == VALUE_CONVERSIONS {
                    result.capture_conversions(&h)?;
                }
                // These JDK-generated entry points are stored in LambdaForm.vmentry.
                // No invokestatic in the ordinary dependency graph names them.
                if h.origin.source_id == "jdk:java.base" && super::client_poly::holder(&h.name) {
                    for m in &h.methods {
                        if m.access & 0x508 == 8
                            && !m.name.starts_with('<')
                            && m.code_sha256.is_some()
                        {
                            ensure!(
                                result.holder_methods.insert(m.id),
                                "Duplicate holder callback"
                            );
                        }
                    }
                }
                if h.origin.source_id == "jdk:java.base"
                    && h.superclass == "java/lang/invoke/BoundMethodHandle"
                {
                    result.species_factory(&h.name, &h.methods)?;
                }
                if let Some(i) = EARLY.iter().position(|&name| h.name == name) {
                    ensure!(
                        h.origin.source_id == "jdk:java.base"
                            && early[i].replace(h.class_id).is_none(),
                        "Different early bootstrap class"
                    );
                }
                ensure!(
                    h.origin.source_id.starts_with("jdk:")
                        && result.classes.insert(h.class_id, h.origin.sha256).is_none(),
                    "Changed bootstrap lookup owner"
                );
                result.methods(h.access, &h.methods)?;
            }
        }
        ensure!(next == store.methods, "Lookup method coverage changed");
        ensure!(
            result.load_class.is_some(),
            "Missing ClassLoader.loadClass(String)"
        );
        ensure!(
            !result.value_conversions.is_empty(),
            "Missing JDK ValueConversions"
        );
        signed.verify()?;
        result.domains = std::mem::take(&mut providers.domains);
        result.mxbean_getters = beans.finish()?;
        result.providers = providers.finish()?;
        result.module_providers = module_services.finish()?;
        result.locale_bundles = locale.finish()?;
        result.variable_methods = variables.finish();
        result.jna_methods = jna.finish()?;
        for (id, value) in result.early.iter_mut().zip(early) {
            *id = value.ok_or_else(|| anyhow::anyhow!("Missing early bootstrap class"))?;
        }
        let mut distinct = Ids::new();
        for (id, value) in result.callbacks.iter_mut().zip(callbacks) {
            *id = value.ok_or_else(|| anyhow::anyhow!("Missing bootstrap thread callback"))?;
            ensure!(distinct.insert(*id), "Duplicate bootstrap thread callback");
        }
        Ok(result)
    }

    fn capture_conversions(&mut self, h: &Header) -> Result<()> {
        ensure!(
            h.name == VALUE_CONVERSIONS
                && h.origin.source_id == "jdk:java.base"
                && h.origin.loader == "bootstrap"
                && h.origin.generated.is_none()
                && self.value_conversions.is_empty(),
            "Unexpected ValueConversions source"
        );
        let mut ids = Ids::new();
        for (name, desc) in conversion_signatures() {
            let mut matches = h
                .methods
                .iter()
                .filter(|m| m.name == name && m.descriptor == desc);
            let m = matches
                .next()
                .ok_or_else(|| anyhow::anyhow!("Missing ValueConversions.{name}{desc}"))?;
            ensure!(
                matches.next().is_none()
                    && m.access == 8
                    && m.code_sha256.is_some()
                    && ids.insert(m.id),
                "Invalid ValueConversions.{name}{desc}"
            );
        }
        self.value_conversions = ids;
        Ok(())
    }

    // ClassSpecializer links these JDK factories by MethodType. Retain the
    // original bytecode and let the regular graph discover each constructor.
    fn species_factory(&mut self, owner: &str, methods: &[MethodHeader]) -> Result<()> {
        let Some(shape) = owner.strip_prefix("java/lang/invoke/BoundMethodHandle$Species_") else {
            return Ok(());
        };
        ensure!(!shape.is_empty(), "Missing bound handle species");
        let mut desc = String::from("(Ljava/lang/invoke/MethodType;Ljava/lang/invoke/LambdaForm;");
        for kind in shape.bytes() {
            match kind {
                b'L' => desc.push_str("Ljava/lang/Object;"),
                b'I' | b'J' | b'F' | b'D' => desc.push(char::from(kind)),
                _ => anyhow::bail!("Invalid bound handle species {owner}"),
            }
        }
        desc.push_str(")Ljava/lang/invoke/BoundMethodHandle;");
        let mut found = methods
            .iter()
            .filter(|m| m.name == "make" && m.descriptor == desc);
        let method = found
            .next()
            .ok_or_else(|| anyhow::anyhow!("Missing factory for {owner}"))?;
        ensure!(
            found.next().is_none()
                && method.access & 0x508 == 8
                && method.code_sha256.is_some()
                && self.species_factories.insert(method.id),
            "Invalid bound handle factory for {owner}"
        );
        Ok(())
    }

    // Provider.Service.newInstanceUtil resolves this public constructor by
    // parameter type, even when the caller passes null. Keep provider choice
    // and instantiation in the original JDK code.
    fn capture_random_provider(&mut self, h: &Header) -> Result<()> {
        if h.superclass != "java/security/SecureRandomSpi"
            || h.origin.source_id != "jdk:java.base"
            || h.origin.loader != "bootstrap"
            || h.origin.generated.is_some()
            || h.access & 0x601 != 1
            || h.diagnostic.is_some()
        {
            return Ok(());
        }
        let mut ctors = h
            .methods
            .iter()
            .filter(|m| m.name == "<init>" && m.descriptor == RANDOM_CTOR && m.access & 1 != 0);
        if let Some(ctor) = ctors.next() {
            ensure!(
                ctors.next().is_none()
                    && ctor.access & 0x50f == 1
                    && ctor.code_sha256.is_some()
                    && h.origin.binary_name == h.name.replace('/', ".")
                    && self
                        .random_constructors
                        .insert(ctor.id, h.class_id)
                        .is_none(),
                "Invalid SecureRandom provider constructor for {}",
                h.name
            );
        }
        Ok(())
    }

    fn enums(&mut self, owner: &str, methods: &[MethodHeader]) -> Result<()> {
        let descriptor = format!("()[L{owner};");
        for m in methods {
            if m.name == "values"
                && m.descriptor == descriptor
                && m.access & 0x509 == 9
                && m.code_sha256.is_some()
            {
                ensure!(self.enum_values.insert(m.id), "Duplicate enum lookup root");
            }
        }
        Ok(())
    }

    fn methods(&mut self, access: u16, methods: &[MethodHeader]) -> Result<()> {
        for m in methods {
            if m.descriptor != "()V" {
                continue;
            }
            if m.name == "<clinit>" {
                ensure!(
                    m.access & 0x508 == 8
                        && m.code_sha256.is_some()
                        && self.initializers.insert(m.id),
                    "Invalid bootstrap initializer"
                );
            } else if m.name == "<init>" && access & 0x600 == 0 && m.access & 1 != 0 {
                ensure!(
                    m.access & 0x508 == 0
                        && m.code_sha256.is_some()
                        && self.constructors.insert(m.id),
                    "Invalid reflective constructor"
                );
            }
        }
        Ok(())
    }

    // Run only after exhausting the ordinary Java and VM roots. This keeps
    // their pack boundaries stable and avoids changing caller/loader identity.
    pub(super) fn extend(&self, needed: &mut Ids, seen: &mut Ids) {
        if needed.is_empty() {
            needed.extend(
                self.initializers
                    .union(&self.constructors)
                    .copied()
                    .filter(|id| seen.insert(*id)),
            );
        }
        // Exhaust the lookup graph before adding VM-only callbacks so its
        // existing object packs can be reused on a cold launch.
        if needed.is_empty() {
            needed.extend(self.callbacks.iter().copied().filter(|id| seen.insert(*id)));
        }
        if needed.is_empty() {
            needed.extend(
                self.enum_values
                    .iter()
                    .copied()
                    .filter(|id| seen.insert(*id)),
            );
        }
        if needed.is_empty() {
            needed.extend(
                self.hidden_methods
                    .iter()
                    .copied()
                    .filter(|id| seen.insert(*id)),
            );
        }
        if needed.is_empty() {
            needed.extend(
                self.holder_methods
                    .iter()
                    .copied()
                    .filter(|id| seen.insert(*id)),
            );
        }
        if needed.is_empty() {
            needed.extend(
                self.variable_methods
                    .iter()
                    .copied()
                    .filter(|id| seen.insert(*id)),
            );
        }
        if needed.is_empty() {
            needed.extend(
                self.providers
                    .methods
                    .iter()
                    .chain(&self.load_class)
                    .copied()
                    .filter(|id| seen.insert(*id)),
            );
        }
        if needed.is_empty() {
            needed.extend(
                self.species_factories
                    .iter()
                    .copied()
                    .filter(|id| seen.insert(*id)),
            );
        }
        if needed.is_empty() {
            needed.extend(
                self.certificate_constructors
                    .iter()
                    .copied()
                    .filter(|id| seen.insert(*id)),
            );
        }
        if needed.is_empty() {
            needed.extend(
                self.value_conversions
                    .iter()
                    .copied()
                    .filter(|id| seen.insert(*id)),
            );
        }
        if needed.is_empty() {
            needed.extend(
                self.mxbean_getters
                    .keys()
                    .copied()
                    .filter(|id| seen.insert(*id)),
            );
        }
        if needed.is_empty() {
            needed.extend(
                self.random_constructors
                    .keys()
                    .copied()
                    .filter(|id| seen.insert(*id)),
            );
        }
        // JNA upcalls can add Java dependencies. Exhaust the earlier batches
        // first so their translated packs remain reusable.
        if needed.is_empty() {
            needed.extend(
                self.jna_methods
                    .iter()
                    .copied()
                    .filter(|id| seen.insert(*id)),
            );
        }
    }

    // Group verification runs before LinkInputs::extend. A gate must be
    // exported by this group, not by an earlier object with the same name.
    pub(super) fn verify_species_exports(&self, exports: &BTreeSet<String>) -> Result<()> {
        let expected = self
            .species
            .iter()
            .map(|id| format!("boom_species_gate{id}"))
            .collect::<BTreeSet<_>>();
        let actual = exports
            .iter()
            .filter(|s| s.starts_with("boom_species_gate"))
            .cloned()
            .collect::<BTreeSet<_>>();
        ensure!(
            actual == expected,
            "Different class lookup publication exports"
        );
        Ok(())
    }

    pub(super) fn verify_map(
        &self,
        zip: &mut ZipArchive<Cursor<Vec<u8>>>,
        link: &LinkInputs,
    ) -> Result<()> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Entry {
            class_id: usize,
            source_sha256: String,
        }
        #[derive(Deserialize)]
        struct Name {
            type_id: usize,
            flags: u32,
            utf16: Vec<u16>,
            java_hash: u32,
            offset: usize,
            loader: u32,
            publication: Option<usize>,
        }
        let mut generated = BTreeMap::new();
        for &id in &self.species {
            let Some((0, name, _)) = self.builtin_names.get(&id) else {
                anyhow::bail!("Missing generated bootstrap name");
            };
            ensure!(
                generated
                    .insert(name.encode_utf16().collect::<Vec<_>>(), id)
                    .is_none(),
                "Duplicate generated class name"
            );
        }
        let mut named = Ids::new();
        let mut class_names = BTreeSet::new();
        let mut components = BTreeSet::new();
        let mut next = 0;
        let mut prev = None;
        let mut arrays = Ids::new();
        client_calls::rows(zip, "names.jsonl", |row: Name| {
            let key = (row.java_hash, row.utf16.clone(), row.loader);
            ensure!(
                row.loader < 3
                    && row.offset == next
                    && !row.utf16.is_empty()
                    && row.utf16.len() <= 65535
                    && prev.as_ref().is_none_or(|p| p < &key)
                    && row.java_hash == super::batch_class_lookup::java_hash(&row.utf16),
                "Invalid class name order, hash or position"
            );
            next += row.utf16.len();
            prev = Some(key);
            let base = if row.flags == 3 {
                super::batch_class_lookup::named_component(&row.utf16)?
            } else {
                Some(row.utf16.as_slice())
            };
            let expected = if row.loader == 0 {
                base.and_then(|s| generated.get(s)).copied()
            } else {
                None
            };
            ensure!(
                row.publication == expected,
                "Different class publication owner"
            );
            if row.flags == 3 {
                ensure!(
                    !self.builtin_names.contains_key(&row.type_id)
                        && arrays.insert(row.type_id)
                        && link.defines(&format!("boom_t{}", row.type_id)),
                    "Lookup array shadows class or lacks a type"
                );
                if let Some(base) = base {
                    components.insert((row.loader, base.to_vec()));
                } else {
                    ensure!(row.loader == 0, "Primitive array has a non-bootstrap owner");
                }
            } else {
                let (loader, name, _) = self
                    .builtin_names
                    .get(&row.type_id)
                    .ok_or_else(|| anyhow::anyhow!("Unverified class name"))?;
                ensure!(
                    *loader == row.loader
                        && name.encode_utf16().eq(row.utf16.iter().copied())
                        && row.flags == u32::from(link.defines(&format!("boom_t{}", row.type_id)))
                        && named.insert(row.type_id)
                        && class_names.insert((row.loader, row.utf16)),
                    "Wrong or duplicate nameable class"
                );
            }
            Ok(())
        })?;
        ensure!(
            components.is_subset(&class_names) && named.len() == self.builtin_names.len(),
            "Incomplete built-in class lookup"
        );
        let mut actual = Ids::new();
        client_calls::rows(zip, "initializers.jsonl", |e: Entry| {
            // The shared state map can also hold hidden classes. They cannot
            // have a name in the lookup index above.
            ensure!(
                self.builtin_names
                    .get(&e.class_id)
                    .is_none_or(|(_, _, sha)| sha == &e.source_sha256)
                    && link.defines(&format!("boom_class{}", e.class_id))
                    && actual.insert(e.class_id),
                "Invalid or duplicate bootstrap initialization entry"
            );
            Ok(())
        })?;
        for (owner, target) in &self.module_providers {
            let id = target.method;
            ensure!(
                link.reflective.contains(owner)
                    && link.defines(&format!("boom_m{id}"))
                    && link.defines(&format!("boom_m{id}_body")),
                "Missing module provider entry {id} for {}",
                target.module
            );
        }
        let plugins = &self.providers.log4j;
        for (owner, ids) in plugins
            .factories
            .iter()
            .chain(&plugins.configuration_methods)
            .chain(&plugins.visitor_methods)
            .chain(&self.locale_bundles)
            .chain(&plugins.plugin_methods)
            .chain(&plugins.validator_methods)
            .chain(
                self.providers
                    .log4j_extensions
                    .values()
                    .flat_map(|r| &r.plugin_methods),
            )
        {
            ensure!(
                link.reflective.contains(owner)
                    && !ids.is_empty()
                    && ids.iter().all(|id| link.defines(&format!("boom_m{id}"))
                        && link.defines(&format!("boom_m{id}_body"))),
                "Missing reflective method entries for {owner}"
            );
        }
        for (owner, id) in &self.providers.log4j.constructors {
            ensure!(
                link.reflective.contains(owner)
                    && link.defines(&format!("boom_m{id}"))
                    && link.defines(&format!("boom_m{id}_body")),
                "Missing registered Log4j lookup constructor {id}"
            );
        }
        for id in &self.certificate_constructors {
            ensure!(
                link.defines(&format!("boom_m{id}")) && link.defines(&format!("boom_m{id}_body")),
                "Missing certificate constructor {id}"
            );
        }
        for &id in self.mxbean_getters.keys() {
            ensure!(
                super::client_poly::compiled(link, id),
                "Missing compiled MXBean factory {id}"
            );
        }
        for &id in &self.value_conversions {
            ensure!(
                super::client_poly::compiled(link, id),
                "Missing compiled ValueConversions method {id}"
            );
        }
        for id in &self.species_factories {
            ensure!(
                link.defines(&format!("boom_m{id}")) && link.defines(&format!("boom_m{id}_body")),
                "Missing compiled bound handle factory {id}"
            );
        }
        for id in self
            .classes
            .keys()
            .chain(self.providers.classes.keys())
            .chain(&link.reflective)
        {
            ensure!(
                actual.contains(id)
                    && link.defines(&format!("boom_class{id}"))
                    && link.defines(&format!("boom_t{id}")),
                "Missing initialization record for class {id}"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_gates_are_owned_by_the_lookup_object() -> Result<()> {
        let roots = Roots {
            species: Ids::from([90001]),
            ..Default::default()
        };
        let mut defs = BTreeSet::from(["boom_java_class_lookup_pool".to_owned()]);
        assert!(roots.verify_species_exports(&defs).is_err());
        defs.insert("boom_species_gate90001".into());
        roots.verify_species_exports(&defs)?;
        defs.insert("boom_species_gate90002".into());
        assert!(roots.verify_species_exports(&defs).is_err());
        Ok(())
    }

    #[test]
    fn array_name_lookup_requires_a_nameable_leaf_class() -> Result<()> {
        use super::super::batch_class_lookup::named_component;
        let utf = |v: &str| v.encode_utf16().collect::<Vec<_>>();
        let names = BTreeSet::from([utf("java.lang.String")]);
        for (desc, visible) in [
            ("[I", true),
            ("[[D", true),
            ("[[Ljava.lang.String;", true),
            ("[Ljava.lang.invoke.LambdaForm$$BoomHidden0001;", false),
            ("[[Ljava.lang.invoke.LambdaForm$$BoomHidden0002;", false),
        ] {
            assert_eq!(
                named_component(&utf(desc))?.is_none_or(|base| names.contains(base)),
                visible
            );
        }
        for desc in ["V", "[V", "[L;", "[", "[[Lnope"] {
            assert!(named_component(&utf(desc)).is_err());
        }
        Ok(())
    }

    fn method(id: usize, name: &str, descriptor: &str, access: u16) -> MethodHeader {
        MethodHeader {
            id,
            name: name.into(),
            descriptor: descriptor.into(),
            access,
            code_sha256: Some("body".into()),
        }
    }
    fn locale_header(id: usize, name: &str, parent: &str, platform: bool) -> Header {
        let (loader, module) = if platform {
            ("platform", "jdk.localedata")
        } else {
            ("bootstrap", "java.base")
        };
        Header {
            schema: 1,
            class_id: id,
            origin: crate::bytecode::ClassOrigin {
                loader: loader.into(),
                binary_name: name.replace('/', "."),
                source_id: format!("jdk:{module}"),
                jar_entry: format!("{module}/{name}.class"),
                java_class_major: 65,
                sha256: "2".repeat(64),
                generated: None,
            },
            name: name.into(),
            access: 0x21,
            superclass: parent.into(),
            interfaces: vec![],
            fields: vec![],
            nest_host: None,
            nest_members: None,
            methods: vec![method(id * 10, "<init>", "()V", 1)],
            diagnostic: None,
            constants: Default::default(),
        }
    }

    #[test]
    fn locale_bundles_follow_transitive_jdk_parents_in_any_input_order() -> Result<()> {
        let mut scan = LocaleBundles::default();
        let base = LocaleBundles::BASE;
        let list = "java/util/ListResourceBundle";
        scan.capture(&locale_header(8, "p/Data_zz", "p/Parent", true))?;
        scan.capture(&locale_header(7, "p/Data_yy", list, true))?;
        let mut parent = locale_header(6, "p/Parent", list, true);
        parent.access |= 0x400;
        scan.capture(&parent)?;
        scan.capture(&locale_header(5, list, base, false))?;
        scan.capture(&locale_header(4, base, "java/lang/Object", false))?;
        scan.capture(&locale_header(3, "p/Provider", "java/lang/Object", true))?;
        assert_eq!(
            scan.finish()?,
            BTreeMap::from([(7, Ids::from([70])), (8, Ids::from([80]))])
        );
        Ok(())
    }

    #[test]
    fn locale_bundles_reject_ambiguous_ancestry_and_ignore_ineligible_constructors() -> Result<()> {
        let mut scan = LocaleBundles::default();
        let base = LocaleBundles::BASE;
        scan.capture(&locale_header(1, base, "java/lang/Object", false))?;
        let mut shadow = locale_header(2, "p/Data", base, true);
        shadow.origin.loader = "vanilla-application".into();
        scan.capture(&shadow)?;
        let mut other = locale_header(3, "p/Data", base, true);
        other.origin.source_id = "jdk:another.module".into();
        scan.capture(&other)?;
        let mut inaccessible = locale_header(4, "p/Data", base, true);
        inaccessible.methods[0].access = 2;
        scan.capture(&inaccessible)?;
        let mut missing = locale_header(5, "p/Absent", base, true);
        missing.methods[0].code_sha256 = None;
        scan.capture(&missing)?;
        let mut bad = locale_header(6, "p/Unparsed", base, true);
        bad.diagnostic = Some("unreadable".into());
        scan.capture(&bad)?;
        assert!(scan.finish()?.is_empty());

        let mut cycle = LocaleBundles::default();
        cycle.capture(&locale_header(2, "p/A", "p/B", true))?;
        cycle.capture(&locale_header(3, "p/B", "p/A", true))?;
        assert!(cycle.finish().is_err());
        let mut duplicate = LocaleBundles::default();
        duplicate.capture(&locale_header(2, "p/Data", base, true))?;
        assert!(
            duplicate
                .capture(&locale_header(3, "p/Data", base, true))
                .is_err()
        );
        assert!(
            LocaleBundles::default()
                .capture(&locale_header(4, base, "java/lang/Object", true))
                .is_err()
        );
        Ok(())
    }

    fn logging_types() -> (Header, Header) {
        let mut class = locale_header(3, "java/util/logging/LogManager", "java/lang/Object", false);
        class.origin.source_id = "jdk:java.logging".into();
        class.methods.push(method(
            31,
            "getLoggingMXBean",
            "()Ljava/util/logging/LoggingMXBean;",
            0x29,
        ));
        let mut iface = locale_header(
            8,
            "java/util/logging/LoggingMXBean",
            "java/lang/Object",
            false,
        );
        iface.origin.source_id = class.origin.source_id.clone();
        iface.access = 0x601;
        iface.methods.clear();
        (class, iface)
    }

    #[test]
    fn reflected_mxbean_slots_and_results_survive_shard_order_and_cache() -> Result<()> {
        let (log, iface) = logging_types();
        let mut memory = locale_header(
            6,
            "java/lang/management/MemoryMXBean",
            "java/lang/Object",
            false,
        );
        memory.origin.source_id = "jdk:java.management".into();
        memory.access = 0x601;
        memory.methods.clear();
        let mut factory = locale_header(
            5,
            "java/lang/management/ManagementFactory",
            "java/lang/Object",
            false,
        );
        factory.origin.source_id = memory.origin.source_id.clone();
        factory.methods.push(method(
            51,
            "getMemoryMXBean",
            "(I)Ljava/lang/management/MemoryMXBean;",
            9,
        ));
        factory.methods.push(method(
            52,
            "getMemoryMXBean",
            "()Ljava/lang/management/MemoryMXBean;",
            9,
        ));
        let mut beans = MxBeans::default();
        for h in [&log, &memory, &factory, &iface] {
            beans.capture(h)?;
        }
        let roots = Roots {
            mxbean_getters: beans.finish()?,
            ..Default::default()
        };
        let cache: Roots = serde_json::from_value(serde_json::to_value(&roots)?)?;
        assert_eq!(roots, cache);
        assert_eq!(cache.mxbean_getters.len(), 2);
        let t = &cache.mxbean_getters[&31];
        assert_eq!(
            (t.method, t.class_id, t.slot, t.result, t.modifiers),
            (31, 3, 1, 8, 0x29)
        );
        let t = &cache.mxbean_getters[&52];
        assert_eq!(
            (t.method, t.class_id, t.slot, t.result, t.modifiers),
            (52, 5, 2, 6, 9)
        );
        let mut seen = Ids::from([0, 31]);
        let mut needed = Ids::from([77]);
        cache.extend(&mut needed, &mut seen);
        assert_eq!(needed, Ids::from([77]));
        needed.clear();
        cache.extend(&mut needed, &mut seen);
        assert_eq!(needed, Ids::from([52]));
        needed.clear();
        cache.extend(&mut needed, &mut seen);
        assert!(needed.is_empty());
        Ok(())
    }

    #[test]
    fn reflected_mxbeans_require_trusted_public_static_zero_argument_factories() -> Result<()> {
        let invalid: &[fn(&mut Header)] = &[
            |h| h.origin.loader = "application".into(),
            |h| h.origin.source_id = "jdk:java.base".into(),
            |h| h.name = "java/util/logging/Other".into(),
            |h| h.access &= !1,
            |h| h.methods[1].access = 1,
            |h| h.methods[1].access = 0xa,
            |h| h.methods[1].access = 0x109,
            |h| h.methods[1].descriptor = "()Ljava/lang/Object;".into(),
            |h| h.methods[1].descriptor = "(I)Ljava/util/logging/LoggingMXBean;".into(),
            |h| h.methods[1].name = "getOtherMXBean".into(),
        ];
        for change in invalid {
            let (mut log, iface) = logging_types();
            change(&mut log);
            let mut beans = MxBeans::default();
            beans.capture(&iface)?;
            beans.capture(&log)?;
            assert!(beans.getters.is_empty());
            assert!(beans.finish().is_err());
        }
        Ok(())
    }

    #[test]
    fn reflected_mxbeans_reject_missing_bodies_interfaces_and_duplicate_ids() -> Result<()> {
        let (mut log, mut iface) = logging_types();
        let mut scan = MxBeans::default();
        scan.capture(&log)?;
        iface.access = 0x21;
        scan.capture(&iface)?;
        assert!(scan.finish().is_err());
        let mut scan = MxBeans::default();
        scan.capture(&log)?;
        assert!(scan.capture(&log).is_err());
        iface.access = 0x601;
        scan.capture(&iface)?;
        assert!(scan.capture(&iface).is_err());
        log.methods[1].code_sha256 = None;
        assert!(MxBeans::default().capture(&log).is_err());
        Ok(())
    }

    fn conversions() -> Header {
        let mut h = locale_header(4, VALUE_CONVERSIONS, "java/lang/Object", false);
        h.methods = conversion_signatures()
            .into_iter()
            .enumerate()
            .map(|(i, (name, desc))| method(100 + i, &name, &desc, 8))
            .collect();
        h
    }

    #[test]
    fn conversion_roots_preserve_wrapper_overloads_and_primitive_pairs() -> Result<()> {
        let mut h = conversions();
        for (name, desc) in [
            ("boxLong", "(J)Ljava/lang/Long;"),
            ("boxInteger", "(I)Ljava/lang/Integer;"),
            ("unboxCharacter", "(Ljava/lang/Character;)C"),
            ("unboxCharacter", "(Ljava/lang/Object;Z)C"),
            ("charToInt", "(C)I"),
            ("intToChar", "(I)C"),
            ("booleanToDouble", "(Z)D"),
            ("ignore", "(Ljava/lang/Object;)V"),
        ] {
            assert!(
                h.methods
                    .iter()
                    .any(|m| m.name == name && m.descriptor == desc)
            );
        }
        h.methods.reverse();
        h.methods.push(method(
            181,
            "ignore",
            "()Ljava/lang/invoke/MethodHandle;",
            9,
        ));
        h.methods.push(method(182, "longToLong", "(J)J", 8));
        let mut roots = Roots::default();
        roots.capture_conversions(&h)?;
        assert_eq!(roots.value_conversions, (100..181).collect());
        assert!(roots.capture_conversions(&h).is_err());
        let cached: Roots = serde_json::from_value(serde_json::to_value(&roots)?)?;
        let mut seen = Ids::from([0, 101]);
        let mut needed = Ids::from([1]);
        cached.extend(&mut needed, &mut seen);
        assert_eq!(needed, Ids::from([1]));
        needed.clear();
        cached.extend(&mut needed, &mut seen);
        assert_eq!(needed, (100..181).filter(|&i| i != 101).collect());
        needed.clear();
        cached.extend(&mut needed, &mut seen);
        assert!(needed.is_empty());
        Ok(())
    }

    #[test]
    fn conversion_scan_rejects_incomplete_or_untrusted_sources_atomically() {
        let invalid: &[fn(&mut Header)] = &[
            |h| h.name.push('X'),
            |h| h.origin.loader = "application".into(),
            |h| h.origin.source_id = "jdk:java.management".into(),
            |h| h.methods.last_mut().unwrap().descriptor = "(I)I".into(),
            |h| h.methods[1].access = 0,
            |h| h.methods[1].access = 0x108,
            |h| h.methods[1].code_sha256 = None,
            |h| h.methods[1].id = h.methods[0].id,
            |h| {
                h.methods
                    .push(method(200, "boxLong", "(J)Ljava/lang/Long;", 8))
            },
        ];
        for change in invalid {
            let mut h = conversions();
            change(&mut h);
            let mut roots = Roots::default();
            assert!(roots.capture_conversions(&h).is_err());
            assert!(roots.value_conversions.is_empty());
        }
    }

    fn random_provider() -> Header {
        let mut h = locale_header(8, "p/Provider", "java/security/SecureRandomSpi", false);
        h.methods.push(method(81, "<init>", RANDOM_CTOR, 1));
        h.methods.push(method(82, "<init>", "([B)V", 2));
        h
    }

    #[test]
    fn parameterized_random_constructor_is_a_lazy_verified_root() -> Result<()> {
        let h = random_provider();
        let mut roots = Roots::default();
        roots.capture_random_provider(&h)?;
        assert_eq!(roots.random_constructors, BTreeMap::from([(81, 8)]));
        let loaded: Roots = serde_json::from_slice(&serde_json::to_vec(&roots)?)?;
        let mut seen = Ids::from([0]);
        let mut needed = Ids::from([42]);
        loaded.extend(&mut needed, &mut seen);
        assert_eq!(needed, Ids::from([42]));
        needed.clear();
        loaded.extend(&mut needed, &mut seen);
        assert_eq!(needed, Ids::from([81]));
        needed.clear();
        loaded.extend(&mut needed, &mut seen);
        assert!(needed.is_empty());
        assert!(roots.capture_random_provider(&h).is_err());
        Ok(())
    }

    #[test]
    fn random_constructor_requires_bootstrap_spi_and_exact_public_signature() -> Result<()> {
        let mut roots = Roots::default();
        for change in [
            (|h: &mut Header| h.origin.loader = "vanilla-application".into()) as fn(&mut Header),
            |h| h.origin.source_id = "jdk:another.module".into(),
            |h| h.superclass = "java/lang/Object".into(),
            |h| h.access |= 0x400,
            |h| h.access |= 0x200,
            |h| h.methods[1].access = 4,
            |h| h.methods[1].name = "create".into(),
            |h| h.methods[1].descriptor = "(Ljava/lang/Object;)V".into(),
        ] {
            let mut h = random_provider();
            change(&mut h);
            roots.capture_random_provider(&h)?;
        }
        assert!(roots.random_constructors.is_empty());
        let mut missing = random_provider();
        missing.methods[1].code_sha256 = None;
        assert!(roots.capture_random_provider(&missing).is_err());
        let mut duplicate = random_provider();
        duplicate.methods.push(method(83, "<init>", RANDOM_CTOR, 1));
        assert!(roots.capture_random_provider(&duplicate).is_err());
        Ok(())
    }

    #[test]
    fn species_factories_require_a_concrete_static_method_and_the_exact_shape() -> Result<()> {
        let owner = "java/lang/invoke/BoundMethodHandle$Species_LJ";
        let desc = "(Ljava/lang/invoke/MethodType;Ljava/lang/invoke/LambdaForm;Ljava/lang/Object;J)Ljava/lang/invoke/BoundMethodHandle;";
        let factory = || method(83, "make", desc, 8);
        let mut roots = Roots::default();
        roots.species_factory("example/BoundMethodHandle$Species_LJ", &[factory()])?;
        assert!(roots.species_factories.is_empty());
        let mut no_code = factory();
        no_code.code_sha256 = None;
        for methods in [
            vec![method(83, "make", desc, 0)],
            vec![method(83, "make", desc, 0x108)],
            vec![method(83, "make", &desc.replace(";J)", ";I)"), 8)],
            vec![no_code],
            vec![factory(), factory()],
        ] {
            assert!(roots.species_factory(owner, &methods).is_err());
        }
        assert!(roots.species_factories.is_empty());
        roots.species_factory(owner, &[method(82, "make", "()V", 8), factory()])?;
        let mut seen = Ids::from([0]);
        let mut needed = Ids::new();
        roots.extend(&mut needed, &mut seen);
        assert_eq!(needed, Ids::from([83]));
        needed.clear();
        roots.extend(&mut needed, &mut seen);
        assert!(needed.is_empty());
        Ok(())
    }

    #[test]
    fn lookup_identity_does_not_cross_loader_or_hidden_boundaries() {
        assert!(addressable("bootstrap", false, "sun/nio/cs/GBK", 1));
        assert!(!addressable(
            "vanilla-application",
            false,
            "sun/nio/cs/GBK",
            1
        ));
        assert!(!addressable("platform", false, "sun/nio/cs/GBK", 1));
        assert!(!addressable("bootstrap", true, "hidden", 1));
        assert!(!addressable("bootstrap", false, "module-info", 0x8000));
    }
    #[test]
    fn cached_callbacks_must_match_the_runtime_table_length() -> Result<()> {
        let roots = Roots {
            callbacks: std::array::from_fn(|i| i + 1),
            ..Roots::default()
        };
        let mut cache = serde_json::to_value(&roots)?;
        assert_eq!(serde_json::from_value::<Roots>(cache.clone())?, roots);
        cache["callbacks"].as_array_mut().unwrap().push(0.into());
        assert!(serde_json::from_value::<Roots>(cache.clone()).is_err());
        cache["callbacks"]
            .as_array_mut()
            .unwrap()
            .truncate(roots.callbacks.len() - 1);
        assert!(serde_json::from_value::<Roots>(cache).is_err());
        Ok(())
    }

    #[test]
    fn initialization_and_public_default_construction_are_separate_edges() -> Result<()> {
        let mut r = Roots {
            callbacks: std::array::from_fn(|i| i + 100),
            ..Roots::default()
        };
        r.enums(
            "p/Choice",
            &[
                method(60, "values", "()[Lp/Choice;", 9),
                method(61, "values", "()[Lp/Other;", 9),
                method(62, "values", "(I)[Lp/Choice;", 9),
                method(63, "values", "()[Lp/Choice;", 1),
                method(64, "values", "()[Lp/Choice;", 0x109),
            ],
        )?;
        assert_eq!(r.enum_values, Ids::from([60]));
        r.methods(
            0x21,
            &[
                method(1, "<init>", "()V", 1),
                method(2, "<init>", "(I)V", 1),
                method(3, "other", "()V", 1),
            ],
        )?;
        assert!(r.initializers.is_empty());
        r.methods(
            0x401,
            &[
                method(4, "<init>", "()V", 1),
                method(5, "<clinit>", "()V", 8),
            ],
        )?;
        r.methods(1, &[method(6, "<init>", "()V", 2)])?;
        assert_eq!(r.initializers, Ids::from([5]));
        assert_eq!(r.constructors, Ids::from([1]));
        let mut seen = Ids::from([1, 8]);
        let mut needed = Ids::from([8]);
        r.extend(&mut needed, &mut seen);
        assert_eq!(needed, Ids::from([8]));
        needed.clear();
        r.extend(&mut needed, &mut seen);
        assert_eq!(needed, Ids::from([5]));
        needed.clear();
        r.extend(&mut needed, &mut seen);
        assert_eq!(needed, Ids::from(r.callbacks));
        needed.clear();
        r.extend(&mut needed, &mut seen);
        assert_eq!(needed, Ids::from([60]));
        needed.clear();
        r.extend(&mut needed, &mut seen);
        assert!(needed.is_empty());
        assert!(r.methods(1, &[method(7, "<clinit>", "()V", 0)]).is_err());
        Ok(())
    }
}
