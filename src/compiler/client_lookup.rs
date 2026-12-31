//! Compilation roots for reflective lookup in the locked bootstrap loader.
//! Retaining an initialization record does not run its initializer. Only the
//! MASM lookup kernel can request initialization at the Java call site.
use super::{
    batch_catalog::{Header, MethodHeader},
    client_calls,
    client_graph::LinkInputs,
    client_process,
    translation_ir::Store,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use zip::ZipArchive;

type Ids = BTreeSet<usize>;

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
    pub early: [usize; EARLY.len()],
    pub initializers: Ids,
    pub constructors: Ids,
    pub enum_values: Ids,
    pub hidden_methods: Ids,
    pub holder_methods: Ids,
    pub variable_methods: Ids,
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
            early: [0; EARLY.len()],
            initializers: Ids::new(),
            constructors: Ids::new(),
            enum_values: Ids::new(),
            hidden_methods: Ids::new(),
            holder_methods: Ids::new(),
            variable_methods: Ids::new(),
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

impl Roots {
    // Reconstruct the same inventory on cold and cached launches. Reading the
    // headers checks the shard and individual payload digests at the same time.
    pub(super) fn read(store: &Store) -> Result<Self> {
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
                for m in &h.methods {
                    ensure!(m.id == next, "Noncontiguous lookup method ids");
                    next += 1;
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
                client_process::capture(&h, &mut callbacks)?;
                variables.capture(&h);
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
        result.variable_methods = variables.finish();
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
        }
        let mut named = Ids::new();
        let mut class_names = BTreeSet::new();
        let mut components = BTreeSet::new();
        client_calls::rows(zip, "names.jsonl", |row: Name| {
            if row.flags == 3 {
                ensure!(
                    !self.classes.contains_key(&row.type_id),
                    "Lookup array shadows class"
                );
                if let Some(base) = super::batch_class_lookup::named_component(&row.utf16)? {
                    components.insert(base.to_vec());
                }
            } else {
                ensure!(
                    row.flags == 1
                        && self.classes.contains_key(&row.type_id)
                        && named.insert(row.type_id)
                        && class_names.insert(row.utf16),
                    "Wrong or duplicate nameable class"
                );
            }
            Ok(())
        })?;
        ensure!(
            components.is_subset(&class_names),
            "Lookup array exposes an unavailable component"
        );
        ensure!(
            named.len() == self.classes.len(),
            "Missing bootstrap class name"
        );
        let mut actual = Ids::new();
        client_calls::rows(zip, "initializers.jsonl", |e: Entry| {
            // The shared state map can also hold hidden classes. They cannot
            // have a name in the lookup index above.
            ensure!(
                self.classes
                    .get(&e.class_id)
                    .is_none_or(|sha| sha == &e.source_sha256)
                    && link.defines(&format!("boom_class{}", e.class_id))
                    && actual.insert(e.class_id),
                "Invalid or duplicate bootstrap initialization entry"
            );
            Ok(())
        })?;
        for id in self.classes.keys() {
            ensure!(
                actual.contains(id)
                    && link.defines(&format!("boom_class{id}"))
                    && link.defines(&format!("boom_t{id}")),
                "Missing bootstrap initialization record for class {id}"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            callbacks: std::array::from_fn(|i| i + 9),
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
