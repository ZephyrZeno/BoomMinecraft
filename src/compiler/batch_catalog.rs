//! Nominal declarations and candidate Java layouts from verified IR payloads.
//! Plan IDs are compiler identities, never existing runtime table indices.
use super::{
    classfile::{Field, Method},
    hierarchy::{self, Metadata},
    translation_ir,
    types::ClassKey,
};
use crate::{
    bytecode::ClassOrigin,
    jdk_classes::{self, Packages},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Deserialize)]
pub struct MethodHeader {
    pub id: usize,
    pub name: String,
    pub descriptor: String,
    pub access: u16,
    pub code_sha256: Option<String>,
}
#[derive(Debug, Deserialize)]
pub struct Header {
    pub schema: u32,
    pub class_id: usize,
    pub origin: ClassOrigin,
    pub name: String,
    pub access: u16,
    pub superclass: String,
    pub interfaces: Vec<String>,
    pub fields: Vec<translation_ir::Field>,
    pub nest_host: Option<String>,
    pub nest_members: Option<Vec<String>>,
    pub methods: Vec<MethodHeader>,
    pub diagnostic: Option<String>,
    #[serde(default)]
    pub constants: TypeMentions,
}
#[derive(Debug, Default)]
pub struct TypeMentions(pub Vec<String>, pub bool);
impl<'de> Deserialize<'de> for TypeMentions {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Constants;
        #[derive(Deserialize)]
        struct Descriptor {
            descriptor: String,
        }
        #[derive(Deserialize)]
        struct Bootstrap {
            owner: String,
        }
        #[derive(Deserialize)]
        struct InvokeDynamic {
            descriptor: String,
            bootstrap: Bootstrap,
        }
        struct Mention(Option<String>, bool);
        impl<'de> Deserialize<'de> for Mention {
            fn deserialize<D: serde::Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                struct Value;
                impl<'de> serde::de::Visitor<'de> for Value {
                    type Value = Mention;
                    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                        f.write_str("a symbolic constant")
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> std::result::Result<Mention, A::Error> {
                        let Some(kind) = map.next_key::<String>()? else {
                            return Ok(Mention(None, false));
                        };
                        let mut lambda = false;
                        let value = match kind.as_str() {
                            "Class" => {
                                let name = map.next_value::<String>()?;
                                Some(if name.starts_with('[') {
                                    name
                                } else {
                                    format!("L{name};")
                                })
                            }
                            "InvokeDynamic" => {
                                let site = map.next_value::<InvokeDynamic>()?;
                                lambda =
                                    site.bootstrap.owner == "java/lang/invoke/LambdaMetafactory";
                                Some(site.descriptor)
                            }
                            "Field" | "Method" | "Handle" | "Dynamic" => {
                                Some(map.next_value::<Descriptor>()?.descriptor)
                            }
                            "MethodType" => Some(map.next_value::<String>()?),
                            _ => {
                                map.next_value::<serde::de::IgnoredAny>()?;
                                None
                            }
                        };
                        ensure_empty(&mut map)?;
                        Ok(Mention(value, lambda))
                    }
                }
                deserializer.deserialize_map(Value)
            }
        }
        fn ensure_empty<'de, A: serde::de::MapAccess<'de>>(
            map: &mut A,
        ) -> std::result::Result<(), A::Error> {
            if map.next_key::<serde::de::IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::custom("Extra symbolic constant variant"));
            }
            Ok(())
        }
        impl<'de> serde::de::Visitor<'de> for Constants {
            type Value = TypeMentions;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("symbolic constant map")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<TypeMentions, A::Error> {
                let mut values = BTreeSet::new();
                let mut lambda = false;
                while map.next_key::<serde::de::IgnoredAny>()?.is_some() {
                    let mention = map.next_value::<Mention>()?;
                    lambda |= mention.1;
                    if let Some(value) = mention.0 {
                        values.insert(value);
                    }
                }
                Ok(TypeMentions(values.into_iter().collect(), lambda))
            }
        }
        deserializer.deserialize_map(Constants)
    }
}
pub struct Node {
    pub id: usize,
    pub key: ClassKey,
    pub origin: ClassOrigin,
    pub access: u16,
    pub superclass: Option<usize>,
    pub interfaces: Vec<usize>,
    pub fields: Vec<Field>,
    pub methods: Vec<Method>,
    pub method_ids: Vec<usize>,
    pub nest_host: Option<String>,
    pub nest_members: Option<Vec<String>>,
    pub hierarchy_error: Option<String>,
}
pub struct Catalog {
    pub nodes: Vec<Node>,
    pub methods: usize,
    index: BTreeMap<ClassKey, usize>,
    packages: Packages,
    ancestors: Vec<BTreeSet<usize>>,
    missing_supertypes: BTreeMap<usize, MissingSupertype>,
    pub type_mentions: Vec<(String, String)>,
}

/// Present definitions from the symbolic owner through the class that
/// requested the unavailable parent, in defining-loader order.
#[derive(Debug)]
pub(super) struct MissingSupertype {
    pub path: Vec<usize>,
    pub name: String,
}

/// The class exists, but its superclass or interface graph could not be linked.
/// Keep this distinct from a missing constant, invalid opcode or access error.
#[derive(Debug)]
pub(super) struct UnlinkedHierarchy(String);

impl std::fmt::Display for UnlinkedHierarchy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnlinkedHierarchy {}

#[derive(Debug, Serialize)]
pub struct Layout {
    pub class_id: usize,
    pub defining_loader: String,
    pub name: String,
    pub source_sha256: String,
    pub candidate: Option<hierarchy::Layout>,
    pub static_fields: Vec<StaticField>,
    pub requires_vm_layout_contract: bool,
    pub runtime_abi_verified: bool,
    pub diagnostic: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct StaticField {
    pub declaring_field: usize,
    pub name: String,
    pub descriptor: String,
    pub access: u16,
    pub storage_bytes: usize,
    pub reference: bool,
}
pub fn vm_owned(name: &str) -> bool {
    matches!(
        name,
        "java/lang/String"
            | "java/lang/Class"
            | "java/lang/ModuleLayer"
            | "java/lang/reflect/Field"
            | "java/lang/reflect/Constructor"
    )
}
fn lookup(
    index: &BTreeMap<ClassKey, usize>,
    packages: &Packages,
    loader: &str,
    name: &str,
) -> Option<usize> {
    jdk_classes::lookup(packages, loader, name, |loader, name| {
        index
            .get(&ClassKey {
                loader: loader.into(),
                name: name.into(),
            })
            .copied()
    })
}
impl Catalog {
    pub fn new(headers: Vec<Header>) -> Result<Self> {
        let packages = jdk_classes::inferred_packages(headers.iter().map(|header| &header.origin))?;
        Self::with_packages(headers, packages)
    }
    pub fn with_packages(headers: Vec<Header>, mut packages: Packages) -> Result<Self> {
        for (package, owner) in jdk_classes::inferred_packages(headers.iter().map(|h| &h.origin))? {
            jdk_classes::add_package(&mut packages, package, owner)?;
        }
        ensure!(
            !headers.is_empty() && headers.len() <= 100_000,
            "Invalid nominal class count"
        );
        let mut index = BTreeMap::new();
        let mut methods = 0;
        for (id, header) in headers.iter().enumerate() {
            ensure!(
                header.class_id == id && header.schema == super::symbolic::SCHEMA,
                "Invalid IR class header identity"
            );
            ensure!(
                header.name == header.origin.binary_name.replace('.', "/"),
                "IR class name differs from source origin"
            );
            ensure!(
                matches!(
                    header.origin.loader.as_str(),
                    "bootstrap" | "platform" | "vanilla-application"
                ),
                "Additional defining loader policy is required"
            );
            ensure!(
                jdk_classes::is_system(&header.origin)
                    || header.origin.loader == "bootstrap"
                    || !header.name.starts_with("java/"),
                "Application java.* definition is forbidden"
            );
            let key = ClassKey {
                loader: header.origin.loader.clone(),
                name: header.name.clone(),
            };
            ensure!(
                index.insert(key, id).is_none(),
                "Duplicate defining-loader class identity"
            );
            for method in &header.methods {
                ensure!(
                    method.id == methods,
                    "Noncontiguous nominal method identities"
                );
                methods += 1;
            }
        }
        ensure!(methods <= 1_000_000, "Nominal method budget exceeded");
        let mut nodes = vec![];
        for header in &headers {
            let mut errors = vec![];
            if let Some(diagnostic) = &header.diagnostic {
                errors.push(format!("IR frontend: {diagnostic}"));
            }
            let superclass = if header.superclass.is_empty() {
                None
            } else {
                match lookup(&index, &packages, &header.origin.loader, &header.superclass) {
                    Some(parent) => Some(parent),
                    None => {
                        errors.push(format!("Definition required: {}", header.superclass));
                        None
                    }
                }
            };
            let mut interfaces = vec![];
            for name in &header.interfaces {
                match lookup(&index, &packages, &header.origin.loader, name) {
                    Some(parent) => interfaces.push(parent),
                    None => errors.push(format!("Definition required: {name}")),
                }
            }
            nodes.push(Node {
                id: header.class_id,
                key: ClassKey {
                    loader: header.origin.loader.clone(),
                    name: header.name.clone(),
                },
                origin: header.origin.clone(),
                access: header.access,
                superclass,
                interfaces,
                fields: header
                    .fields
                    .iter()
                    .map(|f| Field {
                        name: f.name.clone(),
                        descriptor: f.descriptor.clone(),
                        access: f.access,
                        constant_value: f.constant_value,
                    })
                    .collect(),
                methods: header
                    .methods
                    .iter()
                    .map(|m| Method {
                        name: m.name.clone(),
                        descriptor: m.descriptor.clone(),
                        access: m.access,
                        code: None,
                        line_numbers: vec![],
                        runtime_visible_annotations: vec![],
                    })
                    .collect(),
                method_ids: header.methods.iter().map(|m| m.id).collect(),
                nest_host: header.nest_host.clone(),
                nest_members: header.nest_members.clone(),
                hierarchy_error: (!errors.is_empty()).then(|| errors.join("; ")),
            });
        }
        for node in &mut nodes {
            if node.key.loader == "bootstrap" && node.key.name == "java/lang/Object" {
                if node.superclass.is_some() || node.access & 0x200 != 0 {
                    node.hierarchy_error = Some("Invalid bootstrap Object definition".into());
                }
            } else if node.superclass.is_none()
                && node.access & 0x8000 == 0
                && node.hierarchy_error.is_none()
            {
                node.hierarchy_error = Some("Non-Object class requires a superclass".into());
            }
        }
        let mut type_mentions = vec![];
        for header in &headers {
            for descriptor in header
                .constants
                .0
                .iter()
                .chain(header.fields.iter().map(|f| &f.descriptor))
                .chain(header.methods.iter().map(|m| &m.descriptor))
            {
                type_mentions.push((header.origin.loader.clone(), descriptor.clone()));
            }
        }
        let mut catalog = Self {
            ancestors: vec![BTreeSet::new(); nodes.len()],
            missing_supertypes: BTreeMap::new(),
            nodes,
            index,
            packages,
            methods,
            type_mentions,
        };
        let mut states = vec![0; catalog.nodes.len()];
        for id in 0..catalog.nodes.len() {
            let _ = catalog.build_ancestors(id, &mut states, 0);
        }
        for (id, state) in states.iter().enumerate() {
            if *state == 3
                && let Some(reason) = catalog.missing_parent_path(&headers, id)
            {
                catalog.missing_supertypes.insert(id, reason);
            }
        }
        Ok(catalog)
    }
    // Their methods are appended in (source class, constant pool index) order.
    pub(super) fn append_lambda(
        &mut self,
        class: &translation_ir::Class,
        host: usize,
        interface: usize,
    ) -> Result<()> {
        let id = self.nodes.len();
        let root = self.root_object()?;
        let owner = &self.nodes[host];
        let origin = class
            .origin
            .generated
            .as_ref()
            .context("Lambda provenance required")?;
        let key = ClassKey {
            loader: class.origin.loader.clone(),
            name: class.name.clone(),
        };
        ensure!(
            id < 100_000
                && self.methods + class.methods.len() <= 1_000_000
                && class.class_id == id
                && key.loader == owner.key.loader
                && class.origin.source_id == "boom:lambda-v1"
                && origin.generator == "boom-lambda"
                && origin.host_sha256 == owner.origin.sha256
                && origin.host_class == owner.key.name
                && !self.index.contains_key(&key)
                && class.superclass == "java/lang/Object"
                && class.access == 0x1030
                && class.interfaces == [self.nodes[interface].key.name.as_str()]
                && self.nodes[interface].access & 0x200 != 0
                && class
                    .methods
                    .iter()
                    .enumerate()
                    .all(|(i, m)| m.id == self.methods + i && m.diagnostic.is_none()),
            "Invalid synthetic lambda class identity"
        );
        let ancestors = self.ancestors(interface)?.clone();
        self.append_generated(class, key, root, vec![interface], ancestors)
    }

    pub(super) fn append_form(&mut self, class: &translation_ir::Class) -> Result<()> {
        let key = ClassKey {
            loader: class.origin.loader.clone(),
            name: class.name.clone(),
        };
        use super::{client_hidden, client_injected, client_service_lambda as service};
        if class.origin.source_id == super::client_proxy::SOURCE {
            return self.append_proxy(class, key);
        }
        let g = class
            .origin
            .generated
            .as_ref()
            .context("Missing hidden class origin")?;
        let mut interfaces = Vec::new();
        let mut ancestors = BTreeSet::new();
        let mut parent = self.root_object()?;
        let mut count = 2;
        let profile = match class.origin.source_id.as_str() {
            super::client_species::SOURCE => {
                use super::client_species as species;
                parent = species::parent(self, &class.origin)?;
                ancestors = self.ancestors(parent)?.clone();
                count = species::METHODS;
                class.access == 0x30
                    && class.origin.binary_name == key.name.replace('/', ".")
                    && self.find(&key.loader, &key.name).is_none()
            }
            client_hidden::SOURCE => {
                class.access == 0x30
                    && key.loader == "bootstrap"
                    && g.generator == client_hidden::GENERATOR
                    && key.name == client_hidden::alias(g.site)
            }
            client_injected::SOURCE => {
                class.access == client_injected::ACCESS
                    && key.loader == client_injected::LOADER
                    && g.generator == client_injected::GENERATOR
                    && key.name == client_injected::alias(&g.host_class, g.site)
            }
            service::SOURCE => {
                let (id, _) = super::client_reflection::member(
                    self,
                    service::INTERFACE,
                    "run",
                    service::RUN,
                    0x401,
                )?;
                interfaces.push(id);
                ancestors = self.ancestors(id)?.clone();
                class.access == service::ACCESS
                    && key.loader == client_injected::LOADER
                    && g.generator == service::GENERATOR
                    && key.name == service::alias(&g.host_class, g.site)
                    && self.nodes[id].access & 0x200 != 0
                    && class.interfaces == [service::INTERFACE]
            }
            _ => false,
        };
        ensure!(
            self.nodes.len() < 100_000
                && self.methods + class.methods.len() <= 1_000_000
                && class.class_id == self.nodes.len()
                && profile
                && g.site != 0
                && class.methods.len() == count
                && class.superclass == self.nodes[parent].key.name
                && class.interfaces.len() == interfaces.len()
                && !self.index.contains_key(&key)
                && class
                    .methods
                    .iter()
                    .enumerate()
                    .all(|(i, m)| m.id == self.methods + i
                        && m.body.is_some()
                        && m.diagnostic.is_none()),
            "Invalid hidden class identity"
        );
        self.append_generated(class, key, parent, interfaces, ancestors)
    }

    fn append_proxy(&mut self, class: &translation_ir::Class, key: ClassKey) -> Result<()> {
        use super::client_proxy;
        client_proxy::module(self, &class.origin)?;
        ensure!(
            self.nodes.len() < 100_000
                && self.methods + class.methods.len() <= 1_000_000
                && class.class_id == self.nodes.len()
                && self.find(&key.loader, &key.name).is_none()
                && class.origin.binary_name == key.name.replace('/', ".")
                && class.access == 0x11
                && class.superclass == client_proxy::PARENT
                && !class.interfaces.is_empty()
                && class.methods.len() == class.fields.len() + 3
                && class
                    .methods
                    .iter()
                    .enumerate()
                    .all(|(i, m)| m.id == self.methods + i
                        && m.body.is_some()
                        && m.diagnostic.is_none()),
            "Invalid generated proxy identity"
        );
        let parent = self.lookup(&key.loader, &class.superclass)?;
        ensure!(
            self.nodes[parent].origin.source_id == "jdk:java.base"
                && self.nodes[parent].origin.generated.is_none(),
            "Different Proxy superclass"
        );
        let mut ancestors = self.ancestors(parent)?.clone();
        let mut interfaces = Vec::new();
        let mut declared = BTreeSet::new();
        for name in &class.interfaces {
            let id = self.lookup(&key.loader, name)?;
            ensure!(
                self.nodes[id].access & 0x201 == 0x201 && self.nodes[id].origin.generated.is_none(),
                "Expected public proxy interface"
            );
            interfaces.push(id);
            declared.insert(id);
            declared.extend(self.ancestors(id)?);
        }
        for m in class.methods.iter().filter(|m| m.access == 0x11) {
            ensure!(
                declared
                    .iter()
                    .chain([&self.root_object()?])
                    .any(|&id| self.nodes[id].methods.iter().any(|d| d.name == m.name
                        && d.descriptor == m.descriptor
                        && d.access & 0x19 == 1)),
                "Undeclared proxy method {}",
                m.name
            );
        }
        ancestors.extend(declared);
        self.append_generated(class, key, parent, interfaces, ancestors)
    }

    fn append_generated(
        &mut self,
        class: &translation_ir::Class,
        key: ClassKey,
        root: usize,
        interfaces: Vec<usize>,
        mut ancestors: BTreeSet<usize>,
    ) -> Result<()> {
        let id = class.class_id;
        ancestors.extend([id, root]);
        let node = Node {
            id,
            key: key.clone(),
            origin: class.origin.clone(),
            access: class.access,
            superclass: Some(root),
            interfaces,
            fields: class
                .fields
                .iter()
                .map(|f| Field {
                    name: f.name.clone(),
                    descriptor: f.descriptor.clone(),
                    access: f.access,
                    constant_value: f.constant_value,
                })
                .collect(),
            methods: class
                .methods
                .iter()
                .map(|m| Method {
                    name: m.name.clone(),
                    descriptor: m.descriptor.clone(),
                    access: m.access,
                    code: None,
                    line_numbers: vec![],
                    runtime_visible_annotations: vec![],
                })
                .collect(),
            method_ids: class.methods.iter().map(|m| m.id).collect(),
            nest_host: None,
            nest_members: None,
            hierarchy_error: None,
        };
        for d in class
            .fields
            .iter()
            .map(|f| &f.descriptor)
            .chain(class.methods.iter().map(|m| &m.descriptor))
        {
            self.type_mentions.push((key.loader.clone(), d.clone()));
        }
        self.methods += node.method_ids.len();
        self.index.insert(key, id);
        self.ancestors.push(ancestors);
        self.nodes.push(node);
        Ok(())
    }

    pub(super) fn missing_supertype(&self, id: usize) -> Option<&MissingSupertype> {
        self.missing_supertypes.get(&id)
    }

    // Use the original names, including edges that could not get a nominal ID.
    // A diagnostic alone cannot distinguish malformed classes or ambiguous
    // failures from one unavailable definition.
    fn missing_parent_path(&self, headers: &[Header], mut id: usize) -> Option<MissingSupertype> {
        let mut path = Vec::new();
        loop {
            let h = &headers[id];
            if path.len() >= 128
                || path.contains(&id)
                || h.diagnostic.is_some()
                || h.origin.generated.is_some()
                || h.name == "java/lang/Object"
                || h.superclass.is_empty()
                || h.access & 0x8000 != 0
                || h.access & 0x410 == 0x410
                || (h.access & 0x200 != 0
                    && (h.access & 0x400 == 0 || h.superclass != "java/lang/Object"))
            {
                return None;
            }
            path.push(id);
            let mut failed = None;
            let mut seen = BTreeSet::new();
            for (index, name) in std::iter::once(&h.superclass)
                .chain(&h.interfaces)
                .enumerate()
            {
                if !seen.insert(name)
                    || name.split('/').any(str::is_empty)
                    || name.contains(['.', ';', '[', '\0'])
                {
                    return None;
                }
                let parent = self.find(&h.origin.loader, name);
                if let Some(parent) = parent {
                    let node = &self.nodes[parent];
                    if (node.access & 0x200 != 0) != (index != 0)
                        || (index == 0 && node.access & 0x10 != 0)
                        || (node.access & 1 == 0 && !self.same_package(id, parent).ok()?)
                    {
                        return None;
                    }
                    if node.hierarchy_error.is_none() {
                        continue;
                    }
                }
                if failed.replace((name, parent)).is_some() {
                    return None;
                }
            }
            match failed? {
                (_, Some(parent)) => id = parent,
                (name, None) => {
                    return Some(MissingSupertype {
                        path,
                        name: name.clone(),
                    });
                }
            }
        }
    }

    fn build_ancestors(&mut self, id: usize, states: &mut [u8], depth: usize) -> Result<()> {
        if states[id] == 2 {
            return Ok(());
        }
        if states[id] == 3 {
            bail!(
                "{}",
                self.nodes[id]
                    .hierarchy_error
                    .as_deref()
                    .unwrap_or("Incomplete hierarchy")
            )
        }
        let result = (|| -> Result<BTreeSet<usize>> {
            ensure!(
                depth < 128 && states[id] != 1,
                "Circular or excessive class hierarchy"
            );
            ensure!(
                self.nodes[id].hierarchy_error.is_none(),
                "{}",
                self.nodes[id].hierarchy_error.as_deref().unwrap_or("")
            );
            states[id] = 1;
            let interface = self.nodes[id].access & 0x200 != 0;
            ensure!(
                !interface || self.nodes[id].access & 0x410 == 0x400,
                "Interface must be abstract and non-final"
            );
            let mut ancestors = BTreeSet::from([id]);
            if let Some(parent) = self.nodes[id].superclass {
                ensure!(
                    self.nodes[parent].access & (0x200 | 0x10) == 0,
                    "Superclass is an interface or final class"
                );
                ensure!(
                    !interface
                        || (self.nodes[parent].key.loader == "bootstrap"
                            && self.nodes[parent].key.name == "java/lang/Object"),
                    "Interface superclass must be bootstrap Object"
                );
                self.build_ancestors(parent, states, depth + 1)?;
                ancestors.extend(self.ancestors[parent].iter().copied());
            }
            let mut seen = BTreeSet::new();
            for parent in self.nodes[id].interfaces.clone() {
                ensure!(
                    seen.insert(parent) && self.nodes[parent].access & 0x200 != 0,
                    "Invalid or duplicate superinterface"
                );
                self.build_ancestors(parent, states, depth + 1)?;
                ancestors.extend(self.ancestors[parent].iter().copied());
            }
            Ok(ancestors)
        })();
        match result {
            Ok(ancestors) => {
                self.ancestors[id] = ancestors;
                states[id] = 2;
                Ok(())
            }
            Err(error) => {
                states[id] = 3;
                self.nodes[id].hierarchy_error = Some(format!("{error:#}"));
                Err(error)
            }
        }
    }
    pub fn lookup(&self, loader: &str, name: &str) -> Result<usize> {
        let id = lookup(&self.index, &self.packages, loader, name)
            .with_context(|| format!("Definition required: {name} from {loader}"))?;
        self.class_view(id)?;
        Ok(id)
    }
    pub fn find(&self, loader: &str, name: &str) -> Option<usize> {
        lookup(&self.index, &self.packages, loader, name)
    }
    pub fn key(&self, id: usize) -> Result<&ClassKey> {
        Ok(&self.nodes.get(id).context("Invalid nominal class ID")?.key)
    }
    pub fn declared_method_id(&self, member: &hierarchy::Member) -> Result<usize> {
        self.nodes
            .get(member.owner)
            .and_then(|n| n.method_ids.get(member.index))
            .copied()
            .context("Invalid method declaration identity")
    }
    pub fn same_package(&self, left: usize, right: usize) -> Result<bool> {
        let a = self.key(left)?;
        let b = self.key(right)?;
        Ok(a.loader == b.loader
            && a.name.rsplit_once('/').map(|p| p.0) == b.name.rsplit_once('/').map(|p| p.0))
    }
    pub(super) fn nest_host(&self, id: usize) -> usize {
        let node = &self.nodes[id];
        // Application hidden classes request NESTMATE. Only the original lookup
        // may supply the nest, and its own NestHost must still be reciprocal.
        if super::client_injected::application_source(&node.origin.source_id) {
            return super::client_injected::host_id(self, node)
                .map(|lookup| self.nest_host(lookup))
                .unwrap_or(id);
        }
        let Some(name) = &node.nest_host else {
            return id;
        };
        let Some(candidate) = lookup(&self.index, &self.packages, &node.key.loader, name) else {
            return id;
        };
        if !self.same_package(id, candidate).unwrap_or(false) {
            return id;
        }
        if self.nodes[candidate]
            .nest_members
            .as_ref()
            .is_some_and(|m| m.contains(&node.key.name))
        {
            candidate
        } else {
            id
        }
    }
    pub fn accessible(
        &self,
        caller: usize,
        symbolic_owner: usize,
        member: &hierarchy::Member,
    ) -> Result<Option<usize>> {
        self.class_view(caller)?;
        self.class_view(symbolic_owner)?;
        let owner = member.owner;
        let flags = self.nodes[symbolic_owner].access;
        ensure!(
            flags & 1 != 0 || self.same_package(caller, symbolic_owner)?,
            "Class access requires a module/package check"
        );
        if member.access & 1 != 0 || caller == owner {
            return Ok(None);
        }
        if member.access & 2 != 0 {
            ensure!(
                self.same_package(caller, owner)?
                    && self.nest_host(caller) == self.nest_host(owner),
                "Private member is not in the caller's validated nest"
            );
            return Ok(None);
        }
        if self.same_package(caller, owner)? {
            return Ok(None);
        }
        ensure!(
            member.access & 4 != 0 && Metadata::assignable(self, caller, owner),
            "Member access is not permitted"
        );
        Ok((member.access & 8 == 0).then_some(caller))
    }
    pub(super) fn ancestors(&self, id: usize) -> Result<&BTreeSet<usize>> {
        self.class_view(id)?;
        Ok(&self.ancestors[id])
    }
    pub fn layouts(&self) -> Vec<Layout> {
        self.nodes
            .iter()
            .map(|node| {
                let layout = if node.access & (0x200 | 0x8000) == 0 {
                    Some(hierarchy::compact_layout(self, node.id))
                } else {
                    None
                };
                let (candidate, diagnostic) = match layout {
                    Some(Ok(layout)) => (Some(layout), None),
                    Some(Err(e)) => (None, Some(format!("{e:#}"))),
                    None => (None, node.hierarchy_error.clone()),
                };
                let mut static_fields = vec![];
                for (index, field) in node
                    .fields
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| f.access & 8 != 0)
                {
                    if let Ok(storage_bytes) = hierarchy::storage_bytes(&field.descriptor) {
                        static_fields.push(StaticField {
                            declaring_field: index,
                            name: field.name.clone(),
                            descriptor: field.descriptor.clone(),
                            access: field.access,
                            storage_bytes,
                            reference: field.descriptor.starts_with(['L', '[']),
                        });
                    }
                }
                Layout {
                    class_id: node.id,
                    defining_loader: node.key.loader.clone(),
                    name: node.key.name.clone(),
                    source_sha256: node.origin.sha256.clone(),
                    candidate,
                    static_fields,
                    requires_vm_layout_contract: node.key.loader == "bootstrap"
                        && vm_owned(&node.key.name),
                    runtime_abi_verified: false,
                    diagnostic,
                }
            })
            .collect()
    }
}
impl Metadata for Catalog {
    fn class_view(&self, id: usize) -> Result<(&ClassKey, u16, Option<usize>, &[usize])> {
        let node = self.nodes.get(id).context("Invalid nominal class ID")?;
        if let Some(error) = &node.hierarchy_error {
            bail!(UnlinkedHierarchy(error.clone()));
        }
        Ok((&node.key, node.access, node.superclass, &node.interfaces))
    }
    fn methods(&self, id: usize) -> Result<&[Method]> {
        self.class_view(id)?;
        Ok(&self.nodes[id].methods)
    }
    fn fields(&self, id: usize) -> Result<&[Field]> {
        self.class_view(id)?;
        Ok(&self.nodes[id].fields)
    }
    fn assignable(&self, from: usize, to: usize) -> bool {
        self.ancestors.get(from).is_some_and(|a| a.contains(&to))
    }
    fn root_object(&self) -> Result<usize> {
        self.lookup("bootstrap", "java/lang/Object")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn header(id: usize, name: &str, parent: &str, loader: &str) -> Header {
        Header {
            schema: 1,
            class_id: id,
            origin: ClassOrigin {
                loader: loader.into(),
                binary_name: name.replace('/', "."),
                source_id: "fixture".into(),
                jar_entry: format!("{name}.class"),
                java_class_major: 65,
                sha256: "a".repeat(64),
                generated: None,
            },
            name: name.into(),
            access: 1,
            superclass: parent.into(),
            interfaces: vec![],
            fields: vec![],
            nest_host: None,
            nest_members: None,
            methods: vec![],
            diagnostic: None,
            constants: TypeMentions::default(),
        }
    }
    #[test]
    fn service_lambda_keeps_its_nest_fields_and_interface_dispatch() -> Result<()> {
        use crate::compiler::{
            batch_classes, client_injected as injected, client_service_lambda as service,
        };
        let object = "java/lang/Object";
        let mut action = header(1, service::INTERFACE, object, "bootstrap");
        action.origin.source_id = "jdk:java.base".into();
        action.access = 0x601;
        action.methods.push(MethodHeader {
            id: 0,
            name: "run".into(),
            descriptor: service::RUN.into(),
            access: 0x401,
            code_sha256: None,
        });
        let host = header(2, "test/Caller", object, injected::LOADER);
        let mut c = Catalog::new(vec![header(0, object, "", "bootstrap"), action, host])?;
        let payload = service::tests::fixture(2);
        let (id, raw) = injected::split(&payload)?;
        let scope = injected::Host::read(&c, id)?;
        let mut class = service::parse(raw)?;
        let alias = service::alias(&scope.name, 1);
        class.rebind_hidden_self(&alias)?;
        let owner = &c.nodes[id].origin;
        let origin = ClassOrigin {
            loader: owner.loader.clone(),
            binary_name: alias.replace('/', "."),
            source_id: service::SOURCE.into(),
            jar_entry: "hidden/1.class".into(),
            java_class_major: class.major,
            sha256: crate::files::digest_bytes(raw).sha256,
            generated: Some(Box::new(crate::bytecode::GeneratedOrigin {
                generator: service::GENERATOR.into(),
                abi: 1,
                host_loader: owner.loader.clone(),
                host_class: scope.name,
                host_source_id: owner.source_id.clone(),
                host_sha256: owner.sha256.clone(),
                site: 1,
            })),
        };
        let mut ir = translation_ir::lower_hidden(class, 3, &origin, 1)?;
        ir.interfaces.clear();
        assert!(c.append_form(&ir).is_err());
        ir.interfaces.push(service::INTERFACE.into());
        c.append_form(&ir)?;
        assert_eq!(c.nest_host(3), 2);
        assert_eq!(batch_classes::module_source(&c, 3)?, "fixture");
        let layout = hierarchy::compact_layout(&c, 3)?;
        assert_eq!(layout.fields.len(), 2);
        assert_eq!((layout.fields[0].offset, layout.fields[1].offset), (0, 8));
        let run = hierarchy::resolve_method(&c, 1, "run", service::RUN, true)?;
        let hierarchy::Selection::Method { member } =
            hierarchy::select_method(&c, 3, 1, &run, true)?
        else {
            bail!("Missing service action dispatch");
        };
        assert_eq!(c.declared_method_id(&member)?, 2);
        c.nodes[2].origin.sha256 = "b".repeat(64);
        assert!(batch_classes::module_source(&c, 3).is_err());
        assert_eq!(c.nest_host(3), 3);
        Ok(())
    }

    #[test]
    fn compact_layout_and_member_rules_are_shared_with_original_linker() {
        let mut base = header(1, "p/Base", "java/lang/Object", "vanilla-application");
        base.fields = vec![translation_ir::Field {
            name: "x".into(),
            descriptor: "I".into(),
            access: 1,
            constant_value: None,
        }];
        let mut child = header(2, "p/Child", "p/Base", "vanilla-application");
        child.fields = vec![translation_ir::Field {
            name: "ref".into(),
            descriptor: "Ljava/lang/Object;".into(),
            access: 1,
            constant_value: None,
        }];
        let catalog = Catalog::new(vec![
            header(0, "java/lang/Object", "", "bootstrap"),
            base,
            child,
        ])
        .unwrap();
        let field = hierarchy::resolve_field(&catalog, 2, "x", "I").unwrap();
        assert_eq!(field.owner, 1);
        let base = hierarchy::compact_layout(&catalog, 1).unwrap();
        let child = hierarchy::compact_layout(&catalog, 2).unwrap();
        assert_eq!(base.fields[0].offset, 0);
        assert_eq!(child.fields[1].offset, 8);
        assert!(Metadata::assignable(&catalog, 2, 1));
    }
    #[test]
    fn missing_supertype_keeps_the_original_edge_and_defining_class() {
        let mut base = header(1, "p/Base", "java/lang/Object", "vanilla-application");
        base.interfaces.push("q/Absent".into());
        let catalog = Catalog::new(vec![
            header(0, "java/lang/Object", "", "bootstrap"),
            base,
            header(2, "p/Child", "p/Base", "vanilla-application"),
            header(3, "p/Direct", "p/NoParent", "vanilla-application"),
        ])
        .unwrap();
        let parent = catalog.missing_supertype(2).unwrap();
        assert_eq!(parent.name, "q/Absent");
        assert_eq!(parent.path, [2, 1]);
        assert_eq!(catalog.missing_supertype(3).unwrap().name, "p/NoParent");
        assert!(catalog.missing_supertype(0).is_none());
        assert!(catalog.lookup("vanilla-application", "p/Child").is_err());
    }
    #[test]
    fn ambiguous_or_invalid_hierarchies_cannot_become_missing_class_calls() {
        let mut ambiguous = header(1, "p/A", "p/Absent", "vanilla-application");
        ambiguous.interfaces.push("p/Other".into());
        let mut rejected = header(2, "p/B", "p/Absent", "vanilla-application");
        rejected.diagnostic = Some("Definition required: p/Absent".into());
        let mut wrong = header(3, "p/C", "p/Absent", "vanilla-application");
        wrong.interfaces.push("java/lang/Object".into());
        let catalog = Catalog::new(vec![
            header(0, "java/lang/Object", "", "bootstrap"),
            ambiguous,
            rejected,
            wrong,
            header(4, "p/D", "p/E", "vanilla-application"),
            header(5, "p/E", "p/D", "vanilla-application"),
            header(6, "p/F", "p/A", "vanilla-application"),
        ])
        .unwrap();
        for id in 1..=6 {
            assert!(catalog.class_view(id).is_err());
            assert!(catalog.missing_supertype(id).is_none());
        }
    }
    #[test]
    fn missing_and_circular_parents_do_not_become_object() {
        let catalog = Catalog::new(vec![
            header(0, "java/lang/Object", "", "bootstrap"),
            header(1, "p/A", "p/B", "vanilla-application"),
            header(2, "p/B", "p/A", "vanilla-application"),
            header(3, "p/Missing", "q/Absent", "vanilla-application"),
        ])
        .unwrap();
        for id in [1, 2, 3] {
            assert!(catalog.class_view(id).is_err());
            assert!(!Metadata::assignable(&catalog, id, 0));
        }
    }
}
