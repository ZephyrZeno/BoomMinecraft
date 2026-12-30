//! Lower the original ObjectMethods call sites selected by the client.
//! The class-file Record attribute, field handles and bootstrap display
//! names have different roles. In particular the names can be unobfuscated.
use super::{
    batch_catalog::Catalog,
    batch_compile::{ASSEMBLY_BODY_BUDGET, AssemblyBodies, Symbols, write_unit},
    batch_literals::StringShape,
    batch_types::Binding,
    classfile::{ClassFile, DynamicSite, MethodHandle},
    client_calls,
    client_graph::LinkInputs,
    client_metadata::{Group, assemble},
    client_record_asm,
    original_replay::ReplaySession,
    records::{BOOTSTRAP, BOOTSTRAP_OWNER},
    symbolic::Constant,
    translation_ir::Class,
};
use crate::files;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Cursor, Write},
    path::Path,
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

type Ids = BTreeSet<usize>;
type Names = BTreeSet<String>;
const DIR: &str = "record-methods";
// This lowering is specific to the ObjectMethods implementation in the
// locked JDK. A new implementation needs a fresh semantics check.
const PROFILE: &str = "f722d91fd5acd7c81d2c021904a5deb19d3fc28961997e191474c6b3c028cae8";

#[derive(Default)]
pub(super) struct Requests {
    pending: BTreeMap<usize, Vec<(Binding, String)>>,
    sites: BTreeMap<String, Site>,
}
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Target {
    pub owner: usize,
    pub method: usize,
}
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Component {
    pub field_id: usize,
    pub getter: MethodHandle,
    pub target: Option<Target>,
}
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Site {
    pub label: String,
    pub caller_class: usize,
    pub caller_methods: Ids,
    pub class_sha256: String,
    pub constant: u16,
    pub opcode: u8,
    pub source: DynamicSite,
    pub simple_name: String,
    pub display_names: Vec<Vec<u16>>,
    pub components: Vec<Component>,
    pub assembly_unit: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    pub owner: usize,
    string_class: usize,
    profile: String,
    bootstrap: usize,
    initializer: usize,
    group: Group,
}

pub(super) fn recognizes(b: &Binding) -> bool {
    b.kind == "invokedynamic"
        && b.protocol
            .as_deref()
            .is_some_and(|s| s.starts_with("java/lang/runtime/ObjectMethods."))
}

fn lookup(
    catalog: &Catalog,
    owner: &str,
    name: &str,
    descriptor: &str,
    flags: u16,
) -> Result<Target> {
    let id = catalog.lookup("bootstrap", owner)?;
    let node = &catalog.nodes[id];
    ensure!(
        node.origin.source_id == "jdk:java.base" && node.origin.generated.is_none(),
        "Unverified JDK record target"
    );
    let index = node
        .methods
        .iter()
        .position(|m| m.name == name && m.descriptor == descriptor && m.access == flags)
        .with_context(|| format!("Missing record target {owner}.{name}{descriptor}"))?;
    Ok(Target {
        owner: id,
        method: node.method_ids[index],
    })
}

fn conversion(op: &str, desc: &str) -> Result<Option<(&'static str, &'static str, &'static str)>> {
    let string = "java/lang/String";
    let objects = "java/util/Objects";
    Ok(match (op, desc) {
        ("toString", "D") => Some((string, "valueOf", "(D)Ljava/lang/String;")),
        ("toString", "F") => Some((string, "valueOf", "(F)Ljava/lang/String;")),
        (_, "B" | "Z" | "S" | "C" | "I" | "F" | "J" | "D") => None,
        (_, d) if d.starts_with(['L', '[']) => Some(match op {
            "toString" => (string, "valueOf", "(Ljava/lang/Object;)Ljava/lang/String;"),
            "hashCode" => (objects, "hashCode", "(Ljava/lang/Object;)I"),
            "equals" => (objects, "equals", "(Ljava/lang/Object;Ljava/lang/Object;)Z"),
            _ => bail!("Unsupported record operation"),
        }),
        _ => bail!("Invalid record field descriptor {desc}"),
    })
}

fn display_names(names: &[u16], count: usize) -> Result<Vec<Vec<u16>>> {
    // ObjectMethods splits on ';' and discards trailing empty strings.
    // Preserve UTF-16 code units even for isolated surrogate code units.
    let mut parts = names
        .split(|u| *u == b';' as u16)
        .map(<[u16]>::to_vec)
        .collect::<Vec<_>>();
    while parts.last().is_some_and(Vec::is_empty) {
        parts.pop();
    }
    ensure!(parts.len() == count, "Wrong record display name count");
    Ok(parts)
}

fn validate_site(site: &DynamicSite, host: &str, count: usize) -> Result<()> {
    let suffix = match site.name.as_str() {
        "equals" => "Ljava/lang/Object;)Z",
        "hashCode" => ")I",
        "toString" => {
            // boom_java_concat accepts at most 200 argument slots per pool.
            ensure!(count <= 200, "Record display exceeds the concat pool limit");
            ")Ljava/lang/String;"
        }
        _ => bail!("Unexpected ObjectMethods operation"),
    };
    let b = &site.bootstrap;
    ensure!(
        b.reference_kind == 6
            && !b.interface
            && b.owner == BOOTSTRAP_OWNER
            && b.name == "bootstrap"
            && b.descriptor == BOOTSTRAP
            && site.arguments.len() == count + 2
            && count <= 255
            && site.descriptor == format!("(L{host};{suffix}"),
        "Invalid record bootstrap or call descriptor"
    );
    Ok(())
}

impl Requests {
    pub(super) fn add(&mut self, b: &Binding, sha: &str) {
        self.pending
            .entry(b.caller_class)
            .or_default()
            .push((b.clone(), sha.into()));
    }
    pub(super) fn callers(&self) -> impl Iterator<Item = usize> + '_ {
        self.pending.keys().copied()
    }
    pub(super) fn owner(&self, session: &ReplaySession<'_>) -> Result<Option<usize>> {
        if self.pending.is_empty() {
            return Ok(None);
        }
        Ok(Some(
            session.catalog().lookup("bootstrap", BOOTSTRAP_OWNER)?,
        ))
    }

    pub(super) fn capture(
        &mut self,
        session: &ReplaySession<'_>,
        class: &Class,
        raw: &ClassFile,
        fields: &mut Ids,
    ) -> Result<()> {
        let cid = class.class_id;
        let Some(requests) = self.pending.remove(&cid) else {
            return Ok(());
        };
        let catalog = session.catalog();
        let host = &catalog.nodes[cid];
        ensure!(
            raw.name == class.name
                && raw.access & 0x610 == 0x10
                && raw.super_name == "java/lang/Record"
                && raw.record_components == class.record_components
                && class.origin.sha256 == host.origin.sha256,
            "Invalid record owner {}",
            class.name
        );
        let specs = raw
            .record_components
            .as_ref()
            .context("Missing Record attribute")?;
        for (b, sha) in requests {
            let cp = b.constant;
            let source = raw.dynamic_site(cp)?;
            validate_site(&source, &raw.name, specs.len())?;
            ensure!(
                b.opcode == 186
                    && b.descriptor == source.descriptor
                    && b.protocol == Some(format!("{BOOTSTRAP_OWNER}.bootstrap{BOOTSTRAP}"))
                    && sha == class.origin.sha256
                    && class.methods.iter().any(|m| m.id == b.caller_method)
                    && matches!(class.constants.get(&cp),Some(Constant::InvokeDynamic(s)) if s==&source)
                    && raw.constant_class(source.arguments[0])? == raw.name,
                "Record call differs from original class"
            );
            if let Some(site) = self.sites.get_mut(&b.label) {
                ensure!(
                    site.source == source && site.class_sha256 == sha,
                    "Conflicting record source"
                );
                site.caller_methods.insert(b.caller_method);
                continue;
            }
            let names = raw
                .string_literal(source.arguments[1])?
                .context("Missing record names")?;
            let display_names = if source.name == "toString" {
                display_names(&names, specs.len())?
            } else {
                vec![]
            };
            let simple_name = raw
                .inner_simple_name
                .clone()
                .unwrap_or_else(|| raw.name.rsplit('/').next().unwrap().into());
            let mut components = Vec::new();
            for ((name, desc), &arg) in specs.iter().zip(&source.arguments[2..]) {
                let getter = raw.method_handle(arg)?;
                ensure!(
                    getter.reference_kind == 1
                        && !getter.interface
                        && getter.owner == raw.name
                        && getter.name == *name
                        && getter.descriptor == *desc,
                    "Mismatched record getter in {}",
                    class.name
                );
                let index = raw
                    .field_info
                    .iter()
                    .position(|f| {
                        f.name == *name && f.descriptor == *desc && f.access & 0x18 == 0x10
                    })
                    .context("Missing final record instance field")?;
                ensure!(
                    host.fields.get(index).is_some_and(|f| f.name == *name
                        && f.descriptor == *desc
                        && f.access == raw.field_info[index].access),
                    "Different record field catalog"
                );
                let field_id = session.universe().field_ids[cid] + index;
                fields.insert(field_id);
                let target = conversion(&source.name, desc)?
                    .map(|(o, n, d)| lookup(catalog, o, n, d, 9))
                    .transpose()?;
                components.push(Component {
                    field_id,
                    getter,
                    target,
                });
            }
            self.sites.insert(
                b.label.clone(),
                Site {
                    label: b.label,
                    caller_class: cid,
                    caller_methods: Ids::from([b.caller_method]),
                    class_sha256: sha,
                    constant: cp,
                    opcode: b.opcode,
                    source,
                    simple_name,
                    display_names,
                    components,
                    assembly_unit: 0,
                },
            );
        }
        Ok(())
    }

    pub(super) fn build(
        mut self,
        session: &ReplaySession<'_>,
        shape: &StringShape,
        dir: &Path,
        link: &LinkInputs,
    ) -> Result<Option<Manifest>> {
        ensure!(self.pending.is_empty(), "Unvisited record class");
        let required = link.unresolved();
        self.sites.retain(|k, _| required.contains(k));
        if self.sites.is_empty() {
            return Ok(None);
        }
        let catalog = session.catalog();
        let bsm = lookup(catalog, BOOTSTRAP_OWNER, "bootstrap", BOOTSTRAP, 0x89)?;
        let owner = bsm.owner;
        ensure!(
            catalog.nodes[owner].origin.sha256 == PROFILE,
            "Unsupported JDK ObjectMethods implementation"
        );
        let initializer = lookup(catalog, BOOTSTRAP_OWNER, "<clinit>", "()V", 8)?.method;
        let mut bodies = AssemblyBodies::new(ASSEMBLY_BODY_BUDGET);
        for site in self.sites.values_mut() {
            site.assembly_unit = bodies.push(&client_record_asm::body(site, owner, shape));
        }
        let dir = dir.join(DIR);
        fs::create_dir_all(&dir)?;
        let symbols = Symbols::new()?;
        let mut units = vec![];
        for (id, part) in bodies.parts.into_iter().enumerate() {
            units.push(write_unit(
                &symbols,
                &dir.join(format!("{id:04}.asm")),
                id,
                &part,
                false,
            )?);
        }
        let path = dir.join("index.zip");
        let mut temp = tempfile::NamedTempFile::new_in(&dir)?;
        {
            let mut zip = ZipWriter::new(temp.as_file_mut());
            zip.start_file(
                "sites.jsonl",
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated),
            )?;
            for site in self.sites.values() {
                serde_json::to_writer(&mut zip, site)?;
                zip.write_all(b"\n")?;
            }
            zip.finish()?;
        }
        temp.persist(&path).map_err(|e| e.error)?;
        Ok(Some(Manifest {
            owner,
            string_class: shape.class_id,
            profile: PROFILE.into(),
            bootstrap: bsm.method,
            initializer,
            group: assemble(&dir, files::digest(&path)?, units)?,
        }))
    }
}

impl Manifest {
    pub(super) fn inspect(
        &self,
        dir: &Path,
        link: &mut LinkInputs,
        requested: &Names,
        seen: &mut Names,
    ) -> Result<usize> {
        let (index, defs, refs) = self.group.objects(&dir.join(DIR), "index.zip", link)?;
        let mut zip = ZipArchive::new(Cursor::new(index))?;
        ensure!(
            self.profile == PROFILE
                && self.bootstrap != self.initializer
                && link.defines(&format!("boom_m{}_body", self.initializer)),
            "Missing record bootstrap initializer"
        );
        let mut expected = Names::new();
        let mut imports =
            Names::from([format!("boom_class{}", self.owner), "boom_heap_ptr".into()]);
        let mut runtime = Names::from([
            "boom_heap_contains".into(),
            "boom_object_check".into(),
            "boom_class_ensure32".into(),
        ]);
        client_calls::rows(&mut zip, "sites.jsonl", |s: Site| {
            ensure!(
                requested.contains(&s.label)
                    && seen.insert(s.label.clone())
                    && s.opcode == 186
                    && s.constant != 0
                    && s.label == client_calls::label(s.caller_class, s.constant, s.opcode)
                    && !s.caller_methods.is_empty()
                    && s.caller_methods
                        .iter()
                        .all(|m| link.defines(&format!("boom_m{m}_body")))
                    && s.class_sha256.len() == 64
                    && s.class_sha256.bytes().all(|c| c.is_ascii_hexdigit())
                    && s.assembly_unit < self.group.unit_count(),
                "Unrequested or invalid client record call {}",
                s.label
            );
            let host = s
                .source
                .descriptor
                .strip_prefix("(L")
                .and_then(|d| d.split_once(';'))
                .context("Invalid record descriptor")?
                .0;
            validate_site(&s.source, host, s.components.len())?;
            let op = s.source.name.as_str();
            imports.insert(format!("boom_layout{}", s.caller_class));
            if op == "equals" {
                imports.insert(format!("boom_t{}", s.caller_class));
                imports.insert("boom_runtime_type_map".into());
                runtime.insert("boom_runtime_instanceof".into());
            }
            if op == "toString" {
                ensure!(
                    s.components.len() == s.display_names.len(),
                    "Wrong record display names"
                );
                imports.insert(format!("boom_layout{}", self.string_class));
                runtime.insert("boom_java_concat".into());
            }
            for f in s.components {
                ensure!(
                    f.getter.owner == host
                        && f.getter.reference_kind == 1
                        && !f.getter.interface
                        && conversion(op, &f.getter.descriptor)?.is_some() == f.target.is_some(),
                    "Invalid record field or method"
                );
                imports.insert(format!("boom_field_map{}", f.field_id));
                if let Some(t) = f.target {
                    imports.insert(format!("boom_class{}", t.owner));
                    imports.insert(format!("boom_m{}", t.method));
                    ensure!(
                        link.defines(&format!("boom_m{}_body", t.method)),
                        "Missing record helper {}",
                        t.method
                    );
                }
            }
            expected.insert(s.label);
            Ok(())
        })?;
        ensure!(
            !defs.is_empty() && expected == defs,
            "Different record adapter definitions"
        );
        for name in &imports {
            ensure!(
                link.defines(name),
                "Missing record class, method or field {name}"
            );
        }
        imports.extend(runtime);
        ensure!(refs == imports, "Different record adapter imports");
        let n = defs.len();
        link.extend(defs, refs)?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_labels_are_utf16_and_independent_of_getter_names() -> Result<()> {
        let names = [0x4e2d, 59, 0xd800, 59, 59];
        assert_eq!(display_names(&names, 2)?, [vec![0x4e2d], vec![0xd800]]);
        assert!(display_names(&names, 1).is_err());
        assert!(display_names(&[], 0)?.is_empty());
        Ok(())
    }
    #[test]
    fn only_static_bootstrap_with_exact_record_owner_and_arity_is_accepted() {
        let mut s = DynamicSite {
            name: "equals".into(),
            descriptor: "(Lx;Ljava/lang/Object;)Z".into(),
            bootstrap: MethodHandle {
                reference_kind: 6,
                interface: false,
                owner: BOOTSTRAP_OWNER.into(),
                name: "bootstrap".into(),
                descriptor: BOOTSTRAP.into(),
            },
            arguments: vec![2, 3, 4],
        };
        assert!(validate_site(&s, "x", 1).is_ok());
        assert!(validate_site(&s, "x", 0).is_err());
        assert!(validate_site(&s, "y", 1).is_err());
        s.bootstrap.reference_kind = 5;
        assert!(validate_site(&s, "x", 1).is_err());
    }
    #[test]
    fn oversized_display_is_rejected_before_it_reaches_the_runtime() {
        let mut s = DynamicSite {
            name: "toString".into(),
            descriptor: "(Lx;)Ljava/lang/String;".into(),
            bootstrap: MethodHandle {
                reference_kind: 6,
                interface: false,
                owner: BOOTSTRAP_OWNER.into(),
                name: "bootstrap".into(),
                descriptor: BOOTSTRAP.into(),
            },
            arguments: vec![1; 202],
        };
        assert!(validate_site(&s, "x", 200).is_ok());
        s.arguments.push(2);
        assert!(validate_site(&s, "x", 201).is_err());
    }
    #[test]
    fn object_and_floating_helpers_match_the_source_operation() -> Result<()> {
        assert_eq!(
            conversion("toString", "F")?.unwrap().2,
            "(F)Ljava/lang/String;"
        );
        assert_eq!(
            conversion("toString", "D")?.unwrap().2,
            "(D)Ljava/lang/String;"
        );
        assert_eq!(conversion("hashCode", "[I")?.unwrap().1, "hashCode");
        assert_eq!(
            conversion("equals", "Ljava/lang/String;")?.unwrap().1,
            "equals"
        );
        assert_eq!(conversion("equals", "D")?, None);
        assert!(conversion("hashCode", "V").is_err());
        Ok(())
    }
}
