//! Reflection over the same class, method and layout identities as ordinary
//! client dispatch. The index records declarations even when a body is absent.
//! Reading metadata never loads a class or executes a constructor.
use super::{
    batch_catalog::Catalog,
    batch_class_bootstrap::{Method, native_adapter},
    batch_class_state,
    batch_compile::{Symbols, write_unit},
    batch_metadata::{self, PRIMITIVES},
    batch_types::Universe,
    classfile::{ClassAttributes, ClassFile, ReflectionMetadata},
    client_calls, client_class_attributes as attributes, client_constant_pool, client_fields,
    client_graph::LinkInputs,
    client_interfaces, client_invoke,
    client_metadata::{AssemblyPass, Group},
    client_methods, client_natives, client_nesting,
    original_replay::ReplaySession,
    symbolic::{JavaType, MethodType},
    translation_ir::Store,
};
use crate::files;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    io::{Cursor, Write as _},
    path::Path,
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

pub(super) const GROUP: &str = "reflection";
const CLASS: &str = "java/lang/Class";
const CONSTRUCTOR: &str = "java/lang/reflect/Constructor";
const WRAPPER: &str = "java/lang/reflect/InvocationTargetException";
const CTOR_INIT: &str =
    "(Ljava/lang/Class;[Ljava/lang/Class;[Ljava/lang/Class;IILjava/lang/String;[B[B)V";
const WRAP_INIT: &str = "(Ljava/lang/Throwable;)V";
const NEW: &str = "(Ljava/lang/reflect/Constructor;[Ljava/lang/Object;)Ljava/lang/Object;";
pub(super) type Spec = (&'static str, &'static str, &'static str, u16, u32);
const ERROR: &str = "java/lang/IllegalArgumentException";
const ERROR_INIT: &str = "(Ljava/lang/String;)V";
pub(super) fn specs() -> impl Iterator<Item = Spec> {
    SPECS
        .into_iter()
        .chain(client_fields::SPECS)
        .chain(client_nesting::SPECS)
        .chain([client_interfaces::SPEC])
        .chain(attributes::SPECS)
        .chain(client_invoke::SPECS)
        .chain(client_constant_pool::SPECS)
}
const SPECS: [Spec; 6] = [
    (
        CLASS,
        "getDeclaredConstructors0",
        "(Z)[Ljava/lang/reflect/Constructor;",
        0x102,
        0,
    ),
    (
        "jdk/internal/reflect/Reflection",
        "getClassAccessFlags",
        "(Ljava/lang/Class;)I",
        0x109,
        0,
    ),
    (CLASS, "getModifiers", "()I", 0x101, 1),
    (
        "jdk/internal/reflect/DirectConstructorHandleAccessor$NativeAccessor",
        "newInstance0",
        NEW,
        0x10a,
        0,
    ),
    (
        "jdk/internal/reflect/NativeConstructorAccessorImpl",
        "newInstance0",
        NEW,
        0x10a,
        0,
    ),
    (
        CLASS,
        "getDeclaredMethods0",
        "(Z)[Ljava/lang/reflect/Method;",
        0x102,
        0,
    ),
];
pub(super) const BOXES: [&str; 8] = [
    "java/lang/Boolean",
    "java/lang/Byte",
    "java/lang/Character",
    "java/lang/Short",
    "java/lang/Integer",
    "java/lang/Long",
    "java/lang/Float",
    "java/lang/Double",
];
const PAGE: usize = 4096;

#[derive(Default)]
pub(super) struct Sources {
    access: BTreeMap<usize, u32>,
    declarations: BTreeMap<(usize, usize), ReflectionMetadata>,
    methods: client_methods::Attributes,
    fields: client_fields::Attributes,
    pub(super) sensitive: BTreeSet<(usize, usize)>,
    pools: client_constant_pool::Sources,
    nesting: client_nesting::Sources,
    attributes: BTreeMap<usize, ClassAttributes>,
    permitted: BTreeMap<usize, Vec<attributes::Candidate>>,
}
fn flags(raw: u16, inner: Option<u16>) -> u32 {
    u32::from(raw) | (u32::from(inner.unwrap_or(raw) & !0x20) << 16)
}
fn array_flags(element: u32) -> u32 {
    (element & 0x70000) | 0x4100000
}
impl Sources {
    pub(super) fn capture(
        &mut self,
        session: &ReplaySession<'_>,
        id: usize,
        source: &ClassFile,
    ) -> Result<()> {
        self.fields
            .capture(session.catalog(), session.universe(), id, source)?;
        self.pools.capture(session, id, source)?;
        self.nesting.capture(session.catalog(), id, source);
        if let Some(names) = &source.permitted_subclasses {
            let catalog = session.catalog();
            let loader = &catalog.nodes[id].key.loader;
            let entries = names
                .iter()
                .map(|(slot, name)| attributes::Candidate {
                    constant: *slot,
                    name: name.clone(),
                    target: if name.starts_with('[') {
                        None
                    } else {
                        catalog.find(loader, name)
                    },
                })
                .collect();
            self.permitted.insert(id, entries);
        }
        if source.attributes != ClassAttributes::default() {
            self.attributes.insert(id, source.attributes.clone());
        }
        ensure!(
            self.access
                .insert(id, flags(source.access, source.inner_access))
                .is_none(),
            "Duplicate reflection source"
        );
        for (slot, m) in source.methods.iter().enumerate() {
            if m.name == "<init>" {
                ensure!(
                    m.access & 0x508 == 0 && m.code.is_some(),
                    "Invalid constructor flags or missing Code"
                );
                self.declarations
                    .insert((id, slot), source.reflection_metadata(slot)?.clone());
            } else if m.name != "<clinit>" {
                if m.runtime_visible_annotations
                    .iter()
                    .any(|s| s == "Ljdk/internal/reflect/CallerSensitive;")
                {
                    self.sensitive.insert((id, slot));
                }
                self.methods
                    .capture(id, slot, source.reflection_metadata(slot)?);
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    class_id: usize,
    slot: usize,
    method: usize,
    modifiers: u16,
    descriptor: String,
    parameters: Vec<usize>,
    exceptions: Vec<usize>,
    metadata: ReflectionMetadata,
    unavailable_type: Option<String>,
    callable: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Header {
    pub(super) error: usize,
    pub(super) error_init: usize,
    invocations: usize,
    pools: client_constant_pool::Summary,
    pub(super) classes: usize,
    pub(super) capacity: usize,
    rows: usize,
    constructor: usize,
    constructor_init: usize,
    pub(super) wrapper: usize,
    pub(super) wrapper_init: usize,
    clazz_offset: usize,
    slot_offset: usize,
    pub(super) class_array: usize,
    constructor_array: usize,
    object_array: usize,
    pub(super) method: usize,
    method_init: usize,
    method_array: usize,
    method_table: client_methods::Summary,
    field_table: client_fields::Summary,
}

// Rows use 32-bit offsets into a byte-addressed, four-byte-aligned data area.
// An unresolved parameter is a diagnostic, never an empty parameter list.
fn pack(e: &Entry, bytes: &mut Vec<u8>) -> Result<[u32; 8]> {
    let mut words = [0u32; 8];
    words[0] = e.slot.try_into()?;
    words[1] = u32::from(e.modifiers);
    words[2] = e.parameters.len().try_into()?;
    words[3] = e.exceptions.len().try_into()?;
    if e.unavailable_type.is_some() {
        words[4] = u32::MAX;
        return Ok(words);
    }
    words[4] = bytes.len().try_into()?;
    for &id in e.parameters.iter().chain(&e.exceptions) {
        bytes.extend_from_slice(&u32::try_from(id)?.to_le_bytes());
    }
    if let Some(signature) = &e.metadata.signature {
        for c in signature.encode_utf16() {
            bytes.extend_from_slice(&c.to_le_bytes());
            words[5] += 1;
        }
        ensure!(
            (1..=65535).contains(&words[5]),
            "Invalid generic constructor signature length"
        );
    }
    words[6] = e.metadata.annotations.len().try_into()?;
    words[7] = e.metadata.parameter_annotations.len().try_into()?;
    bytes.extend_from_slice(&e.metadata.annotations);
    bytes.extend_from_slice(&e.metadata.parameter_annotations);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    ensure!(
        bytes.len() < u32::MAX as usize,
        "Constructor metadata exceeds image limits"
    );
    Ok(words)
}

pub(super) fn class_id_for_type(
    c: &Catalog,
    u: &Universe,
    loader: &str,
    t: &JavaType,
) -> Result<usize> {
    Ok(match t {
        JavaType::Object(n) => c.lookup(loader, n)?,
        JavaType::Array { .. } => u.array_id(c, loader, t)?,
        JavaType::Void => anyhow::bail!("Void constructor argument"),
        ty => {
            let index = match ty {
                JavaType::Boolean => 0,
                JavaType::Byte => 1,
                JavaType::Char => 2,
                JavaType::Short => 3,
                JavaType::Int => 4,
                JavaType::Long => 5,
                JavaType::Float => 6,
                JavaType::Double => 7,
                _ => unreachable!(),
            };
            u.primitive_start() + index
        }
    })
}

pub(super) fn words(out: &mut String, name: &str, values: &[u32]) -> Result<()> {
    ensure!(!values.is_empty(), "Empty reflection table");
    writeln!(out, ".const\nALIGN 4\nPUBLIC {name}\n{name} LABEL DWORD")?;
    for chunk in values.chunks(12) {
        out.push_str(" DWORD ");
        for (i, n) in chunk.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write!(out, "{n}")?;
        }
        out.push('\n');
    }
    Ok(())
}

pub(super) fn offset(
    session: &ReplaySession<'_>,
    id: usize,
    name: &str,
    desc: &str,
) -> Result<usize> {
    let layout = session.layouts()[id]
        .candidate
        .as_ref()
        .context("Missing reflection layout")?;
    let mut entries = layout
        .fields
        .iter()
        .filter(|f| f.member.owner == id && f.member.name == name && f.member.descriptor == desc);
    let field = entries.next().context("Missing reflection field")?;
    ensure!(
        entries.next().is_none() && field.storage_bytes == super::hierarchy::storage_bytes(desc)?,
        "Ambiguous reflection field"
    );
    Ok(field.offset)
}
pub(super) fn member(
    c: &Catalog,
    owner: &str,
    name: &str,
    desc: &str,
    access: u16,
) -> Result<(usize, usize)> {
    let id = c.lookup("bootstrap", owner)?;
    let node = &c.nodes[id];
    ensure!(
        node.origin.source_id == "jdk:java.base" && node.origin.generated.is_none(),
        "Different reflection provider"
    );
    let mut matches = node
        .methods
        .iter()
        .enumerate()
        .filter(|(_, m)| m.name == name && m.descriptor == desc);
    let (slot, m) = matches
        .next()
        .with_context(|| format!("Missing {owner}.{name}{desc}"))?;
    ensure!(
        matches.next().is_none() && m.access == access,
        "Changed flags for {owner}.{name}{desc}"
    );
    Ok((id, node.method_ids[slot]))
}
fn access_table(c: &Catalog, u: &Universe, s: &Sources) -> Result<Vec<u32>> {
    ensure!(
        s.access.keys().copied().eq(0..c.nodes.len()),
        "Incomplete class access inventory"
    );
    let mut table: Vec<_> = s.access.values().copied().collect();
    ensure!(table.len() <= u.first_array, "Overlapping client types");
    table.resize(u.first_array, 0);
    for a in &u.arrays {
        let ty = JavaType::field(&a.descriptor)?;
        let JavaType::Array { element, .. } = ty else {
            anyhow::bail!("Invalid client array name")
        };
        let flags = if let JavaType::Object(name) = *element {
            c.find(&a.defining_loader, &name)
                .map_or(0, |i| array_flags(table[i]))
        } else {
            0x4110000
        };
        ensure!(table.len() == a.id, "Invalid array type order");
        table.push(flags);
    }
    table.extend([0x04110411; PRIMITIVES.len()]);
    Ok(table)
}
fn runtime(session: &ReplaySession<'_>, h: &Header, methods: &[Method]) -> Result<String> {
    let mut body = [
        include_str!("../../native/kernels/client_constructors.asm.inc"),
        include_str!("../../native/kernels/client_class_flags.asm.inc"),
        include_str!("../../native/kernels/client_invoke_constructor.asm.inc"),
    ]
    .join("\n");
    body.push('\n');
    body.push_str(&client_methods::kernel());
    body.push('\n');
    body.push_str(&h.field_table.kernel(
        session,
        &methods[SPECS.len()..SPECS.len() + client_fields::SPECS.len()],
    )?);
    for (name, value) in [
        ("METHOD_NATIVE", methods[5].method),
        ("METHOD", h.method),
        ("METHOD_INIT", h.method_init),
        ("METHOD_ARRAY", h.method_array),
        ("NATIVE", methods[0].method),
        ("CONSTRUCTOR", h.constructor),
        ("INIT", h.constructor_init),
        ("CLASS_ARRAY", h.class_array),
        ("CTOR_ARRAY", h.constructor_array),
        ("OBJECT_ARRAY", h.object_array),
        ("CAPACITY", h.capacity),
        ("CLASSES", h.classes),
        ("ROWS", h.rows),
        ("CLAZZ_OFFSET", h.clazz_offset),
        ("SLOT_OFFSET", h.slot_offset),
        ("WRAPPER", h.wrapper),
        ("WRAP_INIT", h.wrapper_init),
    ] {
        body = body.replace(&format!("@{name}@"), &value.to_string());
    }
    ensure!(!body.contains('@'), "Incomplete reflection kernel");
    for (i, m) in methods[1..5].iter().enumerate() {
        let i = i + 1;
        if i == 2 {
            let id = m.method;
            writeln!(
                body,
                ".code\nboom_m{id} PROC\n jmp boom_m{id}_native\nboom_m{id} ENDP\nboom_m{id}_native PROC\n mov r9d,1\n jmp boom_client_class_flags\nboom_m{id}_native ENDP"
            )?;
        } else {
            let (pool, service) = if i == 1 {
                ("boom_client_reflection_flags", "boom_client_class_flags")
            } else {
                ("boom_client_ctor_pages", "boom_client_invoke_constructor")
            };
            body.push_str(&native_adapter(
                m.method,
                m.class_id,
                pool,
                service,
                m.operation,
            ));
        }
    }
    body.push_str(
        ".const\nALIGN 8\nPUBLIC boom_client_ctor_boxes\nboom_client_ctor_boxes LABEL QWORD\n",
    );
    for (index, owner) in BOXES.iter().enumerate() {
        let id = session.catalog().lookup("bootstrap", owner)?;
        let at = offset(session, id, "value", PRIMITIVES[index])?;
        writeln!(body, " QWORD OFFSET boom_t{id}\n DWORD {at},0")?;
    }
    body.push_str("PUBLIC boom_client_ctor_pages\nboom_client_ctor_pages LABEL QWORD\n");
    for i in 0..h.rows.div_ceil(PAGE) {
        writeln!(body, " QWORD OFFSET boom_client_ctor_targets_{i}")?;
    }
    h.method_table.directory(&mut body)?;
    Ok(body)
}

fn write_index(
    dir: &Path,
    h: &Header,
    methods: &[Method],
    entries: &[Entry],
    targets: &[client_invoke::Target],
    nesting: &client_nesting::Plan,
    attributes: &attributes::Plan,
) -> Result<crate::files::FileDigest> {
    let mut z = ZipWriter::new(Cursor::new(Vec::new()));
    let opt = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(1));
    z.start_file("methods.jsonl", opt)?;
    for m in methods {
        serde_json::to_writer(&mut z, m)?;
        z.write_all(b"\n")?;
    }
    z.start_file("header.json", opt)?;
    serde_json::to_writer(&mut z, h)?;
    z.start_file("nesting.json", opt)?;
    serde_json::to_writer(&mut z, nesting)?;
    z.start_file("class-attributes.json", opt)?;
    serde_json::to_writer(&mut z, attributes)?;
    z.start_file("constructors.jsonl", opt)?;
    for e in entries {
        serde_json::to_writer(&mut z, e)?;
        z.write_all(b"\n")?;
    }
    z.start_file("invocations.jsonl", opt)?;
    for t in targets {
        serde_json::to_writer(&mut z, t)?;
        z.write_all(b"\n")?;
    }
    let data = z.finish()?.into_inner();
    files::write_atomic(&dir.join("index.zip"), &data)?;
    Ok(files::digest_bytes(&data))
}

impl Sources {
    pub(super) fn build(
        self,
        session: &ReplaySession<'_>,
        assembly: &mut AssemblyPass<'_>,
        types: &batch_metadata::Summary,
        classes: &batch_class_state::Summary,
        link: &LinkInputs,
        string: &super::batch_literals::StringShape,
    ) -> Result<Group> {
        let root = assembly.root;
        let c = session.catalog();
        let u = session.universe();
        let mut methods = Vec::new();
        for (owner, name, desc, access, operation) in specs() {
            let (class_id, method) = member(c, owner, name, desc, access)?;
            methods.push(Method {
                method,
                class_id,
                class_sha256: c.nodes[class_id].origin.sha256.clone(),
                name: name.into(),
                descriptor: desc.into(),
                access,
                operation,
                assembly_unit: 0,
            });
        }
        let (constructor, constructor_init) = member(c, CONSTRUCTOR, "<init>", CTOR_INIT, 0)?;
        let (wrapper, wrapper_init) = member(c, WRAPPER, "<init>", WRAP_INIT, 1)?;
        let array =
            |name: &str| u.array_id(c, "bootstrap", &JavaType::field(&format!("[L{name};"))?);
        let flags = access_table(c, u, &self)?;
        let (method, method_init) =
            member(c, client_methods::OWNER, "<init>", client_methods::INIT, 0)?;
        let omitted: BTreeSet<_> = types
            .omitted_classes
            .iter()
            .chain(&types.omitted_arrays)
            .copied()
            .collect();
        let (method_table, pages) = self.methods.pages(c, u, &omitted)?;
        let (field_table, field_data) = self.fields.build(c, u, types.field_capacity)?;
        let (error, error_init) = member(c, ERROR, "<init>", ERROR_INIT, 1)?;
        let mut h = Header {
            error,
            error_init,
            invocations: 0,
            pools: Default::default(),
            method,
            method_init,
            method_array: array(client_methods::OWNER)?,
            method_table,
            field_table,
            classes: c.nodes.len(),
            capacity: types.type_capacity,
            rows: self.declarations.len(),
            constructor,
            constructor_init,
            wrapper,
            wrapper_init,
            clazz_offset: offset(session, constructor, "clazz", "Ljava/lang/Class;")?,
            slot_offset: offset(session, constructor, "slot", "I")?,
            class_array: array(CLASS)?,
            constructor_array: array(CONSTRUCTOR)?,
            object_array: array("java/lang/Object")?,
        };
        ensure!(
            h.capacity == flags.len() && h.rows > 0,
            "Missing constructor metadata"
        );
        #[derive(Deserialize)]
        struct State {
            class_id: usize,
            assembly_unit: Option<usize>,
            diagnostic: Option<String>,
        }
        let mut ready = BTreeSet::new();
        let mut z = ZipArchive::new(Cursor::new(fs::read(&classes.index.path)?))?;
        client_calls::rows(&mut z, "classes.jsonl", |s: State| {
            if s.assembly_unit.is_some() && s.diagnostic.is_none() {
                ready.insert(s.class_id);
            }
            Ok(())
        })?;
        let mut entries = Vec::with_capacity(h.rows);
        let mut ranges = vec![0; h.classes + 1];
        let mut payload = Vec::new();
        let mut rows = Vec::with_capacity(h.rows * 8);
        for ((class_id, slot), metadata) in self.declarations {
            let node = &c.nodes[class_id];
            let m = &node.methods[slot];
            let method = node.method_ids[slot];
            let desc = MethodType::parse(&m.descriptor)?;
            ensure!(
                desc.result == JavaType::Void && desc.parameters.len() <= 254 && m.name == "<init>",
                "Invalid constructor descriptor"
            );
            let resolve = |arg: &JavaType| -> Result<usize> {
                let id = class_id_for_type(c, u, &node.key.loader, arg)?;
                ensure!(!omitted.contains(&id), "Unresolved constructor type {id}");
                Ok(id)
            };
            let resolved = (|| -> Result<_> {
                let parameters = desc
                    .parameters
                    .iter()
                    .map(resolve)
                    .collect::<Result<Vec<_>>>()?;
                let exceptions = metadata
                    .exceptions
                    .iter()
                    .map(|s| resolve(&JavaType::Object(s.clone())))
                    .collect::<Result<Vec<_>>>()?;
                Ok((parameters, exceptions))
            })();
            let (parameters, exceptions, unavailable_type) = match resolved {
                Ok((p, x)) => (p, x, None),
                Err(e) => (vec![], vec![], Some(format!("{e:#}"))),
            };
            let callable = unavailable_type.is_none()
                && node.access & 0x600 == 0
                && ready.contains(&class_id)
                && !omitted.contains(&class_id)
                && link.defines(&format!("boom_m{method}_body"));
            let entry = Entry {
                class_id,
                slot,
                method,
                modifiers: m.access,
                descriptor: m.descriptor.clone(),
                metadata,
                parameters,
                exceptions,
                unavailable_type,
                callable,
            };
            rows.extend(pack(&entry, &mut payload)?);
            ranges[class_id + 1] += 1;
            entries.push(entry);
        }
        for i in 1..ranges.len() {
            ranges[i] += ranges[i - 1];
        }
        let dir = root.join(GROUP);
        fs::create_dir(&dir)?;
        let targets = client_invoke::select(session, &ready, &omitted, &self.sensitive, link)?;
        h.invocations = targets.len();
        let mut main = runtime(session, &h, &methods)?;
        words(&mut main, "boom_client_reflection_flags", &flags)?;
        words(&mut main, "boom_client_ctor_ranges", &ranges)?;
        words(&mut main, "boom_client_ctor_rows", &rows)?;
        // A last zero-length row may point just past the final payload.
        payload.extend_from_slice(&[0; 4]);
        let data: Vec<_> = payload
            .chunks_exact(4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .collect();
        words(&mut main, "boom_client_ctor_data", &data)?;
        let symbols = Symbols::new()?;
        let mut units = vec![write_unit(
            &symbols,
            &dir.join("0000.asm"),
            0,
            &main,
            false,
        )?];
        for (page, chunk) in entries.chunks(PAGE).enumerate() {
            let mut text = format!(
                ".const\nALIGN 8\nPUBLIC boom_client_ctor_targets_{page}\nboom_client_ctor_targets_{page} LABEL QWORD\n"
            );
            for e in chunk {
                if e.callable {
                    writeln!(
                        text,
                        " QWORD OFFSET boom_m{},OFFSET boom_class{},OFFSET boom_layout{}",
                        e.method, e.class_id, e.class_id
                    )?;
                } else {
                    text.push_str(" QWORD 0,0,0\n");
                }
            }
            let id = units.len();
            units.push(write_unit(
                &symbols,
                &dir.join(format!("{id:04}.asm")),
                id,
                &text,
                false,
            )?);
        }
        client_methods::write_pages(&symbols, &dir, pages, &mut units)?;
        let field_unit = units.len();
        units.push(write_unit(
            &symbols,
            &dir.join(format!("{field_unit:04}.asm")),
            field_unit,
            &field_data,
            false,
        )?);
        let first_service = units.len();
        let mut emit = |text: &str| -> Result<()> {
            let id = units.len();
            units.push(write_unit(
                &symbols,
                &dir.join(format!("{id:04}.asm")),
                id,
                text,
                false,
            )?);
            Ok(())
        };
        let nesting = self.nesting.build(c, &omitted)?;
        let (queries, rest) = methods[SPECS.len() + client_fields::SPECS.len()..]
            .split_at_mut(client_nesting::SPECS.len());
        for m in queries.iter_mut() {
            m.assembly_unit = first_service;
        }
        emit(&nesting.source(h.classes, h.capacity, h.object_array, queries)?)?;
        let (interface, rest) = rest.split_first_mut().context("Missing interface native")?;
        let (attributes, rest) = rest.split_at_mut(attributes::SPECS.len());
        let (invoke, pool) = rest.split_at_mut(client_invoke::SPECS.len());
        emit(&client_interfaces::source(
            c,
            h.capacity,
            &omitted,
            h.class_array,
            interface,
        )?)?;
        let plan = attributes::Plan::new(
            u.first_array,
            omitted.clone(),
            self.attributes,
            self.permitted,
            h.class_array,
            string,
        );
        emit(&plan.source(h.classes, h.capacity, attributes)?)?;
        emit(&client_invoke::source(session, &h, invoke, &targets)?)?;
        h.pools = self.pools.write(session, &h, &omitted, pool, emit)?;
        interface.assembly_unit = first_service + 1;
        for m in attributes {
            m.assembly_unit = first_service + 2;
        }
        for m in invoke {
            m.assembly_unit = first_service + 3;
        }
        for m in pool {
            m.assembly_unit = units.len() - 1;
        }
        let index = write_index(&dir, &h, &methods, &entries, &targets, &nesting, &plan)?;
        assembly.assemble(&dir, index, units)
    }
}

pub(super) fn verify(
    z: &mut ZipArchive<Cursor<Vec<u8>>>,
    store: &Store,
    link: &LinkInputs,
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    group: &Group,
    lookup: &super::client_lookup::Roots,
) -> Result<()> {
    let units = group.unit_count();
    ensure!(z.len() == 6, "Unexpected reflection index");
    let h: Header = serde_json::from_reader(z.by_name("header.json")?)?;
    let method_pages = h.method_table.verify(h.classes, defs, refs)?;
    h.field_table.verify(h.classes, h.capacity, defs, refs)?;
    ensure!(
        link.defines(&format!("boom_t{}", h.field_table.array))
            && refs.contains(&format!("boom_t{}", h.field_table.array)),
        "Missing reflected field array type"
    );
    let cp_pages = h.pools.verify(h.classes, defs, refs)?;
    for service in [
        client_interfaces::SERVICE,
        client_invoke::SERVICE,
        client_constant_pool::SERVICE,
    ] {
        ensure!(
            defs.contains(service),
            "Missing reflection service {service}"
        );
    }
    ensure!(
        h.rows > 0
            && h.classes < h.capacity
            && h.capacity <= 0x100000
            && units == 1 + h.rows.div_ceil(PAGE) + method_pages + 1 + 5 + cp_pages
            && h.method_array >= h.classes
            && h.method_array < h.capacity
            && link.defines(&format!("boom_t{}", h.method_array))
            && refs.contains(&format!("boom_t{}", h.method_array))
            && link.defines(&format!("boom_m{}_body", h.method_init)),
        "Invalid reflection table sizes"
    );
    let nesting: client_nesting::Plan = serde_json::from_reader(z.by_name("nesting.json")?)?;
    let unit = 1 + h.rows.div_ceil(PAGE) + method_pages + 1;
    let mut queries = Vec::new();
    let mut attribute_methods = Vec::new();
    client_calls::rows(z, "methods.jsonl", |m: Method| {
        if m.assembly_unit == unit {
            queries.push(m);
        } else if m.assembly_unit == unit + 2 {
            attribute_methods.push(m);
        }
        Ok(())
    })?;
    let plan: attributes::Plan = serde_json::from_reader(z.by_name("class-attributes.json")?)?;
    ensure!(
        plan.class_array == h.class_array,
        "Changed permitted subclass array"
    );
    let text = plan.source(h.classes, h.capacity, &attribute_methods)?;
    ensure!(
        group.matches_unit(unit + 2, &Symbols::new()?.module(&text).0),
        "Different class attributes or native bindings"
    );
    plan.verify(defs, refs)?;
    let text = nesting.source(h.classes, h.capacity, h.object_array, &queries)?;
    ensure!(
        group.matches_unit(unit, &Symbols::new()?.module(&text).0)
            && defs.contains("boom_client_nesting")
            && link.defines(super::client_handles::HOLDERS)
            && refs.contains(super::client_handles::HOLDERS)
            && link.defines(&format!("boom_t{}", h.object_array))
            && refs.contains(&format!("boom_t{}", h.object_array)),
        "Different nesting service or Object[] layout"
    );
    for (id, owner, method, desc, access) in [
        (h.constructor, CONSTRUCTOR, h.constructor_init, CTOR_INIT, 0),
        (h.wrapper, WRAPPER, h.wrapper_init, WRAP_INIT, 1),
        (h.error, ERROR, h.error_init, ERROR_INIT, 1),
        (
            h.error,
            client_fields::ERROR,
            h.field_table.error_init,
            "()V",
            1,
        ),
        (
            h.field_table.owner,
            client_fields::OWNER,
            h.field_table.constructor,
            client_fields::INIT,
            0,
        ),
        (
            h.method,
            client_methods::OWNER,
            h.method_init,
            client_methods::INIT,
            0,
        ),
    ] {
        let source = client_natives::owner(store, id, owner)?;
        ensure!(
            source.methods.iter().any(|m| m.id == method
                && m.name == "<init>"
                && m.access == access
                && m.descriptor == desc
                && m.code_sha256.is_some()),
            "Wrong reflective initializer"
        );
        for name in [
            format!("boom_layout{id}"),
            format!("boom_class{id}"),
            format!("boom_m{method}"),
        ] {
            ensure!(
                link.defines(&name) && refs.contains(&name),
                "Missing reflection dependency {name}"
            );
        }
    }
    for page in 0..h.rows.div_ceil(PAGE) {
        let name = format!("boom_client_ctor_targets_{page}");
        ensure!(
            defs.contains(&name) && refs.contains(&name),
            "Missing reflection target page"
        );
    }
    let mut last = None;
    let mut count = 0;
    let mut expected = BTreeSet::new();
    let mut certificates = lookup.certificate_constructors.clone();
    let mut random = lookup.random_constructors.clone();
    client_calls::rows(z, "constructors.jsonl", |e: Entry| {
        if lookup.certificate_constructors.contains(&e.method) {
            ensure!(
                certificates.remove(&e.method) && e.callable,
                "Missing callable certificate constructor {}",
                e.method
            );
            let owner = lookup
                .builtin_names
                .get(&e.class_id)
                .context("Missing certificate owner")?;
            if owner.1 == super::client_signers::PRINCIPAL.replace('/', ".") {
                ensure!(
                    owner.0 == 0
                        && e.modifiers == 0
                        && e.descriptor == super::client_signers::PRINCIPAL_CTOR
                        && matches!(e.parameters.as_slice(), [id]
                            if matches!(lookup.builtin_names.get(id),
                                Some((0, name, _)) if name == "sun.security.x509.X500Name")),
                    "Invalid X500Principal constructor entry"
                );
            } else {
                ensure!(
                    owner.0 == 0
                        && owner.1.starts_with("sun.security.x509.")
                        && owner.1.ends_with("Extension")
                        && e.modifiers & 0x50f == 1
                        && e.descriptor == super::client_signers::EXTENSION_CTOR,
                    "Invalid certificate extension constructor entry"
                );
            }
        }
        if let Some(&owner) = lookup.random_constructors.get(&e.method) {
            ensure!(
                random.remove(&e.method) == Some(e.class_id)
                    && e.class_id == owner
                    && e.callable
                    && e.modifiers & 0x50f == 1
                    && e.descriptor == super::client_lookup::RANDOM_CTOR
                    && matches!(e.parameters.as_slice(), [id]
                        if matches!(lookup.builtin_names.get(id),
                            Some((0, name, _)) if name == "java.security.SecureRandomParameters")),
                "Invalid SecureRandom constructor entry {}",
                e.method
            );
        }
        let key = (e.class_id, e.slot);
        ensure!(
            e.class_id < h.classes
                && last.is_none_or(|k| k < key)
                && e.modifiers & 0x508 == 0
                && e.parameters
                    .iter()
                    .chain(&e.exceptions)
                    .all(|&v| v < h.capacity),
            "Invalid constructor identity"
        );
        last = Some(key);
        count += 1;
        if e.callable {
            ensure!(
                e.unavailable_type.is_none() && expected.insert(e.method),
                "Invalid callable constructor"
            );
            ensure!(
                link.defines(&format!("boom_m{}_body", e.method)),
                "Untranslated constructor target"
            );
            for name in [
                format!("boom_layout{}", e.class_id),
                format!("boom_class{}", e.class_id),
                format!("boom_m{}", e.method),
            ] {
                ensure!(
                    link.defines(&name) && refs.contains(&name),
                    "Missing constructor dependency {name}"
                );
            }
        }
        Ok(())
    })?;
    let mut last = None;
    ensure!(
        certificates.is_empty(),
        "Missing certificate constructor entry"
    );
    ensure!(random.is_empty(), "Missing SecureRandom constructor entry");
    let mut remaining = lookup.mxbean_getters.clone();
    let mut targets = 0;
    client_calls::rows(z, "invocations.jsonl", |t: client_invoke::Target| {
        let key = (t.class_id, t.slot);
        ensure!(
            t.class_id < h.classes
                && t.result < h.capacity
                && last.is_none_or(|k| k < key)
                && t.slot <= u16::MAX as usize
                && !t.name.is_empty()
                && client_invoke::eligible(t.modifiers, &t.descriptor)
                && expected.insert(t.method)
                && link.defines(&format!("boom_m{}_body", t.method)),
            "Invalid reflected static target"
        );
        for name in [
            format!("boom_class{}", t.class_id),
            format!("boom_m{}", t.method),
        ] {
            ensure!(
                link.defines(&name) && refs.contains(&name),
                "Missing reflected dependency {name}"
            );
        }
        if let Some(getter) = remaining.remove(&t.method) {
            ensure!(getter == t, "Changed reflected MXBean factory {}", t.method);
        }
        last = Some(key);
        targets += 1;
        Ok(())
    })?;
    ensure!(
        targets > 0 && targets == h.invocations,
        "Changed reflected target count"
    );
    ensure!(
        remaining.is_empty(),
        "Missing reflected MXBean factories {:?}",
        remaining.keys()
    );
    expected.extend([
        h.constructor_init,
        h.wrapper_init,
        h.method_init,
        h.field_table.constructor,
        h.field_table.error_init,
        h.error_init,
    ]);
    let mut imported = BTreeSet::new();
    for name in refs {
        if let Some(id) = super::client_graph::method(name)? {
            imported.insert(id);
        }
    }
    ensure!(
        count == h.rows && imported == expected,
        "Changed reflection target inventory"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn member_flags_and_array_visibility_are_distinct_from_raw_access() {
        assert_eq!(flags(0x31, None), 0x110031);
        assert_eq!(flags(0x20, Some(0xa)), 0xa0020);
        assert_eq!(array_flags(flags(0x20, Some(0xa))), 0x4120000);
        assert_eq!(array_flags(flags(0x21, Some(0xc))), 0x4140000);
    }
    #[test]
    fn constructor_payload_preserves_order_utf16_and_raw_attributes() -> Result<()> {
        let mut e = Entry {
            class_id: 2,
            slot: 9,
            method: 12,
            modifiers: 1,
            descriptor: "(I)V".into(),
            parameters: vec![42],
            exceptions: vec![127],
            metadata: ReflectionMetadata {
                signature: Some("X🚀".into()),
                annotations: vec![0, 1],
                parameter_annotations: vec![1, 0, 0],
                ..Default::default()
            },
            unavailable_type: None,
            callable: true,
        };
        let mut bytes = vec![];
        assert_eq!(pack(&e, &mut bytes)?, [9, 1, 1, 1, 0, 3, 2, 3]);
        assert_eq!(
            bytes,
            [
                42, 0, 0, 0, 127, 0, 0, 0, 88, 0, 61, 216, 128, 222, 0, 1, 1, 0, 0, 0
            ]
        );
        e.unavailable_type = Some("missing".into());
        assert_eq!(pack(&e, &mut bytes)?[4], u32::MAX);
        assert_eq!(bytes.len(), 20);
        Ok(())
    }
}
