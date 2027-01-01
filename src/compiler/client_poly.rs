//! Signature-polymorphic MethodHandle calls. The constant pool supplies the
//! nominal call type. Only the resolved MemberName at run time selects code.
use super::{
    batch_compile::{Symbols, write_unit},
    batch_metadata::{PRIMITIVES, descriptor_id},
    batch_types::{Binding, descriptor},
    classfile::ClassFile,
    client_calls,
    client_graph::{self, LinkInputs},
    client_hidden,
    client_metadata::{AssemblyPass, Group},
    client_process::java,
    client_reflection::{member, offset},
    original_replay::ReplaySession,
    symbolic::{JavaType, MethodType},
    translation_ir::Class,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Cursor,
    path::Path,
};
use zip::ZipArchive;

type Names = BTreeSet<String>;
const DIR: &str = "polymorphic";
const HANDLE: &str = "java/lang/invoke/MethodHandle";
const ERASED: &str = "([Ljava/lang/Object;)Ljava/lang/Object;";
const MEMBER: &str = "java/lang/invoke/MemberName";
const PAGE: usize = 8192;
const ENTRY: u32 = 1;
const STATIC: u32 = 2;
const SPECIAL: u32 = 4;
const VIRTUAL: u32 = 8;
const INTERFACE: u32 = 16;
// A constructor uses linkToSpecial after allocation. Preserve a separate
// target bit so a Method member cannot be used as an initializer or vice versa.
const CONSTRUCTOR: u32 = SPECIAL | 32;
type Tables = BTreeMap<(usize, bool), usize>;

// A final or private method is canonicalized to REF_invokeSpecial by
// resolve. Virtual/interface roots must keep their original invocation kind.
// Protected access needs a narrower receiver than just the declaration.
fn instance_kind(owner: u16, access: u16) -> Option<u32> {
    if access & 8 != 0 {
        return None;
    }
    if owner & 0x200 != 0 {
        return (access & 1 != 0).then_some(INTERFACE);
    }
    if owner & 0x10 != 0 || access & 0x12 != 0 {
        return (access & 0x500 == 0).then_some(SPECIAL);
    }
    (access & 1 != 0).then_some(VIRTUAL)
}

fn target_modes(name: &str, owner: u16, access: u16, entry: bool) -> Option<u32> {
    if name == "<init>" {
        return (owner & 0x600 == 0 && access & 0x508 == 0).then_some(CONSTRUCTOR);
    }
    if name.starts_with('<') {
        return None;
    }
    if access & 8 != 0 {
        return (access & 0x500 == 0).then_some(STATIC | if entry { ENTRY } else { 0 });
    }
    instance_kind(owner, access)
}

fn dispatch_id(tables: &Tables, uid: usize, mask: u32) -> Option<usize> {
    let interface = match mask {
        VIRTUAL => false,
        INTERFACE => true,
        _ => return None,
    };
    tables.get(&(uid, interface)).copied()
}

pub(super) fn holder(name: &str) -> bool {
    matches!(
        name,
        "java/lang/invoke/LambdaForm$Holder"
            | "java/lang/invoke/DirectMethodHandle$Holder"
            | "java/lang/invoke/DelegatingMethodHandle$Holder"
            | "java/lang/invoke/Invokers$Holder"
    )
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u32)]
enum Mode {
    Exact = 1,
    Basic,
    Static,
    Special,
    Virtual,
    Interface,
    Invoke,
}
impl Mode {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "invokeExact" => Self::Exact,
            "invoke" => Self::Invoke,
            "linkToVirtual" => Self::Virtual,
            "linkToInterface" => Self::Interface,
            "invokeBasic" => Self::Basic,
            "linkToStatic" => Self::Static,
            "linkToSpecial" => Self::Special,
            _ => return None,
        })
    }
    fn allowed(self, source: &str) -> bool {
        // Named species are not LambdaForm entries. Only the six checked
        // copy methods use invokeBasic to call their transform helper.
        if source == super::client_species::SOURCE {
            return self == Self::Basic;
        }
        matches!(self, Self::Exact | Self::Invoke)
            || matches!(source, "jdk:java.base" | client_hidden::SOURCE)
    }
    fn contract(self) -> (u8, u16, u32) {
        match self {
            Self::Exact | Self::Invoke => (182, 0x191, ENTRY),
            Self::Virtual => (184, 0x188, VIRTUAL),
            Self::Interface => (184, 0x188, INTERFACE),
            Self::Basic => (182, 0x190, ENTRY),
            Self::Static => (184, 0x188, STATIC),
            Self::Special => (184, 0x188, SPECIAL),
        }
    }
    fn signature(self, desc: &str) -> Result<MethodType> {
        let mut ty = MethodType::parse(desc)?;
        if self.contract().2 != ENTRY {
            ensure!(
                ty.parameters.pop() == Some(JavaType::Object(MEMBER.to_owned())),
                "Missing linker MemberName"
            );
            if self != Self::Static {
                ensure!(
                    ty.parameters.first().is_some_and(|t| tag(t) == 0),
                    "Missing instance linker receiver"
                );
            }
        } else {
            ensure!(
                ty.parameters.iter().map(JavaType::slots).sum::<usize>() < 255,
                "Too many handle parameters"
            );
        }
        Ok(ty)
    }
}

// Use the JDK's basic carriers. Shape IDs are interned full vectors, never
// hashes. Exact calls also check the individual Class mirrors before erasure.
fn tag(ty: &JavaType) -> u8 {
    match ty {
        JavaType::Object(_) | JavaType::Array { .. } => 0,
        JavaType::Long => 2,
        JavaType::Float => 3,
        JavaType::Double => 4,
        JavaType::Void => 5,
        _ => 1,
    }
}
fn shape(ty: &MethodType, receiver: bool) -> Vec<u8> {
    let mut key = vec![tag(&ty.result)];
    if receiver {
        key.push(0);
    }
    key.extend(ty.parameters.iter().map(tag));
    key
}
fn primitive_tags() -> Result<Vec<u8>> {
    PRIMITIVES
        .iter()
        .map(|p| Ok(tag(&MethodType::parse(&format!("(){p}"))?.result)))
        .collect()
}

#[derive(Default)]
pub(super) struct Requests {
    pending: BTreeMap<usize, Vec<(Binding, String)>>,
    sites: BTreeMap<String, Site>,
    variables: super::client_varhandles::Requests,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Site {
    caller: usize,
    callers: BTreeSet<usize>,
    source: String,
    constant: u16,
    declaration: usize,
    mode: Mode,
    descriptor: String,
    types: Vec<usize>,
}
impl Site {
    fn key(&self) -> Result<Vec<u8>> {
        Ok(shape(
            &self.mode.signature(&self.descriptor)?,
            self.mode.contract().2 == ENTRY,
        ))
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Layout {
    classes: usize,
    methods: usize,
    primitives: usize,
    handle: usize,
    method_type: usize,
    class_array: usize,
    form: usize,
    member: usize,
    token: usize,
    throwable: usize,
    wrong: usize,
    constructor: usize,
    type_factory: usize,
    as_type: usize,
    mh_type: usize,
    mh_form: usize,
    result: usize,
    params: usize,
    arity: usize,
    entry: usize,
    owner: usize,
    method: usize,
    resolution: usize,
    flags: usize,
}
impl Layout {
    fn read(session: &ReplaySession<'_>) -> Result<Self> {
        let c = session.catalog();
        let u = session.universe();
        let handle = java(c, HANDLE)?;
        let method_type = java(c, "java/lang/invoke/MethodType")?;
        let form = java(c, "java/lang/invoke/LambdaForm")?;
        let member_id = java(c, MEMBER)?;
        let (wrong, constructor) = member(
            c,
            "java/lang/invoke/WrongMethodTypeException",
            "<init>",
            "()V",
            1,
        )?;
        Ok(Self {
            classes: c.nodes.len(),
            methods: c.methods,
            primitives: u.primitive_start(),
            handle,
            method_type,
            form,
            member: member_id,
            wrong,
            constructor,
            type_factory: member(
                c,
                "java/lang/invoke/MethodType",
                "methodType",
                "(Ljava/lang/Class;[Ljava/lang/Class;)Ljava/lang/invoke/MethodType;",
                9,
            )?
            .1,
            as_type: member(
                c,
                HANDLE,
                "asType",
                "(Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;",
                0x11,
            )?
            .1,
            token: java(c, "java/lang/invoke/ResolvedMethodName")?,
            throwable: java(c, "java/lang/Throwable")?,
            class_array: descriptor_id(c, u, "bootstrap", "[Ljava/lang/Class;")?,
            mh_type: offset(session, handle, "type", "Ljava/lang/invoke/MethodType;")?,
            mh_form: offset(session, handle, "form", "Ljava/lang/invoke/LambdaForm;")?,
            result: offset(session, method_type, "rtype", "Ljava/lang/Class;")?,
            params: offset(session, method_type, "ptypes", "[Ljava/lang/Class;")?,
            arity: offset(session, form, "arity", "I")?,
            entry: offset(session, form, "vmentry", "Ljava/lang/invoke/MemberName;")?,
            owner: offset(session, member_id, "clazz", "Ljava/lang/Class;")?,
            method: offset(
                session,
                member_id,
                "method",
                "Ljava/lang/invoke/ResolvedMethodName;",
            )?,
            resolution: offset(session, member_id, "resolution", "Ljava/lang/Object;")?,
            flags: offset(session, member_id, "flags", "I")?,
        })
    }
    fn kernel(&self) -> Result<String> {
        let mut source = include_str!("../../native/kernels/client_poly.asm.inc").to_owned();
        for (name, n) in [
            ("CLASSES", self.classes),
            ("METHODS", self.methods),
            ("BASE", self.primitives),
            ("HANDLE", self.handle),
            ("MT", self.method_type),
            ("ARRAY", self.class_array),
            ("FORM", self.form),
            ("MEMBER", self.member),
            ("TOKEN", self.token),
            ("THROWABLE", self.throwable),
            ("WRONG", self.wrong),
            ("CTOR", self.constructor),
            ("TYPE_FACTORY", self.type_factory),
            ("AS_TYPE", self.as_type),
            ("MH_TYPE", self.mh_type),
            ("MH_FORM", self.mh_form),
            ("RESULT", self.result),
            ("PARAMS", self.params),
            ("ARITY", self.arity),
            ("ENTRY", self.entry),
            ("OWNER", self.owner),
            ("METHOD", self.method),
            ("RESOLUTION", self.resolution),
            ("FLAGS", self.flags),
            ("PAGE", PAGE),
            ("SHIFT", PAGE.trailing_zeros() as usize),
            ("TAGS", PRIMITIVES.len()),
        ] {
            source = source.replace(&format!("@{name}@"), &n.to_string());
        }
        ensure!(!source.contains('@'), "Unexpanded handle offset");
        Ok(source)
    }
}

// (declaring class, shape ordinal, eligible modes). Absence is a diagnostic
// at invocation time, including for abstract, native and uncompiled methods.
#[derive(Serialize, Deserialize)]
struct Target(usize, u32, u32);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    layout: Layout,
    sites: BTreeMap<String, Site>,
    variables: Option<super::client_varhandles::Plan>,
    shapes: Vec<Vec<u8>>,
    targets: BTreeMap<usize, Target>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    group: Group,
}

impl Requests {
    pub(super) fn add(&mut self, b: &Binding, sha: &str) {
        self.pending
            .entry(b.caller_class)
            .or_default()
            .push((b.clone(), sha.into()));
    }
    pub(super) fn capture(
        &mut self,
        session: &ReplaySession<'_>,
        class: &Class,
        original: &ClassFile,
    ) -> Result<()> {
        let c = session.catalog();
        for (b, sha) in self.pending.remove(&class.class_id).into_iter().flatten() {
            let (owner, name, desc) = original.method_reference(b.constant)?;
            if owner == super::client_varhandles::OWNER {
                self.variables
                    .capture(session, class, &b, sha, name, desc)?;
                continue;
            }
            if owner != HANDLE {
                continue;
            }
            let Some(mode) = Mode::parse(&name) else {
                continue;
            };
            // Package-private VM intrinsics are only valid in the JDK and
            // its own generated forms. Never widen access for other callers.
            if !mode.allowed(&class.origin.source_id) {
                continue;
            }
            if class.origin.source_id == super::client_species::SOURCE {
                let owner = super::client_species::parent(c, &class.origin)?;
                ensure!(
                    c.nodes[class.class_id].superclass == Some(owner)
                        && class
                            .methods
                            .iter()
                            .skip(3)
                            .any(|m| m.id == b.caller_method),
                    "Different bound species transform caller"
                );
            }
            let (opcode, access, _) = mode.contract();
            let declaration = member(c, HANDLE, &name, ERASED, access)?.1;
            ensure!(
                b.descriptor == desc
                    && b.opcode == opcode
                    && b.resolved_method == Some(declaration)
                    && sha == class.origin.sha256
                    && class.methods.iter().any(|m| m.id == b.caller_method),
                "Changed signature-polymorphic binding {}",
                b.label
            );
            let ty = mode.signature(&desc)?;
            let ids = std::iter::once(&ty.result)
                .chain(&ty.parameters)
                .map(|t| descriptor_id(c, session.universe(), &class.origin.loader, &descriptor(t)))
                .collect::<Result<Vec<_>>>();
            let Ok(types) = ids else { continue };
            let site = Site {
                caller: b.caller_class,
                callers: BTreeSet::new(),
                source: sha,
                constant: b.constant,
                declaration,
                mode,
                descriptor: desc,
                types,
            };
            let entry = self.sites.entry(b.label);
            let site = match entry {
                std::collections::btree_map::Entry::Vacant(v) => v.insert(site),
                std::collections::btree_map::Entry::Occupied(mut o) => {
                    let callers = std::mem::take(&mut o.get_mut().callers);
                    ensure!(o.get() == &site, "Conflicting MethodHandle sites");
                    o.get_mut().callers = callers;
                    o.into_mut()
                }
            };
            site.callers.insert(b.caller_method);
        }
        Ok(())
    }

    pub(super) fn build(
        mut self,
        session: &ReplaySession<'_>,
        assembly: &mut AssemblyPass<'_>,
        link: &LinkInputs,
        tables: &Tables,
    ) -> Result<Option<Manifest>> {
        let root = assembly.root;
        ensure!(self.pending.is_empty(), "Missing MethodHandle class files");
        self.sites
            .retain(|k, _| link.imports(k) && !link.defines(k));
        if self.sites.is_empty() {
            return Ok(None);
        }
        let mut wanted = BTreeMap::<Vec<u8>, u32>::new();
        for s in self.sites.values() {
            *wanted.entry(s.key()?).or_default() |= s.mode.contract().2;
        }
        let shapes = wanted.keys().cloned().collect::<Vec<_>>();
        let mut targets = BTreeMap::new();
        let mut available = vec![0u32; shapes.len()];
        let c = session.catalog();
        for node in &c.nodes {
            let entry = (holder(&node.key.name)
                && node.origin.source_id == "jdk:java.base"
                && node.origin.generated.is_none())
                || node.origin.source_id == client_hidden::SOURCE;
            for (m, &uid) in node.methods.iter().zip(&node.method_ids) {
                let Some(modes) = target_modes(&m.name, node.access, m.access, entry) else {
                    continue;
                };
                let instance = m.access & 8 == 0;
                let key = shape(&MethodType::parse(&m.descriptor)?, instance);
                let mask = modes & wanted.get(&key).copied().unwrap_or_default();
                if mask == 0
                    || (if matches!(mask, VIRTUAL | INTERFACE) {
                        dispatch_id(tables, uid, mask).is_none()
                    } else {
                        !compiled(link, uid)
                    })
                    || (instance && !link.defines(&format!("boom_t{}", node.id)))
                {
                    continue;
                }
                let mask = if modes == CONSTRUCTOR {
                    ensure!(
                        mask == SPECIAL && key.starts_with(&[tag(&JavaType::Void), 0]),
                        "Invalid constructor handle shape"
                    );
                    CONSTRUCTOR
                } else {
                    mask
                };
                let index = shapes.binary_search(&key).unwrap();
                available[index] |= mask;
                targets.insert(uid, Target(node.id, index as u32, mask));
            }
        }
        self.sites.retain(|_, s| {
            s.key()
                .ok()
                .and_then(|k| shapes.binary_search(&k).ok())
                .is_some_and(|i| available[i] & s.mode.contract().2 != 0)
        });
        if self.sites.is_empty() {
            return Ok(None);
        }
        let plan = Plan {
            layout: Layout::read(session)?,
            sites: self.sites,
            variables: self.variables.build(session, link)?,
            shapes,
            targets,
        };
        let dir = root.join(DIR);
        fs::create_dir(&dir)?;
        let symbols = Symbols::new()?;
        let mut units = vec![];
        plan.emit(tables, |id, body| {
            units.push(write_unit(
                &symbols,
                &dir.join(format!("{id:04}.asm")),
                id,
                body,
                false,
            )?);
            Ok(())
        })?;
        let index = client_graph::archive_file(
            &dir.join("index.zip"),
            "plan.json",
            &serde_json::to_vec(&plan)?,
        )?;
        Ok(Some(Manifest {
            group: assembly.assemble(&dir, index, units)?,
        }))
    }
}

pub(super) fn compiled(link: &LinkInputs, uid: usize) -> bool {
    link.defines(&format!("boom_m{uid}_body")) && link.defines(&format!("boom_m{uid}"))
}
fn numbers(xs: impl IntoIterator<Item = impl ToString>) -> String {
    xs.into_iter()
        .map(|x| x.to_string())
        .collect::<Vec<_>>()
        .join(",")
}
fn page_name(p: usize) -> String {
    format!("boom_poly_page{p}")
}

impl Plan {
    fn pages(&self) -> BTreeSet<usize> {
        self.targets.keys().map(|uid| uid / PAGE).collect()
    }
    fn emit(&self, tables: &Tables, mut emit: impl FnMut(usize, &str) -> Result<()>) -> Result<()> {
        let pages = self.pages();
        let mut body = String::from(".const\nALIGN 8\nph_pages LABEL QWORD\n");
        for page in 0..self.layout.methods.div_ceil(PAGE) {
            if pages.contains(&page) {
                body += &format!(" QWORD OFFSET {}\n", page_name(page));
            } else {
                body += " QWORD 0\n";
            }
        }
        body += &format!("ph_tags BYTE {}\n", numbers(primitive_tags()?));
        let mut code = String::new();
        for (i, (label, s)) in self.sites.iter().enumerate() {
            let key = s.key()?;
            let id = self
                .shapes
                .binary_search(&key)
                .map_err(|_| anyhow::anyhow!("Unknown handle shape"))?;
            let mask = s.mode.contract().2;
            body += &format!(
                "ALIGN 4\nph_site{i} DWORD {},{},{id},{mask}\n",
                s.mode as u32,
                s.types.len() - 1
            );
            if mask == ENTRY {
                let types = if s.mode != Mode::Basic {
                    s.types.clone()
                } else {
                    std::iter::once(key[0])
                        .chain(key[2..].iter().copied())
                        .map(usize::from)
                        .collect()
                };
                for chunk in types.chunks(24) {
                    body += &format!(" DWORD {}\n", numbers(chunk));
                }
            }
            if s.mode == Mode::Invoke {
                // Cache the nominal type, never a receiver-specific adapter.
                code += &format!(
                    ".data?\nALIGN 8\nph_cache{i} QWORD ?\n.code\n{label} PROC\n lea r8,ph_site{i}\n lea r9,ph_cache{i}\n jmp ph_adapt\n{label} ENDP\n"
                );
            } else {
                code +=
                    &format!("{label} PROC\n lea r8,ph_site{i}\n jmp ph_execute\n{label} ENDP\n");
            }
        }
        body += &self.layout.kernel()?;
        body += &code;
        if let Some(v) = &self.variables {
            v.emit(&mut body)?;
        }
        emit(0, &body)?;
        // One read-only page per occupied UID range. Zero runs carry no
        // relocations. A target address never comes from a Java heap object.
        for (i, page) in pages.into_iter().enumerate() {
            let name = page_name(page);
            let mut data = format!(".const\nALIGN 8\nPUBLIC {name}\n{name} LABEL BYTE\n");
            let mut next = page * PAGE;
            let end = (next + PAGE).min(self.layout.methods);
            for (&uid, &Target(owner, id, mask)) in self.targets.range(next..end) {
                if uid > next {
                    data += &format!(" QWORD {} DUP(0)\n", (uid - next) * 3);
                }
                let destination = if matches!(mask, VIRTUAL | INTERFACE) {
                    let table = dispatch_id(tables, uid, mask)
                        .ok_or_else(|| anyhow::anyhow!("No virtual handle table for {uid}"))?;
                    format!("boom_batch_vtable{table}")
                } else {
                    format!("boom_m{uid}")
                };
                data += &format!(
                    " DWORD {},{owner}\n QWORD OFFSET {destination},",
                    id | (mask << 24)
                );
                if matches!(mask, SPECIAL | VIRTUAL | INTERFACE) {
                    data += &format!("OFFSET boom_t{owner}\n");
                } else {
                    data += "0\n";
                }
                next = uid + 1;
            }
            if end > next {
                data += &format!(" QWORD {} DUP(0)\n", (end - next) * 3);
            }
            emit(i + 1, &data)?;
        }
        Ok(())
    }

    fn verify(
        &self,
        link: &LinkInputs,
        requested: &Names,
        seen: &mut Names,
        tables: &Tables,
    ) -> Result<()> {
        let l = &self.layout;
        ensure!(
            l.classes <= l.primitives
                && l.primitives < i32::MAX as usize
                && l.methods <= i32::MAX as usize
                && compiled(link, l.constructor)
                && compiled(link, l.type_factory)
                && compiled(link, l.as_type)
                && !self.sites.is_empty()
                && !self.targets.is_empty()
                && self.shapes.len() < 1 << 24
                && self.shapes.windows(2).all(|xs| xs[0] < xs[1]),
            "Invalid handle catalog"
        );
        let mut available = vec![0u32; self.shapes.len()];
        for (&uid, &Target(owner, id, mask)) in &self.targets {
            ensure!(
                uid < l.methods
                    && owner < l.classes
                    && (id as usize) < self.shapes.len()
                    && match mask {
                        1..=4 => compiled(link, uid),
                        CONSTRUCTOR =>
                            compiled(link, uid)
                                && link.defines(&format!("boom_t{owner}"))
                                && self.shapes[id as usize].starts_with(&[tag(&JavaType::Void), 0]),
                        VIRTUAL | INTERFACE =>
                            dispatch_id(tables, uid, mask).is_some_and(
                                |table| link.defines(&format!("boom_batch_vtable{table}"))
                            ),
                        _ => false,
                    }
                    && (!matches!(mask, SPECIAL | VIRTUAL | INTERFACE)
                        || link.defines(&format!("boom_t{owner}"))),
                "Uncompiled handle target {uid}"
            );
            available[id as usize] |= mask;
        }
        let tags = primitive_tags()?;
        for (label, s) in &self.sites {
            let (op, _, mask) = s.mode.contract();
            let key = s.key()?;
            let id = self
                .shapes
                .binary_search(&key)
                .map_err(|_| anyhow::anyhow!("Invalid handle shape"))?;
            let actual = s.types.iter().map(|&id| {
                if id < l.primitives {
                    0
                } else {
                    tags.get(id - l.primitives).copied().unwrap_or(u8::MAX)
                }
            });
            let expected = key
                .iter()
                .enumerate()
                .filter_map(|(i, &t)| (i != 1 || mask != ENTRY).then_some(t));
            ensure!(
                requested.contains(label)
                    && s.constant != 0
                    && s.caller < l.classes
                    && s.declaration < l.methods
                    && *label == client_calls::label(s.caller, s.constant, op)
                    && s.source.len() == 64
                    && s.source.bytes().all(|b| b.is_ascii_hexdigit())
                    && !s.callers.is_empty()
                    && s.callers.iter().all(|&m| compiled(link, m))
                    && actual.eq(expected)
                    && available[id] & mask != 0
                    && seen.insert(label.clone()),
                "Invalid handle site {label}"
            );
        }
        Ok(())
    }
}
impl Manifest {
    pub(super) fn inspect(
        &self,
        root: &Path,
        link: &mut LinkInputs,
        requested: &Names,
        seen: &mut Names,
        tables: &Tables,
    ) -> Result<usize> {
        let (index, defs, refs) = self.group.objects(&root.join(DIR), "index.zip", link)?;
        let mut zip = ZipArchive::new(Cursor::new(index))?;
        ensure!(zip.len() == 1, "Unexpected handle archive");
        let plan: Plan = serde_json::from_reader(zip.by_name("plan.json")?)?;
        plan.verify(link, requested, seen, tables)?;
        let mut expected: Names = plan.sites.keys().cloned().collect();
        if let Some(v) = &plan.variables {
            v.verify(
                link,
                requested,
                seen,
                plan.layout.methods,
                plan.layout.primitives,
                &mut expected,
            )?;
        }
        let provided = expected.len();
        let pages = plan.pages();
        expected.extend(pages.iter().copied().map(page_name));
        ensure!(
            self.group.unit_count() == pages.len() + 1 && defs == expected,
            "Invalid handle adapter exports"
        );
        let symbols = Symbols::new()?;
        let mut imports = Names::new();
        plan.emit(tables, |id, body| {
            let asm = symbols.module(body).0;
            ensure!(
                self.group.matches_unit(id, &asm),
                "Changed handle assembly {id}"
            );
            imports.extend(asm.lines().filter_map(|s| {
                s.strip_prefix("EXTERN ")?
                    .split_once(':')
                    .map(|v| v.0.to_owned())
            }));
            Ok(())
        })?;
        ensure!(imports == refs, "Different handle imports");
        for name in &refs {
            if !matches!(
                name.as_str(),
                "boom_heap_contains"
                    | "boom_runtime_row"
                    | "boom_type_assignable"
                    | "boom_java_class_typeid"
                    | "boom_java_class_load"
                    | "boom_java_property_copy"
                    | "boom_class_ensure32"
                    | "boom_object_new"
                    | "boom_exception_set32"
            ) {
                ensure!(
                    defs.contains(name) || link.defines(name),
                    "Missing handle binding {name}"
                );
            }
        }
        link.extend(defs, refs)?;
        Ok(provided)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bound_species_transforms_require_an_exact_basic_entry() -> Result<()> {
        use crate::compiler::{client_species as species, symbolic::decode_stream};
        for mode in [
            Mode::Basic,
            Mode::Virtual,
            Mode::Special,
            Mode::Static,
            Mode::Interface,
            Mode::Invoke,
            Mode::Exact,
        ] {
            assert_eq!(mode.allowed(species::SOURCE), mode == Mode::Basic);
            assert!(mode.allowed("jdk:java.base"));
            assert_eq!(
                mode.allowed("client-game"),
                matches!(mode, Mode::Exact | Mode::Invoke)
            );
        }
        let f = species::tests::fixture();
        let (_, _, c) = species::parse(&f)?;
        for (m, tail) in
            c.methods[3..]
                .iter()
                .zip([Some(0), Some(1), Some(2), Some(3), Some(4), None])
        {
            let code = decode_stream(&m.code.as_ref().unwrap().bytes)?;
            let op = &code[code.len() - 3];
            let (owner, name, descriptor) = c.method_reference(op.constant().unwrap())?;
            assert_eq!(owner, HANDLE);
            let mode = Mode::parse(&name).unwrap();
            assert_eq!(mode, Mode::Basic);
            assert_eq!(mode.contract().0, op.opcode);
            let site = Site {
                caller: 0,
                callers: BTreeSet::new(),
                source: String::new(),
                constant: 0,
                declaration: 0,
                mode,
                descriptor,
                types: vec![],
            };
            let mut expected = vec![0, 0, 0, 0, 0, 1];
            expected.extend(tail);
            assert_eq!(site.key()?, expected);
        }
        assert!(!holder(&c.name));
        Ok(())
    }

    #[test]
    fn erased_carriers_preserve_slot_order_and_return_type() -> Result<()> {
        let t = Mode::Exact.signature("(J[IJZBDLjava/lang/String;)I")?;
        assert_eq!(shape(&t, true), [1, 0, 2, 0, 2, 1, 1, 4, 0]);
        assert_eq!(primitive_tags()?, [1, 1, 1, 1, 1, 2, 3, 4, 5]);
        assert_ne!(
            shape(&t, true),
            shape(
                &MethodType::parse("(Ljava/lang/Object;J[IJZBDLjava/lang/String;)J")?,
                false
            )
        );
        assert!(
            Mode::Exact
                .signature(&format!("({})V", "I".repeat(255)))
                .is_err()
        );
        assert_eq!(Mode::Basic.signature("()V")?.parameters.len(), 0);
        Ok(())
    }
    #[test]
    fn form_and_linker_receivers_have_distinct_contracts() -> Result<()> {
        let entry = Mode::Exact.signature("(Ljava/lang/String;)Ljava/lang/Object;")?;
        let holder = MethodType::parse("(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;")?;
        assert_eq!(shape(&entry, true), shape(&holder, false));
        let direct = Mode::Static.signature("(Ljava/lang/invoke/MemberName;)Ljava/lang/Object;")?;
        assert_eq!(shape(&direct, false), [0]);
        let special =
            Mode::Special.signature("(Ljava/lang/Object;JLjava/lang/invoke/MemberName;)F")?;
        assert_eq!(
            shape(&special, false),
            shape(&MethodType::parse("(J)F")?, true)
        );
        assert!(Mode::Static.signature("(Ljava/lang/Object;)V").is_err());
        assert!(
            Mode::Special
                .signature("(Ljava/lang/invoke/MemberName;)V")
                .is_err()
        );
        assert!(
            Mode::Special
                .signature("(ILjava/lang/invoke/MemberName;)V")
                .is_err()
        );
        for unsupported in ["invokeWithArguments", "linkToNative"] {
            assert!(Mode::parse(unsupported).is_none());
        }
        Ok(())
    }
    #[test]
    fn adapted_invocations_retain_the_exact_nominal_signature() -> Result<()> {
        let invoke = Mode::parse("invoke").unwrap();
        assert_eq!(invoke.contract(), (182, 0x191, ENTRY));
        assert_ne!(invoke, Mode::Exact);
        let nominal = "(Ljava/lang/String;[BZJ)Ljava/lang/Number;";
        let t = invoke.signature(nominal)?;
        assert_eq!(t, Mode::Exact.signature(nominal)?);
        assert_eq!(shape(&t, true), [0, 0, 0, 0, 1, 2]);
        assert_eq!(descriptor(&t.parameters[0]), "Ljava/lang/String;");
        assert_eq!(descriptor(&t.parameters[2]), "Z");
        assert_eq!(shape(&invoke.signature("(J)V")?, true), [5, 0, 2]);
        assert!(
            invoke
                .signature(&format!("({})V", "J".repeat(128)))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn constructors_are_distinct_special_targets() -> Result<()> {
        assert_eq!(target_modes("<init>", 0x1030, 2, false), Some(CONSTRUCTOR));
        assert_eq!(target_modes("<init>", 1, 1, true), Some(CONSTRUCTOR));
        assert_eq!(target_modes("<clinit>", 1, 8, true), None);
        assert_eq!(target_modes("run", 0x1030, 1, false), Some(SPECIAL));
        for (owner, access) in [(0x601, 1), (0x401, 1), (1, 8), (1, 0x101), (1, 0x401)] {
            assert_eq!(target_modes("<init>", owner, access, false), None);
        }
        let ctor = MethodType::parse("(Ljava/lang/Class;Ljava/lang/ClassLoader;)V")?;
        let site = Mode::Special.signature("(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/invoke/MemberName;)V")?;
        assert_eq!(shape(&ctor, true), shape(&site, false));
        assert_eq!(CONSTRUCTOR & Mode::Special.contract().2, SPECIAL);
        assert_eq!(CONSTRUCTOR & (VIRTUAL | INTERFACE | STATIC | ENTRY), 0);
        Ok(())
    }

    #[test]
    fn method_handle_dispatch_preserves_the_resolved_invocation_kind() -> Result<()> {
        let tables = Tables::from([((17, false), 300), ((17, true), 301)]);
        for (op, kind, index) in [
            ("linkToVirtual", VIRTUAL, 300),
            ("linkToInterface", INTERFACE, 301),
        ] {
            let mode = Mode::parse(op).unwrap();
            assert_eq!(mode.contract(), (184, 0x188, kind));
            assert_eq!(dispatch_id(&tables, 17, kind), Some(index));
            assert_eq!(dispatch_id(&tables, 18, kind), None);
            assert!(mode.signature("(Ljava/lang/invoke/MemberName;)V").is_err());
            assert!(mode.signature("(JLjava/lang/invoke/MemberName;)V").is_err());
            assert!(mode.signature("(Ljava/lang/Object;I)V").is_err());
            let ty = mode.signature("(Ljava/lang/Object;ILjava/lang/invoke/MemberName;)V")?;
            assert_eq!(shape(&ty, false), [5, 0, 1]);
        }
        assert_eq!(dispatch_id(&tables, 17, SPECIAL), None);
        assert_eq!(instance_kind(1, 1), Some(VIRTUAL));
        assert_eq!(instance_kind(1, 0x401), Some(VIRTUAL));
        assert_eq!(instance_kind(0x601, 0x401), Some(INTERFACE));
        assert_eq!(instance_kind(0x601, 2), None);
        assert_eq!(instance_kind(0x601, 9), None);
        assert_eq!(instance_kind(1, 4), None);
        assert_eq!(instance_kind(1, 0x11), Some(SPECIAL));
        assert_eq!(instance_kind(0x11, 1), Some(SPECIAL));
        Ok(())
    }

    #[test]
    fn only_jdk_form_holders_are_named_entry_roots() {
        assert!(holder("java/lang/invoke/DirectMethodHandle$Holder"));
        assert!(!holder("java/lang/invoke/DirectMethodHandle"));
        assert!(!holder("example/invoke/Invokers$Holder"));
    }
}
