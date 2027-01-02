//! Materialize the data and MASM services used by the client's actual objects.
//! Keep the original nominal world for layout and subtype queries. Reached
//! classes and nameable bootstrap classes get storage. The MASM runtime
//! initializes those cells on demand.
use super::{
    batch_class_state::{self, ClassState},
    batch_classes,
    batch_compile::{AssemblyUnit, Symbols, write_unit},
    batch_frames, batch_literals, batch_metadata,
    batch_types::Binding,
    batch_unsafe, client_bootstrap, client_calls,
    client_graph::{self, LinkInputs, number},
    client_natives, client_reflection, hierarchy, numeric,
    original_replay::ReplaySession,
    symbolic::{Constant, JavaType},
    translation_ir::Store,
};
use crate::{
    assembly_cache,
    bytecode::ClassArchives,
    files::{self, FileDigest},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

type Ids = BTreeSet<usize>;
type Names = BTreeSet<String>;
const LITERAL: &str = "boom_batch_literal_load_";

#[derive(Default)]
pub(super) struct Sites {
    literals: BTreeMap<String, batch_classes::Site>,
    pub(super) calls: client_calls::Calls,
}
impl Sites {
    pub(super) fn literal_targets(&self) -> impl Iterator<Item = (&str, usize)> {
        self.literals
            .values()
            .map(|s| (s.label.as_str(), s.type_id))
    }
    pub(super) fn add(&mut self, method: usize, sha: &str, bindings: &[Binding]) -> Result<()> {
        for b in bindings {
            if b.kind == "literal_resolution" && b.protocol.as_deref() == Some("java/lang/Class") {
                ensure!(
                    b.caller_method == method
                        && b.label == format!("{LITERAL}{}_{}", b.caller_class, b.constant),
                    "Wrong Class literal binding"
                );
                batch_classes::record(&mut self.literals, method, sha, b)?;
            }
        }
        self.calls.add(method, sha, bindings)
    }
}

#[derive(Default)]
struct Needs {
    classes: Ids,
    fields: Ids,
    traces: Ids,
    constants: BTreeMap<usize, BTreeSet<u16>>,
}

impl Needs {
    fn collect(names: &Names) -> Result<Self> {
        let mut needs = Self::default();
        for s in names {
            if let Some(id) = client_graph::state_owner(s)? {
                needs.classes.insert(id);
            } else if let Some((id, cp)) = client_graph::pair(s, LITERAL)? {
                ensure!(cp != 0, "Zero literal constant index");
                needs
                    .constants
                    .entry(id)
                    .or_default()
                    .insert(u16::try_from(cp)?);
            } else if let Some(id) = number(s, "boom_field_map")? {
                needs.fields.insert(id);
            } else if let Some(id) = number(s, "boom_trace_method")? {
                needs.traces.insert(id);
            }
        }
        Ok(needs)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Unit {
    assembly: FileDigest,
    source_archive: Option<FileDigest>,
    object: FileDigest,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Group {
    pub(super) index: FileDigest,
    units: Vec<Unit>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnsafeBootstrap {
    owner: usize,
    constants: usize,
    initializer: usize,
    objects: Group,
}

impl UnsafeBootstrap {
    fn methods(&self, store: &Store) -> Result<Ids> {
        let owner = client_natives::owner(store, self.owner, batch_unsafe::OWNER)?;
        let constants = client_natives::owner(store, self.constants, batch_unsafe::CONSTANTS)?;
        ensure!(
            owner.access == 0x31
                && constants.access == 0x30
                && constants.fields.len() == batch_unsafe::FIELDS.len()
                && constants.fields.iter().zip(batch_unsafe::FIELDS).all(
                    |(field, (name, ty))| field.name == name
                        && field.descriptor == ty
                        && field.access == 0x18
                )
                && constants.methods.iter().any(|m| m.id == self.initializer
                    && m.name == "<clinit>"
                    && m.descriptor == "()V"
                    && m.access == 8
                    && m.code_sha256.is_some()),
            "Different UnsafeConstants declaration"
        );
        let mut ids = Ids::new();
        for (name, descriptor, flags, _) in batch_unsafe::SPECS {
            let m = owner
                .methods
                .iter()
                .find(|m| m.name == name && m.descriptor == descriptor)
                .context("Missing Unsafe bootstrap method")?;
            ensure!(
                m.access == flags && m.code_sha256.is_none() && ids.insert(m.id),
                "Different Unsafe native declaration"
            );
        }
        Ok(ids)
    }

    fn verify(&self, dir: &Path, link: &mut LinkInputs, ids: &Ids) -> Result<()> {
        self.objects
            .verify(&dir.join("unsafe-bootstrap"), "index.zip", link, ids)?;
        ensure!(
            link.defines("boom_java_unsafe_pool")
                && link.defines(&format!("boom_class{}", self.owner))
                && link.defines(&format!("boom_class{}", self.constants))
                && link.defines(&format!("boom_m{}_body", self.initializer))
                && (0..batch_unsafe::FIELDS.len())
                    .all(|i| link.defines(&format!("boom_s{}_{i}", self.constants))),
            "Incomplete Unsafe bootstrap storage"
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    key: String,
    types: Group,
    classes: Group,
    strings: Group,
    mirrors: Group,
    unsafe_bootstrap: Option<UnsafeBootstrap>,
    services: client_bootstrap::Services,
    owners: BTreeMap<String, usize>,
    frames: Group,
    frame_source: FileDigest,
    caller_class: usize,
    unresolved: Names,
    linked: bool,
    game_executed: bool,
}

// One layout for both generation and cache verification. Paths come from the
// compiler, never from JSON. The executable's hash is part of the entry key.
// Only a successful pass of this launch may supply these digests. They
// are not deserialized from a disk cache. The staging directory is owned
// by client_entry::Retry until the successor has passed inspection.
#[derive(Default)]
pub(super) struct Compiled {
    base: String,
    root: std::path::PathBuf,
    groups: BTreeMap<String, Vec<Unit>>,
}

pub(super) struct AssemblyPass<'a> {
    pub(super) root: &'a Path,
    prior: Option<&'a Compiled>,
    next: Compiled,
    reused: usize,
}

impl<'a> AssemblyPass<'a> {
    pub(super) fn new(root: &'a Path, base: &str, prior: Option<&'a Compiled>) -> Self {
        let prior = prior.filter(|p| {
            !base.is_empty()
                && p.base == base
                && p.root != root
                && p.root.parent().and_then(Path::parent) == root.parent().and_then(Path::parent)
        });
        Self {
            root,
            prior,
            next: Compiled {
                root: root.to_owned(),
                base: base.to_owned(),
                groups: BTreeMap::new(),
            },
            reused: 0,
        }
    }

    pub(super) fn finish(self) -> Compiled {
        if self.prior.is_some() {
            let total = self.next.groups.values().map(Vec::len).sum::<usize>();
            eprintln!(
                "BoomAOT: reused {} of {total} metadata and call units on retry",
                self.reused
            );
        }
        self.next
    }

    pub(super) fn assemble(
        &mut self,
        dir: &Path,
        index: FileDigest,
        sources: impl AsRef<[AssemblyUnit]>,
    ) -> Result<Group> {
        let name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .context("Missing metadata group")?;
        ensure!(
            dir.parent() == Some(self.root) && !self.next.groups.contains_key(name),
            "Unexpected or duplicate metadata group {name}"
        );
        let previous = self.prior.and_then(|p| {
            p.groups
                .get(name)
                .map(|units| (p.root.join(name), units.as_slice()))
        });
        let (group, count) = assemble_with_jobs(
            dir,
            index,
            sources.as_ref(),
            crate::parallel::recommended_jobs(),
            previous,
        )?;
        self.reused += count;
        self.next
            .groups
            .insert(name.to_owned(), group.units.clone());
        Ok(group)
    }
}

// Source generation runs on every pass. Reuse exactly one position in
// the same group, never a stale index, layout, import list or linked image.
fn reuse_unit(dir: &Path, asm: &Path, source: &AssemblyUnit, previous: &Unit) -> Result<bool> {
    if previous.assembly != source.assembly.digest {
        return Ok(false);
    }
    let fresh = client_graph::checked(asm, &previous.assembly)?;
    if !assembly_cache::self_contained(&fresh) {
        return Ok(false);
    }
    let name = format!("{:04}.asm", source.id);
    let old = dir.join(&name);
    let original = if let Some(archive) = &previous.source_archive {
        client_graph::read_archive(
            &old.with_extension("asm.zip"),
            archive,
            &name,
            &previous.assembly,
        )?
    } else {
        client_graph::checked(&old, &previous.assembly)?
    };
    ensure!(original == fresh, "Metadata changed since previous pass");
    client_graph::restore_checked(
        &old.with_extension("obj"),
        &asm.with_extension("obj"),
        &previous.object,
    )?;
    if let Some(archive) = &previous.source_archive {
        client_graph::restore_checked(
            &old.with_extension("asm.zip"),
            &asm.with_extension("asm.zip"),
            archive,
        )?;
        fs::remove_file(asm)?;
    }
    Ok(true)
}

fn assemble_with_jobs(
    dir: &Path,
    index: FileDigest,
    sources: &[AssemblyUnit],
    jobs: usize,
    previous: Option<(std::path::PathBuf, &[Unit])>,
) -> Result<(Group, usize)> {
    // Validate the entire numbering before giving workers their own paths.
    for (id, source) in sources.iter().enumerate() {
        ensure!(
            source.id == id && Path::new(&source.assembly.path) == dir.join(format!("{id:04}.asm")),
            "Different client metadata source"
        );
    }
    let shared = super::client_storage::SharedFiles::for_group(dir);
    if let Some(s) = &shared {
        s.share(&dir.join("index.zip"));
    }
    let compile = |_: usize, source: &AssemblyUnit| -> Result<(Unit, bool)> {
        let id = source.id;
        let asm = dir.join(format!("{id:04}.asm"));
        let obj = asm.with_extension("obj");
        let log = asm.with_extension("log");
        if let Some((old, units)) = &previous
            && let Some(unit) = units.get(id)
            && reuse_unit(old, &asm, source, unit)?
        {
            return Ok((unit.clone(), true));
        }
        let result = assembly_cache::assemble(&asm, &obj, &log, None)?;
        if !result.success {
            let detail = fs::read_to_string(log).unwrap_or_default();
            anyhow::bail!(
                "Cannot assemble client metadata {}: {}",
                asm.display(),
                detail.chars().take(512).collect::<String>()
            );
        }
        ensure!(
            result.cache.assembly_sha256 == source.assembly.digest.sha256,
            "Metadata changed during assembly"
        );
        let shared_source = shared.as_ref().is_some_and(|s| s.share(&asm));
        let source_archive = if !shared_source && source.assembly.digest.size >= 1024 * 1024 {
            // Keep the exact MASM source, even for large literal and dispatch
            // tables. Remove only this generation's verified private copy.
            let body = client_graph::checked(&asm, &source.assembly.digest)?;
            let packed = asm.with_extension("asm.zip");
            let name = format!("{id:04}.asm");
            let digest = client_graph::archive_file(&packed, &name, &body)?;
            if let Some(s) = &shared {
                s.share(&packed);
            }
            client_graph::verify_archive(&packed, &digest, &name, &source.assembly.digest)?;
            fs::remove_file(&asm)?;
            Some(digest)
        } else {
            None
        };
        if let Some(s) = &shared {
            s.share(&obj);
        }
        Ok((
            Unit {
                source_archive,
                assembly: source.assembly.digest.clone(),
                object: files::digest(&obj)?,
            },
            false,
        ))
    };
    // Bound simultaneous ml64 processes and source/archive verification.
    // Only complete, ordered batches can enter the group's manifest.
    let width = jobs.clamp(1, client_graph::MAX_ASSEMBLERS);
    let mut units = Vec::with_capacity(sources.len());
    for batch in sources.chunks(width) {
        if let [one] = batch {
            units.push(compile(0, one)?);
        } else {
            for result in crate::parallel::ordered_map(batch, width, compile)?.results {
                units.push(result?);
            }
        }
    }
    let reused = units.iter().filter(|(_, hit)| *hit).count();
    let units = units.into_iter().map(|(unit, _)| unit).collect();
    Ok((Group { index, units }, reused))
}

impl Group {
    pub(super) fn matches_source(&self, source: &str) -> bool {
        self.units.len() == 1 && self.units[0].assembly == files::digest_bytes(source.as_bytes())
    }
    pub(super) fn matches_unit(&self, id: usize, source: &str) -> bool {
        self.units
            .get(id)
            .is_some_and(|u| u.assembly == files::digest_bytes(source.as_bytes()))
    }
    pub(super) fn unit_count(&self) -> usize {
        self.units.len()
    }

    pub(super) fn objects(
        &self,
        dir: &Path,
        index: &str,
        link: &mut LinkInputs,
    ) -> Result<(Vec<u8>, Names, Names)> {
        let data = client_graph::checked(&dir.join(index), &self.index)?;
        let mut exports = Names::new();
        let mut imports = Names::new();
        for (id, unit) in self.units.iter().enumerate() {
            let asm = dir.join(format!("{id:04}.asm"));
            if let Some(archive) = &unit.source_archive {
                client_graph::verify_archive(
                    &asm.with_extension("asm.zip"),
                    archive,
                    &format!("{id:04}.asm"),
                    &unit.assembly,
                )?;
            } else {
                client_graph::checked(&asm, &unit.assembly)?;
            }
            let object = client_graph::checked(&asm.with_extension("obj"), &unit.object)?;
            let (defs, refs) = assembly_cache::coff_symbols(&object)?;
            link.object(asm.with_extension("obj"), &unit.object)?;
            ensure!(
                !defs.is_empty() && exports.is_disjoint(&defs),
                "Empty or duplicate client object"
            );
            exports.extend(defs);
            imports.extend(refs);
        }
        Ok((data, exports, imports))
    }

    fn verify(&self, dir: &Path, index: &str, link: &mut LinkInputs, natives: &Ids) -> Result<()> {
        let mut expected: Names = natives
            .iter()
            .flat_map(|id| [format!("boom_m{id}"), format!("boom_m{id}_native")])
            .collect();
        ensure!(!self.units.is_empty(), "Empty client metadata group");
        let (_, defs, refs) = self.objects(dir, index, link)?;
        for name in &defs {
            if client_graph::method(name.trim_end_matches("_native"))?.is_some() {
                ensure!(expected.remove(name), "Unexpected metadata method {name}");
            }
        }
        ensure!(expected.is_empty(), "Missing metadata native methods");
        link.extend(defs, refs)
    }
}

impl Manifest {
    pub(super) fn read(dir: &Path, key: &str, digest: &FileDigest) -> Result<Self> {
        let data = client_graph::checked(&dir.join("metadata.json"), digest)?;
        let report: Self = serde_json::from_slice(&data)?;
        ensure!(
            report.key == key && !report.linked && !report.game_executed,
            "Invalid client metadata receipt"
        );
        Ok(report)
    }

    // Replay the same literal edges from the checked source index, including
    // those in Main, whose method bodies are outside the dependency waves.
    pub(super) fn literal_targets(&self, dir: &Path) -> Result<BTreeMap<String, usize>> {
        #[derive(Deserialize)]
        struct Literal {
            label: String,
            caller_class: usize,
            constant: u16,
            type_id: usize,
        }
        let data =
            client_graph::checked(&dir.join("class-literals/index.zip"), &self.mirrors.index)?;
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(data))?;
        let mut targets = BTreeMap::new();
        client_calls::rows(&mut zip, "sites.jsonl", |s: Literal| {
            ensure!(
                s.constant != 0
                    && s.label == format!("{LITERAL}{}_{}", s.caller_class, s.constant)
                    && targets.insert(s.label, s.type_id).is_none(),
                "Wrong or duplicate Class literal in client index"
            );
            Ok(())
        })?;
        Ok(targets)
    }

    fn inspect(
        &self,
        dir: &Path,
        link: &mut LinkInputs,
        natives: &Ids,
        unsafe_ids: &Ids,
        store: &Store,
        lookup: &super::client_lookup::Roots,
    ) -> Result<(Names, Ids)> {
        let none = Ids::new();
        self.types
            .verify(&dir.join("runtime-metadata"), "index.zip", link, &none)?;
        self.classes
            .verify(&dir.join("class-state"), "index.zip", link, &none)?;
        self.strings
            .verify(&dir.join("string-literals"), "index.zip", link, &none)?;
        let h = client_natives::owner(store, self.caller_class, "jdk/internal/reflect/Reflection")?;
        let caller = h
            .methods
            .iter()
            .find(|m| m.name == "getCallerClass" && m.descriptor == "()Ljava/lang/Class;")
            .context("Missing JDK native caller")?;
        ensure!(
            caller.access == 0x109 && caller.code_sha256.is_none(),
            "Wrong JDK native caller"
        );
        client_graph::verify_archive(
            &dir.join("frames/index.zip"),
            &self.frames.index,
            "methods.json",
            &self.frame_source,
        )?;
        self.frames.verify(
            &dir.join("frames"),
            "index.zip",
            link,
            &Ids::from([caller.id]),
        )?;
        ensure!(
            link.defines("boom_java_caller_pool")
                && link.defines(&format!("boom_trace_method{}", caller.id)),
            "Missing caller frame"
        );
        self.mirrors
            .verify(&dir.join("class-literals"), "index.zip", link, natives)?;
        if let Some(bootstrap) = &self.unsafe_bootstrap {
            bootstrap.verify(dir, link, unsafe_ids)?;
        }
        let mut service_ids = self.services.inspect(dir, store, link, lookup)?;
        ensure!(service_ids.insert(caller.id), "Duplicate caller service");
        for name in [
            "boom_trace_pool",
            "boom_java_class_pool",
            "boom_runtime_type_map",
            "boom_heap_ptr",
            "boom_java_string_literal_pool",
            "boom_java_vm_properties_pool",
            "boom_java_properties_string_pool",
            "boom_batch_class_descriptors",
            "boom_default_mxcsr",
            "boom_java_check_deep_stack",
        ] {
            ensure!(link.defines(name), "Missing client metadata export {name}");
        }
        let missing = link.unresolved();
        ensure!(
            !missing.contains("boom_java_unsafe_pool"),
            "Missing Unsafe constants provider"
        );
        for name in &missing {
            ensure!(
                number(name, "boom_trace_method")?.is_none(),
                "Incomplete client metadata for {name}"
            );
        }
        Ok((missing, service_ids))
    }
}

pub(super) fn verify(
    store: &Store,
    dir: &Path,
    report: &Manifest,
    link: &mut LinkInputs,
    lookup: &super::client_lookup::Roots,
) -> Result<(usize, usize, BTreeMap<usize, String>)> {
    let mut headers = BTreeMap::new();
    for (name, id) in &report.owners {
        ensure!(
            batch_classes::SPECS.iter().any(|s| s.0 == name),
            "Unexpected mirror class"
        );
        headers.insert(name.as_str(), client_natives::owner(store, *id, name)?);
    }
    let mut natives = Ids::new();
    for (owner, name, descriptor, flags, _) in batch_classes::SPECS {
        let h = headers.get(owner).context("Missing Class native owner")?;
        let m = h
            .methods
            .iter()
            .find(|m| m.name == name && m.descriptor == descriptor)
            .context("Missing Class native")?;
        ensure!(
            m.access == flags && m.code_sha256.is_none() && natives.insert(m.id),
            "Different Class native declaration"
        );
    }
    let unsafe_ids = report
        .unsafe_bootstrap
        .as_ref()
        .map(|b| b.methods(store))
        .transpose()?
        .unwrap_or_default();
    let classes = report.services.check_arguments(dir, &report.types)?;
    let old = link.unresolved();
    let (remaining, service_ids) =
        report.inspect(dir, link, &natives, &unsafe_ids, store, lookup)?;
    let provided = natives
        .iter()
        .chain(&unsafe_ids)
        .chain(&service_ids)
        .filter(|id| old.contains(&format!("boom_m{id}")))
        .count();
    ensure!(
        remaining == report.unresolved,
        "Different client metadata imports"
    );
    Ok((provided, report.services.array_type, classes))
}

// JNA supplies the first application-defined native frames. Accept only
// its registered declarations. Every JDK frame keeps its bootstrap identity.
fn native_frame(m: &batch_frames::FrameMethod, access: u16) -> bool {
    !m.assembly_emitted
        && m.code_sha256.is_none()
        && m.code_length == 0
        && m.flags & 32 != 0
        && m.access == access
        && m.source_id == client_bootstrap::service_source(&m.class_name)
        && m.loader == client_bootstrap::service_loader(&m.class_name)
        && (m.loader == "bootstrap"
            || super::client_jna::SPECS
                .iter()
                .any(|&(owner, name, desc, flags, _)| {
                    owner == m.class_name
                        && name == m.name
                        && desc == m.descriptor
                        && flags == m.access
                }))
}

pub(super) fn build(
    session: &ReplaySession<'_>,
    store: &Store,
    inputs: &crate::lock::InputLock,
    assembly: &mut AssemblyPass<'_>,
    key: &str,
    link: &mut LinkInputs,
    mut sites: Sites,
    lookup: &super::client_lookup::Roots,
) -> Result<(FileDigest, FileDigest)> {
    let dir = assembly.root;
    let imports = link.unresolved();
    let mut needs = Needs::collect(&imports)?;
    client_bootstrap::Services::add_owners(session, &mut needs.classes)?;
    needs
        .fields
        .extend(super::client_process::maps(session.catalog())?);
    needs
        .fields
        .extend(super::client_stack_walk::maps(session)?);
    needs.fields.extend(super::client_phase2::maps(session)?);
    needs.fields.extend(super::client_nio::maps(session)?);
    needs.classes.extend(lookup.classes.keys().copied());
    needs.classes.extend(&link.reflective);
    needs
        .classes
        .extend(lookup.providers.classes.keys().copied());
    if !lookup.hidden_methods.is_empty() {
        // Injected invokers have neither static fields nor <clinit>, so
        // bytecode references alone need not request their ClassState.
        needs.classes.extend(
            session
                .catalog()
                .nodes
                .iter()
                .filter(|n| {
                    super::client_injected::application_source(&n.origin.source_id)
                        || n.origin.source_id == super::client_proxy::SOURCE
                })
                .map(|n| n.id),
        );
        needs
            .fields
            .insert(super::client_hidden::data_map(session.catalog())?);
    }
    let callers = batch_frames::source_methods(session.catalog())?;
    let caller = &callers[0];
    // Class lookup enters a native frame for the caller-sensitive lookup.
    // Keep the original zero-length declaration, never a generated Java body.
    let lookup_traces: BTreeMap<_, _> =
        super::batch_class_lookup::client_methods(session.catalog())?
            .into_iter()
            .map(|m| (m.method, m.access))
            .collect();
    let workers = super::client_workers::declarations(session.catalog())?;
    let phase2 = super::client_phase2::declarations(session.catalog())?;
    let mut native_frames = BTreeMap::from([(caller.method, 0x109)]);
    native_frames.insert(super::client_hidden::native(session.catalog())?.1, 0x108);
    native_frames.insert(super::client_proxy::native(session.catalog())?.1, 0x108);
    native_frames.extend(lookup_traces);
    let process_methods = super::client_process::trace_methods(session.catalog())?;
    for name in [
        super::client_domains::URI,
        super::client_domains::SOURCE,
        super::client_domains::LOADER,
        super::client_workers::INSTANTIATION,
        super::client_workers::ILLEGAL,
    ] {
        needs
            .classes
            .insert(super::client_process::java(session.catalog(), name)?);
    }
    let clone = super::client_clone::declaration(session.catalog())?;
    let handle_methods = super::client_handles::declarations(session.catalog())?;
    let array_methods = super::client_arrays::declarations(session.catalog())?;
    for method in workers
        .iter()
        .chain(&phase2)
        .chain([&clone])
        .chain(&process_methods)
        .chain(&handle_methods)
        .chain(&array_methods)
    {
        ensure!(
            native_frames.insert(method.method, method.access).is_none(),
            "Duplicate native frame"
        );
    }
    for (owner, name, desc, access, _) in super::client_invoke::SPECS
        .into_iter()
        .chain(super::client_fields::SPECS)
        .chain([super::client_nesting::NESTMATES])
    {
        let (_, id) = client_reflection::member(session.catalog(), owner, name, desc, access)?;
        ensure!(
            native_frames.insert(id, access).is_none(),
            "Duplicate reflection native frame"
        );
    }
    needs.traces.extend(native_frames.keys().copied());
    let lambdas = sites.calls.lambdas.selected(session, &imports);
    needs
        .classes
        .extend(lambdas.iter().flat_map(|e| e.classes()));
    needs.classes.extend(sites.calls.concat_owner(session)?);
    needs.classes.extend(sites.calls.records.owner(session)?);
    needs
        .classes
        .extend(sites.calls.switches.owner(session.catalog())?);
    let catalog = session.catalog();
    let mut work: Vec<_> = needs.classes.iter().copied().collect();
    while let Some(id) = work.pop() {
        ensure!(id < catalog.nodes.len(), "Unknown client class state");
        // Invalid hierarchies remain diagnosed by the shared generator. It
        // withholds their descriptors and propagates the missing dependency.
        if let Ok(deps) = hierarchy::initialization_dependencies(catalog, id) {
            for parent in deps {
                if needs.classes.insert(parent) {
                    work.push(parent);
                }
            }
        }
    }
    // Include uncalled classes for InnerClasses flags, fields, methods and constructors.
    // This expands the source scan, never the set of initialized classes.
    let owners: Ids = (0..catalog.nodes.len()).collect();
    let mut reflection = client_reflection::Sources::default();
    let mirror_owners = batch_classes::SPECS
        .iter()
        .map(|s| Ok((s.0.to_owned(), catalog.lookup("bootstrap", s.0)?)))
        .collect::<Result<BTreeMap<_, _>>>()?;
    let mut class_literals = BTreeMap::new();
    let mut states = vec![];
    let mut literals = vec![];
    let mut methods = vec![];
    let mut sources = super::client_stack_elements::Sources::default();
    session.visit_classes(&owners, &ClassArchives::default(), |class, original| {
        reflection.capture(session, class.class_id, original)?;
        sites.calls.capture(class)?;
        sites.calls.poly.capture(session, class, original)?;
        sites.calls.switches.capture(catalog, class, original)?;
        sites
            .calls
            .records
            .capture(session, class, original, &mut needs.fields)?;
        let id = class.class_id;
        let emitted = |i: usize| link.defines(&format!("boom_m{}_body", class.methods[i].id));
        super::client_unsafe::capture(session, class, emitted, &mut needs.fields);
        if needs.classes.contains(&id) {
            let state = ClassState::capture(class, |i| Ok(emitted(i)));
            for field in &state.fields {
                if let Some(cp) = field.string_constant {
                    needs.constants.entry(id).or_default().insert(cp);
                }
            }
            states.push(state);
        }
        if let Some(constants) = needs.constants.get(&id) {
            for cp in constants {
                match class.constants.get(cp) {
                    Some(Constant::StringUtf16(text)) => literals.push(batch_literals::Request {
                        class_id: id,
                        constant: *cp,
                        utf16: text.clone(),
                    }),
                    Some(Constant::Class(name)) => {
                        let label = format!("{LITERAL}{id}_{cp}");
                        let site = sites
                            .literals
                            .remove(&label)
                            .context("Missing source Class literal call")?;
                        let loader = &class.origin.loader;
                        let target = if name.starts_with('[') {
                            session
                                .universe()
                                .array_id(catalog, loader, &JavaType::field(name)?)?
                        } else {
                            catalog.lookup(loader, name)?
                        };
                        ensure!(
                            site.type_id == target && site.class_sha256 == class.origin.sha256,
                            "Different Class literal target"
                        );
                        class_literals.insert(label, site);
                    }
                    // Leave unsupported reference literals visible to the linker.
                    Some(Constant::MethodType(_) | Constant::Handle(_)) => {}
                    _ => anyhow::bail!("Invalid client literal {id}/{cp}"),
                }
            }
        }
        if class.methods.iter().any(|m| needs.traces.contains(&m.id)) {
            let records = batch_frames::capture_selected(
                catalog,
                original,
                id,
                &class.origin,
                emitted,
                |index| needs.traces.contains(&catalog.nodes[id].method_ids[index]),
            );
            sources.capture(original, &catalog.nodes[id].method_ids, &records)?;
            for m in records {
                if let Some(&access) = native_frames.get(&m.id) {
                    ensure!(
                        native_frame(&m, access),
                        "Invalid native trace method {}.{}{}",
                        m.class_name,
                        m.name,
                        m.descriptor
                    );
                } else {
                    ensure!(
                        m.assembly_emitted && m.code_sha256.is_some() && m.code_length > 0,
                        "Missing original Java trace method"
                    );
                }
                methods.push(m);
            }
        }
        Ok(())
    })?;
    methods.sort_by_key(|m| m.id);
    ensure!(
        methods
            .iter()
            .map(|m| m.id)
            .eq(needs.traces.iter().copied()),
        "Trace methods differ from original declarations"
    );
    let layouts = session.layouts();
    let universe = session.universe();
    let types = batch_metadata::generate_selected(
        catalog,
        layouts,
        universe,
        dir,
        false,
        Some(&needs.fields),
    )?;
    // Later builders need the indices and layouts, not the expanded MASM
    // files. Finish each large group before emitting the next one.
    let type_group = assembly.assemble(
        &dir.join("runtime-metadata"),
        types.index.digest.clone(),
        &types.units,
    )?;
    let strings = batch_literals::generate(catalog, layouts, universe, literals, dir, false)?;
    let string_group = assembly.assemble(
        &dir.join("string-literals"),
        strings.index.digest.clone(),
        &strings.units,
    )?;
    let modules = session.system_modules()?;
    let (mirrors, natives) = batch_classes::generate(
        catalog,
        layouts,
        &types,
        &strings,
        class_literals,
        Some(&modules.graph),
        dir,
        false,
    )?;
    ensure!(
        mirrors
            .loader_keys
            .iter()
            .map(String::as_str)
            .eq(super::client_services::LOADERS),
        "Unexpected built-in loader order"
    );
    // The post-initialization hook imports the Unsafe pool. Its cells start
    // with Java defaults and are populated only by the assembly runtime.
    let has_hook = states
        .iter()
        .any(|s| s.vm_post_initializer == Some("unsafe_constants"));
    let classes = batch_class_state::generate_selected(catalog, states, dir, false)?;
    let class_group = assembly.assemble(
        &dir.join("class-state"),
        classes.index.digest.clone(),
        &classes.units,
    )?;
    let unsafe_fields = super::batch_unsafe_fields::generate(
        catalog,
        universe,
        &types,
        &strings.source_layout,
        Some(&classes),
        dir,
        false,
    )?
    .0;
    let phase2 = super::client_phase2::build(
        session,
        assembly,
        &mirrors,
        &modules,
        &phase2,
        &lookup.callbacks,
        &inputs.java,
        &unsafe_fields,
    )?;
    let mirrors = assembly.assemble(
        &dir.join("class-literals"),
        mirrors.index.digest,
        mirrors.units,
    )?;
    let (unsafe_bootstrap, unsafe_ids) = if has_hook {
        let (b, ids) = batch_unsafe::generate(catalog, &types, &classes, dir, false)?;
        (
            Some(UnsafeBootstrap {
                owner: b.class_id,
                constants: b.constants_class_id,
                initializer: b.constants_initializer,
                objects: assembly.assemble(
                    &dir.join("unsafe-bootstrap"),
                    b.index.digest,
                    b.units,
                )?,
            }),
            ids,
        )
    } else {
        (None, Ids::new())
    };
    ensure!(
        strings.compact_strings,
        "Reflection requires the compact string layout"
    );
    let handles = super::client_handles::build(
        session,
        assembly,
        &types,
        &reflection.sensitive,
        &handle_methods,
    )?;
    let reflection = reflection.build(
        session,
        assembly,
        &types,
        &classes,
        link,
        &strings.source_layout,
    )?;
    let omitted: Ids = types.omitted_classes.iter().copied().collect();
    for method in &mut methods {
        if omitted.contains(&method.class_id) {
            method.flags |= 128;
        }
    }
    let domains = super::client_lambdas::bootstrap_domains(session, &lambdas, link)?;
    let process = super::client_process::build(
        session,
        assembly,
        &types,
        &strings,
        &methods,
        sources,
        lookup,
        &domains,
        &link.lambda_hosts,
    )?;
    let workers = super::client_workers::build(
        catalog,
        assembly,
        &types,
        &sites.calls,
        &lookup.callbacks,
        &workers,
    )?;
    let services = client_bootstrap::Services::build(
        session,
        inputs,
        assembly,
        &types,
        &classes,
        &strings,
        reflection,
        process,
        workers,
        phase2,
        handles,
        unsafe_fields,
    )?;
    let string_layout = strings.source_layout;
    let frame_dir = dir.join("frames");
    fs::create_dir(&frame_dir)?;
    let (index, frame_source) = {
        let data = serde_json::to_vec(&methods)?;
        (
            client_graph::archive_file(&frame_dir.join("index.zip"), "methods.json", &data)?,
            files::digest_bytes(&data),
        )
    };
    let symbols = Symbols::new()?;
    let pool = write_unit(
        &symbols,
        &frame_dir.join("0000.asm"),
        0,
        &batch_frames::pool(&methods)?,
        false,
    )?;
    let caller_unit = write_unit(
        &symbols,
        &frame_dir.join("0001.asm"),
        1,
        &batch_frames::caller_module(&methods, caller, true)?,
        false,
    )?;
    let mut helpers = numeric::shared_numeric_module();
    helpers.push('\n');
    helpers.push_str(include_str!(
        "../../native/kernels/java_stack_budget.asm.inc"
    ));
    let kernel = write_unit(&symbols, &frame_dir.join("0002.asm"), 2, &helpers, false)?;
    let frames = assembly.assemble(&frame_dir, index, vec![pool, caller_unit, kernel])?;
    let mut report = Manifest {
        key: key.to_string(),
        types: type_group,
        classes: class_group,
        strings: string_group,
        mirrors,
        unsafe_bootstrap,
        services,
        owners: mirror_owners,
        frames,
        frame_source,
        caller_class: caller.class_id,
        unresolved: Names::new(),
        linked: false,
        game_executed: false,
    };
    report.unresolved = report
        .inspect(dir, link, &natives, &unsafe_ids, store, lookup)?
        .0;
    let calls = sites
        .calls
        .build(session, &string_layout, assembly, key, link)?;
    session.verify_graph_inputs()?;
    let path = dir.join("metadata.json");
    files::write_atomic(&path, &serde_json::to_vec(&report)?)?;
    Ok((files::digest(&path)?, calls))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    fn sample_units(dir: &Path) -> Result<Vec<AssemblyUnit>> {
        let symbols = Symbols::new()?;
        (0..4).map(|id| {
            let mut body = format!(
                "boom_metadata_{id} PROC\n call boom_import_{id}\n ret\nboom_metadata_{id} ENDP\n"
            );
            if id == 1 {
                body.push_str(&";0123456789abcdef\n".repeat(60_000));
            }
            write_unit(&symbols, &dir.join(format!("{id:04}.asm")), id, &body, false)
        }).collect()
    }

    #[cfg(windows)]
    #[test]
    fn metadata_workers_preserve_unit_order_and_source_archives() -> Result<()> {
        let mut baseline = None;
        for jobs in [1, 2, 64] {
            let tmp = tempfile::tempdir()?;
            let dir = tmp.path();
            let sources = sample_units(dir)?;
            fs::write(dir.join("index"), b"table")?;
            let index = files::digest_bytes(b"table");
            let (group, _) = assemble_with_jobs(dir, index, &sources, jobs, None)?;
            assert_eq!(group.unit_count(), sources.len());
            for (id, (input, unit)) in sources.iter().zip(&group.units).enumerate() {
                assert_eq!(unit.assembly, input.assembly.digest);
                assert_eq!(unit.source_archive.is_some(), id == 1);
                assert_eq!(dir.join(format!("{id:04}.asm")).exists(), id != 1);
                let bytes = client_graph::checked(&dir.join(format!("{id:04}.obj")), &unit.object)?;
                let (defs, refs) = assembly_cache::coff_symbols(&bytes)?;
                assert_eq!(defs, Names::from([format!("boom_metadata_{id}")]));
                assert_eq!(refs, Names::from([format!("boom_import_{id}")]));
            }
            let seen = group.objects(dir, "index", &mut LinkInputs::default())?;
            assert_eq!(seen, *baseline.get_or_insert_with(|| seen.clone()));
            fs::write(dir.join("0001.asm.zip"), b"changed")?;
            assert!(
                group
                    .objects(dir, "index", &mut LinkInputs::default())
                    .is_err()
            );
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn invalid_metadata_stops_before_scheduling_more_units() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let mut sources = sample_units(dir)?;
        let index = files::digest_bytes(b"table");
        sources.swap(2, 3);
        assert!(assemble_with_jobs(dir, index.clone(), &sources, 3, None).is_err());
        assert!(!dir.join("0000.obj").exists());
        sources.swap(2, 3);
        sources[1].assembly.digest = files::digest_bytes(b"wrong");
        let failure = assemble_with_jobs(dir, index, &sources, 64, None);
        assert!(
            failure
                .err()
                .unwrap()
                .to_string()
                .contains("Metadata changed")
        );
        assert!(dir.join("0001.asm").exists());
        assert!(!dir.join("0003.obj").exists());
        Ok(())
    }

    #[cfg(windows)]
    fn pass_sources(root: &Path, name: &str) -> Result<Vec<AssemblyUnit>> {
        let dir = root.join(name);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("index"), b"table")?;
        sample_units(&dir)
    }

    #[cfg(windows)]
    #[test]
    fn metadata_retry_reuses_only_identical_inputs_and_rechecks_the_group() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let previous = tempfile::tempdir_in(tmp.path())?;
        let a = previous.path().join("code");
        let b = tmp.path().join("second/code");
        let index = files::digest_bytes(b"table");
        let mut first = AssemblyPass::new(&a, "same-base", None);
        let group = first.assemble(
            &a.join("tables"),
            index.clone(),
            pass_sources(&a, "tables")?,
        )?;
        let baseline = group.objects(&a.join("tables"), "index", &mut LinkInputs::default())?;
        assert_eq!(first.reused, 0);
        let old = first.finish();
        let mut next = AssemblyPass::new(&b, "same-base", Some(&old));
        let mut units = pass_sources(&b, "tables")?;
        let path = b.join("tables/0002.asm");
        let text = fs::read_to_string(&path)?.replace("boom_import_2", "boom_import_5");
        fs::write(&path, &text)?;
        units[2].assembly.digest = files::digest_bytes(text.as_bytes());
        let result = next.assemble(&b.join("tables"), index.clone(), &units)?;
        assert_eq!(next.reused, 3);
        for i in [0, 1, 3] {
            assert_eq!(result.units[i].object, group.units[i].object);
            assert_eq!(
                result.units[i].source_archive,
                group.units[i].source_archive
            );
        }
        assert!(result.units[1].source_archive.is_some());
        assert!(!b.join("tables/0001.asm").exists());
        assert!(next.assemble(&b.join("tables"), index, &units).is_err());
        // Retry releases the preceding generation before the next link.
        previous.close()?;
        let seen = result.objects(&b.join("tables"), "index", &mut LinkInputs::default())?;
        assert_eq!(seen.1, baseline.1);
        assert!(baseline.2.contains("boom_import_2"));
        assert!(seen.2.contains("boom_import_5") && !seen.2.contains("boom_import_2"));
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn metadata_retry_rejects_corrupt_sources_archives_and_objects() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let a = tmp.path().join("first/code");
        let mut first = AssemblyPass::new(&a, "same-base", None);
        first.assemble(
            &a.join("tables"),
            files::digest_bytes(b"table"),
            pass_sources(&a, "tables")?,
        )?;
        let old = first.finish();
        for label in ["0000.asm", "0001.asm.zip", "0002.obj", "fresh", "occupied"] {
            let b = tmp.path().join(label).join("code");
            let mut next = AssemblyPass::new(&b, "same-base", Some(&old));
            let units = pass_sources(&b, "tables")?;
            let bad = match label {
                "fresh" => b.join("tables/0000.asm"),
                "occupied" => b.join("tables/0001.obj"),
                _ => a.join("tables").join(label),
            };
            let original = fs::read(&bad).ok();
            fs::write(&bad, b"changed")?;
            assert!(
                next.assemble(&b.join("tables"), files::digest_bytes(b"table"), &units)
                    .is_err(),
                "{label}"
            );
            assert_eq!(fs::read(&bad)?, b"changed");
            assert!(next.next.groups.is_empty());
            if let Some(bytes) = original {
                fs::write(&bad, bytes)?;
            }
        }
        Ok(())
    }

    #[test]
    fn metadata_retry_is_scoped_to_one_launch_and_ignores_volatile_input() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let a = temp.path().join("one/code");
        let b = temp.path().join("two/code");
        let c = temp.path().join("elsewhere/three/code");
        let old = AssemblyPass::new(&a, "base", None).finish();
        assert!(AssemblyPass::new(&a, "base", Some(&old)).prior.is_none());
        assert!(AssemblyPass::new(&b, "changed", Some(&old)).prior.is_none());
        assert!(AssemblyPass::new(&c, "base", Some(&old)).prior.is_none());
        assert!(AssemblyPass::new(&b, "base", None).prior.is_none());
        assert!(AssemblyPass::new(&b, "base", Some(&old)).prior.is_some());
        fs::create_dir_all(b.join("table"))?;
        let path = b.join("table/0000.asm");
        let unit = write_unit(&Symbols::new()?, &path, 0, "INCLUDE other.inc\n", false)?;
        let record = Unit {
            assembly: unit.assembly.digest.clone(),
            source_archive: None,
            object: files::digest_bytes(b"not reused"),
        };
        assert!(!reuse_unit(&a.join("table"), &path, &unit, &record)?);
        assert!(!path.with_extension("obj").exists());
        Ok(())
    }

    #[test]
    fn native_frames_preserve_loader_and_declaration_identity() {
        use super::super::client_jna as jna;
        let mut m = batch_frames::FrameMethod {
            id: 42,
            class_id: 7,
            class_sha256: "1".repeat(64),
            loader: jna::LOADER.into(),
            source_id: jna::SOURCE.into(),
            class_name: jna::OWNER.into(),
            name: "sizeof".into(),
            descriptor: "(I)I".into(),
            access: 0x10a,
            code_sha256: None,
            code_length: 0,
            annotations: vec![],
            flags: 32,
            assembly_emitted: false,
        };
        assert!(native_frame(&m, 0x10a));
        m.loader = "bootstrap".into();
        assert!(!native_frame(&m, 0x10a));
        m.loader = jna::LOADER.into();
        m.descriptor = "()I".into();
        assert!(!native_frame(&m, 0x10a));
        m.class_name = "java/lang/System".into();
        m.name = "currentTimeMillis".into();
        m.descriptor = "()J".into();
        m.access = 0x109;
        m.source_id = "jdk:java.base".into();
        assert!(!native_frame(&m, 0x109));
        m.loader = "bootstrap".into();
        assert!(native_frame(&m, 0x109));
        m.assembly_emitted = true;
        assert!(!native_frame(&m, 0x109));
    }

    #[test]
    fn client_demand_is_exact_and_includes_static_only_owners() -> Result<()> {
        let names = [
            "boom_class1",
            "boom_class_ensure32",
            "boom_s6_0",
            "boom_s6_4",
            "boom_field_map12",
            "boom_trace_method23",
            "boom_trace_methods",
            "boom_batch_literal_load_1_3",
            "boom_batch_literal_load_1_8",
            "boom_system_dispatch",
        ];
        let needs = Needs::collect(&names.map(str::to_string).into_iter().collect())?;
        assert_eq!(needs.classes, Ids::from([1, 6]));
        assert_eq!(needs.traces, Ids::from([23]));
        assert_eq!(needs.fields, Ids::from([12]));
        assert_eq!(
            needs.constants,
            BTreeMap::from([(1, BTreeSet::from([3, 8]))])
        );
        for name in [
            "boom_s2_01",
            "boom_class05",
            "boom_batch_literal_load_1_0",
            "boom_batch_literal_load_4_65536",
        ] {
            assert!(Needs::collect(&Names::from([name.into()])).is_err());
        }
        Ok(())
    }

    #[test]
    fn class_literals_must_belong_to_the_calling_method_and_constant() -> Result<()> {
        let mut binding: Binding = serde_json::from_value(serde_json::json!({
            "kind": "literal_resolution", "label": "boom_batch_literal_load_42_11",
            "caller_class":42, "caller_method": 7, "opcode":18, "constant":11,
            "descriptor":"Ljava/lang/Class;", "implemented": false, "resolved_method":null,
            "protocol":"java/lang/Class", "literal_type":12
        }))?;
        let mut sites = Sites::default();
        sites.add(7, "sha", std::slice::from_ref(&binding))?;
        assert_eq!(sites.literals[&binding.label].type_id, 12);
        assert!(sites.add(8, "sha", std::slice::from_ref(&binding)).is_err());
        binding.literal_type = Some(14);
        assert!(sites.add(7, "sha", std::slice::from_ref(&binding)).is_err());
        binding.constant = 12;
        assert!(sites.add(7, "sha", std::slice::from_ref(&binding)).is_err());
        Ok(())
    }

    #[test]
    fn added_objects_can_resolve_old_imports_and_require_new_ones() -> Result<()> {
        let mut link = LinkInputs::default();
        let sym = |s: &str| Names::from([s.into()]);
        link.extend(sym("boom_m7_body"), sym("boom_class2"))?;
        link.extend(sym("boom_class2"), sym("boom_m9_body"))?;
        assert_eq!(link.unresolved(), sym("boom_m9_body"));
        assert!(link.extend(sym("boom_m7_body"), Names::new()).is_err());
        assert_eq!(link.unresolved(), sym("boom_m9_body"));
        Ok(())
    }
}
