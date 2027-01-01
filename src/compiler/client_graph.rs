//! Build a client dependency graph from actual MASM objects. A named method
//! import is a direct edge. A virtual call keeps its adapter and its bindings.
use super::{
    batch_catalog::Catalog,
    batch_compile::Symbols,
    batch_types::Binding,
    client_calls::{CallImports, Expansion},
    client_lookup,
    original_replay::{ReplaySession, Request},
};
use crate::{
    assembly_cache,
    bytecode::ClassArchives,
    files::{self, FileDigest},
    jdk,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

#[path = "client_graph_retry.rs"]
mod retry;
const VULKAN: &str = "Vulkan adapter required";

// Preserve the original owner and descriptor for the assembly renderer.
// Never use a translated GL entry point as a provider for the client.
fn needs_vulkan(owner: &str, name: &str) -> bool {
    owner.starts_with("org/lwjgl/opengl/")
        || owner.starts_with("org/lwjgl/opengles/")
        || owner.starts_with("org/lwjgl/egl/")
        || matches!(
            owner,
            "org/lwjgl/glfw/GLFWNativeWGL" | "org/lwjgl/glfw/GLFWNativeEGL"
        )
        || (owner == "org/lwjgl/glfw/GLFW"
            && matches!(
                name.strip_prefix('n').unwrap_or(name),
                "glfwCreateWindow"
                    | "glfwWindowHint"
                    | "glfwDefaultWindowHints"
                    | "glfwMakeContextCurrent"
                    | "glfwGetCurrentContext"
                    | "glfwSwapBuffers"
                    | "glfwSwapInterval"
                    | "glfwGetProcAddress"
                    | "glfwExtensionSupported"
            ))
}

const PACK_BYTES: usize = 4 << 20;
type Names = BTreeSet<String>;
type Ids = BTreeSet<usize>;
pub(super) type EntryTargets = BTreeMap<String, Ids>;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Method {
    id: usize,
    class_id: usize,
    owner: String,
    source_id: String,
    class_sha256: String,
    name: String,
    descriptor: String,
    code_sha256: Option<String>,
    bindings: Vec<Binding>,
    diagnostic: Option<String>,
}
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Pack {
    members: Ids,
    source_archive: FileDigest,
    assembly: FileDigest,
    object: FileDigest,
}
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wave {
    methods: Vec<Method>,
    objects: Vec<Pack>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Graph {
    key: String,
    ir_identity: String,
    roots: Ids,
    entry_dispatch: EntryTargets,
    expansions: Vec<Expansion>,
    initializers: BTreeMap<usize, Ids>,
    lookup: client_lookup::Roots,
    waves: Vec<Wave>,
    unresolved: Names,
    linked: bool,
    game_executed: bool,
}

pub(crate) struct Summary {
    pub methods: usize,
    pub link: LinkInputs,
    pub withheld: BTreeMap<usize, String>,
    pub entry_dispatch: EntryTargets,
    pub expansions: Vec<Expansion>,
    pub vulkan: usize,
}

pub(super) fn number(s: &str, prefix: &str) -> Result<Option<usize>> {
    let Some(n) = s.strip_prefix(prefix) else {
        return Ok(None);
    };
    if n.is_empty() || !n.bytes().all(|x| x.is_ascii_digit()) {
        return Ok(None);
    }
    let id: usize = n.parse()?;
    ensure!(id.to_string() == n, "Noncanonical nominal symbol {s}");
    Ok(Some(id))
}
pub(super) fn pair(name: &str, prefix: &str) -> Result<Option<(usize, usize)>> {
    let Some(rest) = name.strip_prefix(prefix) else {
        return Ok(None);
    };
    let Some((owner, index)) = rest.split_once('_') else {
        return Ok(None);
    };
    let Some(id) = number(owner, "")? else {
        return Ok(None);
    };
    Ok(number(index, "")?.map(|slot| (id, slot)))
}

pub(super) fn state_owner(name: &str) -> Result<Option<usize>> {
    if let Some(owner) = number(name, "boom_class")? {
        return Ok(Some(owner));
    }
    // A static cell can be imported without a separate class state import
    // (for example, a field read during an initialization method).
    Ok(pair(name, "boom_s")?.map(|(owner, _)| owner))
}

pub(super) fn method(name: &str) -> Result<Option<usize>> {
    number(name.strip_suffix("_body").unwrap_or(name), "boom_m")
}
fn definitions(ids: &Ids) -> Names {
    ids.iter()
        .flat_map(|i| [format!("boom_m{i}"), format!("boom_m{i}_body")])
        .collect()
}

#[derive(Default)]
pub(super) struct LinkInputs {
    defined: Names,
    imports: Names,
    pub(super) reflective: Ids,
    pub(super) lambda_hosts: super::client_domains::LambdaHosts,
    pub objects: BTreeMap<PathBuf, FileDigest>,
}
impl LinkInputs {
    pub(super) fn object(&mut self, path: PathBuf, digest: &FileDigest) -> Result<()> {
        ensure!(
            self.objects.insert(path, digest.clone()).is_none(),
            "Repeated client object path"
        );
        Ok(())
    }
    fn add(&mut self, object: &[u8], ids: &Ids) -> Result<Names> {
        let (defs, refs) = assembly_cache::coff_symbols(object)?;
        ensure!(
            !ids.is_empty() && defs == definitions(ids) && self.defined.is_disjoint(&defs),
            "Wrong or repeated method providers in client object"
        );
        self.defined.extend(defs);
        self.imports.extend(refs.iter().cloned());
        Ok(refs)
    }
    fn roots(dir: &Path, ids: &Ids) -> Result<Self> {
        let mut state = Self::default();
        for id in ids {
            let path = dir.join(format!("method-{id}.obj"));
            let bytes = fs::read(&path)?;
            state.add(&bytes, &Ids::from([*id]))?;
            state.object(path, &files::digest_bytes(&bytes))?;
        }
        Ok(state)
    }
    pub(super) fn extend(&mut self, defs: Names, refs: Names) -> Result<()> {
        ensure!(
            self.defined.is_disjoint(&defs),
            "Conflicting client object definitions"
        );
        self.defined.extend(defs);
        self.imports.extend(refs);
        Ok(())
    }
    // A class literal can be converted to a name and loaded again with
    // initialization enabled. Keep its state and public default constructor
    // only after the ordinary graph has reached a fixed point. A later wave
    // may use more literals, so intersect with actual COFF imports each time.
    fn extend_reflection<'a>(
        &mut self,
        lookup: &client_lookup::Roots,
        literals: impl Iterator<Item = (&'a str, usize)>,
        needed: &mut Ids,
        seen: &mut Ids,
        classes: &mut Ids,
        mut init: impl FnMut(usize) -> Result<Ids>,
    ) -> Result<()> {
        if !needed.is_empty() {
            return Ok(());
        }
        for (label, owner) in literals {
            if let Some(&ctor) = lookup.providers.literal_constructors.get(&owner)
                && self.imports.contains(label)
                && self.reflective.insert(owner)
            {
                needed.insert(ctor);
                if classes.insert(owner) {
                    needed.extend(init(owner)?);
                }
            }
        }
        needed.retain(|id| seen.insert(*id));
        if needed.is_empty() {
            // Java reads the plugin cache as data and discovers these classes
            // by name. Keep their initializers lazy, as for Class literals.
            for (&owner, &ctor) in &lookup.providers.log4j.constructors {
                if self.reflective.insert(owner) {
                    needed.insert(ctor);
                    if classes.insert(owner) {
                        needed.extend(init(owner)?);
                    }
                }
            }
            needed.retain(|id| seen.insert(*id));
        }
        if needed.is_empty() {
            // Resolve module services after lookup constructors.
            // A class literal may already have retained this owner's default
            // constructor, but a named module can supply a distinct factory.
            for (&owner, target) in &lookup.module_providers {
                self.reflective.insert(owner);
                needed.insert(target.method);
                if classes.insert(owner) {
                    needed.extend(init(owner)?);
                }
            }
            needed.retain(|id| seen.insert(*id));
        }
        // Keep each earlier group and its transitive dependencies in place.
        // A class may already be reachable but lack a reflective entry.
        let plugins = &lookup.providers.log4j;
        for roots in [
            &plugins.factories,
            &plugins.configuration_methods,
            &plugins.visitor_methods,
            &lookup.locale_bundles,
            &plugins.plugin_methods,
            &plugins.validator_methods,
        ]
        .into_iter()
        .chain(
            lookup
                .providers
                .log4j_extensions
                .values()
                .map(|r| &r.plugin_methods),
        ) {
            if !needed.is_empty() {
                break;
            }
            for (&owner, methods) in roots {
                self.reflective.insert(owner);
                needed.extend(methods.iter().copied());
                if classes.insert(owner) {
                    needed.extend(init(owner)?);
                }
            }
            needed.retain(|id| seen.insert(*id));
        }
        Ok(())
    }
    pub(super) fn native_methods(&self) -> Result<Ids> {
        let mut methods = Ids::new();
        for name in &self.defined {
            if let Some(base) = name.strip_suffix("_native")
                && let Some(id) = number(base, "boom_m")?
                && self.defines(base)
            {
                methods.insert(id);
            }
        }
        Ok(methods)
    }
    pub(super) fn imports(&self, name: &str) -> bool {
        self.imports.contains(name)
    }
    pub(super) fn defines(&self, name: &str) -> bool {
        self.defined.contains(name)
    }
    pub(super) fn unresolved(&self) -> Names {
        self.imports.difference(&self.defined).cloned().collect()
    }
}

// Include the initialization methods of named classes and their ancestors as
// candidates. Only the assembly runtime may trigger actual class initialization.
fn initializers(catalog: &Catalog, id: usize) -> Result<Ids> {
    let mut pending = vec![id];
    let mut seen = Ids::new();
    let mut found = Ids::new();
    while let Some(cid) = pending.pop() {
        if !seen.insert(cid) {
            continue;
        }
        let node = catalog
            .nodes
            .get(cid)
            .context("Unknown class state in client object")?;
        pending.extend(node.superclass);
        pending.extend(node.interfaces.iter().copied());
        for (index, m) in node.methods.iter().enumerate() {
            if m.name == "<clinit>" && m.descriptor == "()V" && m.access & 8 != 0 {
                found.insert(node.method_ids[index]);
            }
        }
    }
    Ok(found)
}

fn frontier(
    refs: &Names,
    dispatch: &EntryTargets,
    seen: &mut Ids,
    classes: &mut Ids,
    mut init: impl FnMut(usize) -> Result<Ids>,
) -> Result<Ids> {
    let mut needed = Ids::new();
    for name in refs {
        if let Some(targets) = dispatch.get(name) {
            needed.extend(targets);
        }
        if let Some(id) = method(name)? {
            needed.insert(id);
        }
        if let Some(cid) = state_owner(name)?
            && classes.insert(cid)
        {
            needed.extend(init(cid)?);
        }
    }
    needed.retain(|id| seen.insert(*id));
    Ok(needed)
}

// Continue from each exhausted direct walk. A method enters at most once,
// even for cycles, native declarations and withheld graphics methods.
fn expand_methods(
    plan: &Expansion,
    seen: &mut Ids,
    classes: &mut Ids,
    mut init: impl FnMut(usize) -> Result<Ids>,
) -> Result<Ids> {
    let mut needed = plan.targets.clone();
    for lambda in &plan.lambdas {
        needed.extend(lambda.methods());
    }
    for owner in [plan.concat_owner, plan.record_owner]
        .into_iter()
        .flatten()
        .chain(plan.lambdas.iter().flat_map(|e| e.classes()))
    {
        if classes.insert(owner) {
            needed.extend(init(owner)?);
        }
    }
    needed.retain(|id| seen.insert(*id));
    Ok(needed)
}

// Keep the exact ml64 input alongside each object without retaining a
// second uncompressed copy of every dependency's MASM text.
fn archive_source(dir: &Path, index: usize, source: &[u8]) -> Result<FileDigest> {
    archive_file(
        &dir.join(format!("deps-{index}.zip")),
        &format!("deps-{index}.asm"),
        source,
    )
}

pub(super) fn archive_file(path: &Path, name: &str, source: &[u8]) -> Result<FileDigest> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file(
        name,
        SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(1)),
    )?;
    zip.write_all(source)?;
    let bytes = zip.finish()?.into_inner();
    files::write_atomic(path, &bytes)?;
    Ok(files::digest_bytes(&bytes))
}

fn verify_source(dir: &Path, index: usize, pack: &Pack) -> Result<()> {
    verify_archive(
        &dir.join(format!("deps-{index}.zip")),
        &pack.source_archive,
        &format!("deps-{index}.asm"),
        &pack.assembly,
    )
}

pub(super) fn verify_archive(
    path: &Path,
    archive: &FileDigest,
    name: &str,
    source: &FileDigest,
) -> Result<()> {
    read_archive(path, archive, name, source).map(drop)
}

pub(super) fn read_archive(
    path: &Path,
    archive: &FileDigest,
    name: &str,
    source: &FileDigest,
) -> Result<Vec<u8>> {
    let bytes = checked(path, archive)?;
    let mut zip = ZipArchive::new(Cursor::new(bytes))?;
    ensure!(zip.len() == 1, "Unexpected dependency source count");
    let file = zip.by_index(0)?;
    ensure!(
        file.name()? == name
            && file.is_file()
            && file.size() == source.size
            && (1..=512 * 1024 * 1024).contains(&file.size()),
        "Wrong dependency assembly entry"
    );
    let mut text = Vec::new();
    file.take(source.size.saturating_add(1))
        .read_to_end(&mut text)?;
    ensure!(
        files::digest_bytes(&text) == *source,
        "Changed dependency assembly"
    );
    Ok(text)
}

// Keep only a few independent MASM inputs in memory. A graph wave can
// contain hundreds of packs, and its successors depend on actual COFF imports.
pub(super) const MAX_ASSEMBLERS: usize = 3;

#[derive(Default)]
struct PackSource {
    body: String,
    members: Ids,
}

struct Assembled {
    assembly: FileDigest,
    archive: FileDigest,
    object: Vec<u8>,
    restored_from: Option<usize>,
    self_contained: bool,
}

// Only a fresh dependency walk in this play invocation can populate this.
// Never discover candidates by reading an unrelated generation from disk.
pub(crate) struct RetryPacks {
    dir: PathBuf,
    assembler: String,
    packs: Vec<Pack>,
    volatile: Ids,
    proof: Option<retry::Proof>,
}

// numeric::asm_comment wraps the generated Java signature every 100
// characters. A class such as ProcessEnvironment is not a MASM ENVIRON
// dependency. This exception is private to generated dependency packs;
// compare and archive the original, unfiltered bytes in all cases.
fn retry_self_contained(module: &str) -> bool {
    if assembly_cache::self_contained(module.as_bytes()) {
        return true;
    }
    // Only handle plain, LF-delimited lines without MASM continuation.
    if !module.is_ascii()
        || module
            .bytes()
            .any(|c| c == b'\\' || (c.is_ascii_control() && !matches!(c, b'\n' | b'\t')))
    {
        return false;
    }
    let mut code = String::with_capacity(module.len());
    let mut signature = false;
    for line in module.split_inclusive('\n') {
        signature = line.starts_with("; class=") || (signature && line.starts_with("; "));
        if !signature {
            code.push_str(line);
        }
    }
    assembly_cache::self_contained(code.as_bytes())
}

pub(super) fn restore_checked(from: &Path, to: &Path, digest: &FileDigest) -> Result<Vec<u8>> {
    jdk::plain_chain(from)?;
    ensure!(!to.try_exists()?, "Occupied client retry output");
    if fs::hard_link(from, to).is_err() {
        // Volumes without hard links still avoid running ml64 again.
        let bytes = checked(from, digest)?;
        fs::File::create_new(to)?.write_all(&bytes)?;
    }
    checked(to, digest)
}

impl RetryPacks {
    fn restore(&self, from_index: usize, to: &Path, digest: &FileDigest) -> Result<Vec<u8>> {
        let from = self
            .dir
            .join(format!("deps-{from_index}"))
            .with_extension(to.extension().context("Missing pack extension")?);
        restore_checked(&from, to, digest)
    }

    // Objects are position independent. The ZIP member is named for its
    // current output position and must still pass verify_source on replay.
    fn restore_pair(&self, from: usize, dir: &Path, to: usize) -> Result<(Vec<u8>, FileDigest)> {
        let pack = self.packs.get(from).context("Missing retry pack")?;
        ensure!(
            !self.volatile.contains(&from),
            "Cannot restore volatile assembly"
        );
        let obj = dir.join(format!("deps-{to}.obj"));
        let bytes = self.restore(from, &obj, &pack.object)?;
        let archive = if from == to {
            self.restore(from, &obj.with_extension("zip"), &pack.source_archive)?;
            pack.source_archive.clone()
        } else {
            let old = self.dir.join(format!("deps-{from}.zip"));
            jdk::plain_chain(&old)?;
            ensure!(
                !obj.with_extension("zip").try_exists()?,
                "Occupied client retry source"
            );
            let text = read_archive(
                &old,
                &pack.source_archive,
                &format!("deps-{from}.asm"),
                &pack.assembly,
            )?;
            archive_source(dir, to, &text)?
        };
        Ok((bytes, archive))
    }
}

struct Packs<'a> {
    assembler: String,
    previous: Option<RetryPacks>,
    previous_by_method: BTreeMap<usize, usize>,
    reused: usize,
    reordered: usize,
    volatile: Ids,
    dir: &'a Path,
    next: usize,
    width: usize,
    pending: Vec<PackSource>,
    symbols: Symbols,
    shared: Option<super::client_storage::SharedFiles>,
}

impl<'a> Packs<'a> {
    fn new(dir: &'a Path, jobs: usize, previous: Option<RetryPacks>) -> Result<Self> {
        let ml = crate::tools::msvc_command("ml64.exe")?;
        let assembler = files::digest(Path::new(ml.get_program()))?.sha256;
        let previous = previous.filter(|old| old.assembler == assembler && old.dir != dir);
        // Within a launch, a method belongs to exactly one pack. Its first
        // member is a lookup hint only. Check the whole set and MASM digest.
        let mut previous_by_method = BTreeMap::new();
        if let Some(old) = &previous {
            for (i, p) in old.packs.iter().enumerate() {
                let first = *p.members.first().context("Empty retry pack")?;
                ensure!(
                    previous_by_method.insert(first, i).is_none(),
                    "Repeated retry method"
                );
            }
        }
        Ok(Self {
            previous,
            previous_by_method,
            assembler,
            reused: 0,
            reordered: 0,
            volatile: Ids::new(),
            dir,
            next: 0,
            width: jobs.clamp(1, MAX_ASSEMBLERS),
            pending: Vec::new(),
            symbols: Symbols::new()?,
            shared: super::client_storage::SharedFiles::for_code(dir),
        })
    }

    fn snapshot(self, waves: Vec<Wave>) -> RetryPacks {
        RetryPacks {
            dir: self.dir.to_owned(),
            assembler: self.assembler,
            packs: waves.into_iter().flat_map(|wave| wave.objects).collect(),
            volatile: self.volatile,
            proof: None,
        }
    }

    fn assemble(&self, index: usize, source: &PackSource) -> Result<Assembled> {
        let dir = self.dir;
        let obj = dir.join(format!("deps-{index}.obj"));
        let (module, _, _) = self.symbols.module(&source.body);
        let assembly = files::digest_bytes(module.as_bytes());
        let self_contained = retry_self_contained(&module);
        if let Some(previous) = &self.previous
            && let Some(first) = source.members.first()
            && let Some(&from) = self.previous_by_method.get(first)
            && !previous.volatile.contains(&from)
            && let Some(pack) = previous.packs.get(from)
            && pack.members == source.members
            && pack.assembly == assembly
            && self_contained
        {
            let (object, archive) = previous.restore_pair(from, dir, index)?;
            fs::write(
                obj.with_extension("log"),
                "Verified client dependency retry hit.\n",
            )?;
            return Ok(Assembled {
                assembly,
                archive,
                object,
                restored_from: Some(from),
                self_contained,
            });
        }
        let mut source = tempfile::Builder::new()
            .prefix("deps-")
            .suffix(".asm")
            .tempfile_in(dir)?;
        source.write_all(module.as_bytes())?;
        let path = source.into_temp_path();
        let result = assembly_cache::assemble(&path, &obj, &obj.with_extension("log"), None)?;
        path.close()?;
        ensure!(
            result.success
                && result.cache.assembly_sha256 == assembly.sha256
                && result.cache.assembler_sha256 == self.assembler,
            "Client dependency assembly failed for pack {index}"
        );
        let source_archive = archive_source(dir, index, module.as_bytes())?;
        if let Some(shared) = &self.shared {
            shared.share(&obj.with_extension("zip"));
            shared.share(&obj);
        }
        Ok(Assembled {
            assembly,
            archive: source_archive,
            object: fs::read(obj)?,
            restored_from: None,
            self_contained,
        })
    }

    fn submit(
        &mut self,
        source: PackSource,
        wave: &mut Wave,
        state: &mut LinkInputs,
        refs: &mut Names,
    ) -> Result<()> {
        self.pending.push(source);
        if self.pending.len() == self.width {
            self.flush(wave, state, refs)?;
        }
        Ok(())
    }

    fn flush(&mut self, wave: &mut Wave, state: &mut LinkInputs, refs: &mut Names) -> Result<()> {
        // Assign file indices before scheduling. Workers own disjoint names
        // and never mutate the graph. Join them before advancing the wave.
        let compile = |offset, input: &PackSource| self.assemble(self.next + offset, input);
        let ready = match self.pending.as_slice() {
            [] => return Ok(()),
            [one] => vec![compile(0, one)?],
            inputs => crate::parallel::ordered_map(inputs, self.width, compile)?
                .results
                .into_iter()
                .collect::<Result<Vec<_>>>()?,
        };
        for (source, output) in self.pending.drain(..).zip(ready) {
            // Re-read exports and imports even when ml64 was skipped.
            refs.extend(state.add(&output.object, &source.members)?);
            if let Some(from) = output.restored_from {
                self.reused += 1;
                self.reordered += usize::from(from != self.next);
            }
            if !output.self_contained {
                self.volatile.insert(self.next);
            }
            wave.objects.push(Pack {
                members: source.members,
                source_archive: output.archive,
                assembly: output.assembly,
                object: files::digest_bytes(&output.object),
            });
            self.next += 1;
        }
        Ok(())
    }
}

// Keep decoded inputs and emitted MASM bounded independently. A class can
// have many large methods, and a wave can reach most of the client at once.
const CLASS_WINDOW: usize = 64;
const METHOD_WINDOW: usize = 256;
const CODE_WINDOW: usize = 64 * 1024;

fn translate_method(
    session: &ReplaySession<'_>,
    class: &super::translation_ir::Class,
    source: &super::classfile::ClassFile,
    i: usize,
) -> Result<(Method, Option<String>)> {
    let m = &class.methods[i];
    let mut item = Method {
        id: m.id,
        class_id: class.class_id,
        owner: class.name.clone(),
        source_id: class.origin.source_id.clone(),
        class_sha256: class.origin.sha256.clone(),
        name: m.name.clone(),
        descriptor: m.descriptor.clone(),
        code_sha256: m.code_sha256.clone(),
        bindings: vec![],
        diagnostic: None,
    };
    if needs_vulkan(&class.name, &m.name) {
        item.diagnostic = Some(VULKAN.into());
    } else if m.access & 0x500 != 0 {
        ensure!(m.code_sha256.is_none(), "Unexpected Code in declaration");
        item.diagnostic = Some(
            if m.access & 0x100 != 0 {
                "native provider required"
            } else {
                "abstract declaration"
            }
            .into(),
        );
    } else {
        ensure!(
            m.code_sha256.is_some(),
            "Missing concrete client dependency Code"
        );
        let (info, body) = session.translate(class, source, i, Ok);
        item.bindings = info.bindings;
        item.diagnostic = info.diagnostic;
        if body.is_some() {
            ensure!(
                info.operand_verified && info.assembly_emitted && item.diagnostic.is_none(),
                "Unverified dependency"
            );
        }
        return Ok((item, body));
    }
    Ok((item, None))
}

fn next_translation_batch<T>(
    inputs: &mut std::iter::Peekable<impl Iterator<Item = (T, usize)>>,
) -> Vec<T> {
    let mut bytes = 0;
    let mut batch = Vec::new();
    while batch.len() < METHOD_WINDOW {
        let Some((item, size)) = inputs.next_if(|(_, size)| {
            batch.is_empty() || (bytes <= CODE_WINDOW && *size <= CODE_WINDOW - bytes)
        }) else {
            break;
        };
        batch.push(item);
        bytes += size;
    }
    batch
}

fn translate_window(
    session: &ReplaySession<'_>,
    classes: &[super::original_replay::DependencyClass<'_>],
    needed: &Ids,
    jobs: usize,
    emit: &mut impl FnMut(Method, Option<String>) -> Result<()>,
) -> Result<()> {
    for input in classes {
        let (class, source) = input.pair();
        ensure!(
            class.methods.len() == source.methods.len(),
            "Changed dependency method table"
        );
    }
    let mut inputs = classes
        .iter()
        .flat_map(|input| {
            let (class, source) = input.pair();
            class.methods.iter().enumerate().filter_map(move |(i, m)| {
                if !needed.contains(&m.id) {
                    return None;
                }
                let bytes = source.methods[i]
                    .code
                    .as_ref()
                    .map_or(0, |body| body.bytes.len());
                Some(((class, source, i), bytes))
            })
        })
        .peekable();
    while inputs.peek().is_some() {
        let batch = next_translation_batch(&mut inputs);
        let translate =
            |_: usize, &(class, source, i): &_| translate_method(session, class, source, i);
        if jobs == 1 || batch.len() < 16 {
            for (n, method) in batch.iter().enumerate() {
                let (item, body) = translate(n, method)?;
                emit(item, body)?;
            }
        } else {
            // Preserve class and method order when recording sites and packing MASM.
            for row in crate::parallel::ordered_map(&batch, jobs, translate)?.results {
                let (item, body) = row?;
                emit(item, body)?;
            }
        }
    }
    Ok(())
}

fn translate_wave(
    session: &ReplaySession<'_>,
    wanted: &Ids,
    needed: &Ids,
    archives: &ClassArchives,
    jobs: usize,
    mut emit: impl FnMut(Method, Option<String>) -> Result<()>,
) -> Result<()> {
    let mut classes = Vec::with_capacity(CLASS_WINDOW);
    session.visit_inputs(wanted, archives, |input| {
        classes.push(input);
        if classes.len() == CLASS_WINDOW {
            translate_window(session, &classes, needed, jobs, &mut emit)?;
            classes.clear();
        }
        Ok(())
    })?;
    translate_window(session, &classes, needed, jobs, &mut emit)
}

fn add_vm_roots(needed: &mut Ids, seen: &mut Ids, phases: &[usize]) {
    if needed.is_empty() {
        needed.extend(phases.iter().copied().filter(|id| seen.insert(*id)));
    }
}

pub(super) fn build(
    session: &ReplaySession<'_>,
    dir: &Path,
    key: &str,
    identity: &str,
    requests: &[Request],
    phases: &[usize],
    lookup: &client_lookup::Roots,
    sites: &mut super::client_metadata::Sites,
    base_key: &str,
    forms: &super::client_hidden::Plan,
    retry: &mut Option<RetryPacks>,
) -> Result<(FileDigest, LinkInputs)> {
    let catalog = session.catalog();
    let owners = catalog
        .nodes
        .iter()
        .flat_map(|n| n.method_ids.iter().map(move |_| n.id))
        .collect::<Vec<_>>();
    ensure!(
        owners.len() == catalog.methods,
        "Incomplete client nominal catalog"
    );
    let roots: Ids = requests.iter().map(|r| r.method_id).collect();
    let mut state = LinkInputs::roots(dir, &roots)?;
    let mut seen = roots.clone();
    let mut classes = Ids::new();
    let mut refs = state.unresolved();
    let mut graph = Graph {
        key: key.into(),
        ir_identity: identity.into(),
        roots,
        entry_dispatch: sites.calls.entry_targets(session, &refs)?,
        expansions: vec![],
        initializers: BTreeMap::new(),
        lookup: lookup.clone(),
        waves: vec![],
        unresolved: Names::new(),
        linked: false,
        game_executed: false,
    };
    let archives = ClassArchives::default();
    let mut packs = Packs::new(dir, crate::parallel::recommended_jobs(), retry.take())?;
    let scope = retry::Scope::read(session, base_key, forms)?;
    let mut replay = retry::Replay::open(packs.previous.as_ref(), &scope, identity)?;
    let mut imports = CallImports::default();
    loop {
        imports.observe(&refs);
        let mut init = |cid| {
            let ids = initializers(catalog, cid)?;
            graph.initializers.insert(cid, ids.clone());
            Ok(ids)
        };
        let mut needed = frontier(
            &refs,
            &graph.entry_dispatch,
            &mut seen,
            &mut classes,
            &mut init,
        )?;
        if needed.is_empty() {
            let mut expansion = sites
                .calls
                .expand(session, imports.take(), graph.waves.len())?;
            needed = expand_methods(&expansion, &mut seen, &mut classes, &mut init)?;
            // Keep completed direct and virtual batches stable when adding
            // a protocol. Then follow all edges from its real initializer.
            if needed.is_empty()
                && let Some(owner) = sites.calls.records.owner(session)?
                && !classes.contains(&owner)
            {
                expansion.record_owner = Some(owner);
                needed = expand_methods(&expansion, &mut seen, &mut classes, &mut init)?;
            }
            // VM calls have no Java invocation site. Keep the ordinary client
            // walk stable, then follow all edges of the startup phases.
            add_vm_roots(&mut needed, &mut seen, phases);
            lookup.extend(&mut needed, &mut seen);
            state.extend_reflection(
                lookup,
                sites.literal_targets(),
                &mut needed,
                &mut seen,
                &mut classes,
                init,
            )?;
            graph.expansions.push(expansion);
        }
        if needed.is_empty() {
            break;
        }
        refs.clear();
        let mut wave = Wave::default();
        let suffix;
        let remaining = if let Some((from, mut restored)) =
            replay.take(&scope, &packs, session, &archives, &needed)?
        {
            packs.restore_wave(from, &mut restored, &mut state, &mut refs, sites)?;
            if restored.methods.len() == needed.len() {
                graph.waves.push(restored);
                continue;
            }
            // The restored prefix ends at a completed pack. Keep one wave,
            // including both sets of imports, and retranslate the entire tail.
            wave = restored;
            suffix = needed
                .iter()
                .skip(wave.methods.len())
                .copied()
                .collect::<Ids>();
            &suffix
        } else {
            &needed
        };
        let wanted = remaining
            .iter()
            .map(|id| {
                owners
                    .get(*id)
                    .copied()
                    .context("Unknown direct method in client object")
            })
            .collect::<Result<Ids>>()?;
        let mut pack = PackSource::default();
        translate_wave(
            session,
            &wanted,
            remaining,
            &archives,
            packs.width,
            |item, body| {
                if let Some(body) = body {
                    sites.add(item.id, &item.class_sha256, &item.bindings)?;
                    pack.body.push_str(&body);
                    pack.body.push('\n');
                    pack.members.insert(item.id);
                    if pack.body.len() >= PACK_BYTES {
                        packs.submit(
                            std::mem::take(&mut pack),
                            &mut wave,
                            &mut state,
                            &mut refs,
                        )?;
                    }
                }
                wave.methods.push(item);
                Ok(())
            },
        )?;
        if !pack.members.is_empty() {
            packs.submit(pack, &mut wave, &mut state, &mut refs)?;
        }
        packs.flush(&mut wave, &mut state, &mut refs)?;
        ensure!(
            wave.methods.iter().map(|m| m.id).eq(needed.iter().copied()),
            "Incomplete client dependency wave"
        );
        graph.waves.push(wave);
    }
    state.lambda_hosts =
        super::client_domains::LambdaHosts::collect(lookup, &graph.expansions, &state)?;
    graph.unresolved = state.unresolved();
    session.verify_graph_inputs()?;
    let digest = write_graph(dir, &graph)?;
    if packs.previous.is_some() {
        eprintln!(
            "BoomAOT: reused {} of {} verified dependency packs on retry ({} reordered)",
            packs.reused, packs.next, packs.reordered
        );
    }
    if replay.count > 0 {
        eprintln!(
            "BoomAOT: replayed {} dependency waves ({} method records), rechecked {} classes",
            replay.count,
            replay.methods,
            replay.checked_classes()
        );
    }
    if replay.prefixes > 0 {
        eprintln!(
            "BoomAOT: reused complete packs from {} partial waves ({} additional method records)",
            replay.prefixes, replay.prefix_methods
        );
    }
    let mut next = packs.snapshot(graph.waves);
    next.proof = Some(retry::Proof {
        scope,
        key: key.to_owned(),
        graph: digest.clone(),
    });
    *retry = Some(next);
    Ok((digest, state))
}

// The expanded graph can be larger than all source archives combined.
// Stream it into one archive so publication never needs a second JSON copy.
fn write_graph(dir: &Path, graph: &Graph) -> Result<FileDigest> {
    let path = dir.join("dependencies.zip");
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    {
        let mut zip = ZipWriter::new(temp.as_file_mut());
        zip.start_file(
            "dependencies.json",
            SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .compression_level(Some(1)),
        )?;
        let mut output = std::io::BufWriter::with_capacity(256 * 1024, &mut zip);
        serde_json::to_writer(&mut output, graph)?;
        output.flush()?;
        drop(output);
        zip.finish()?;
    }
    temp.persist(&path).map_err(|e| e.error)?;
    files::digest(&path)
}

fn read_graph(dir: &Path, expected: &FileDigest) -> Result<Graph> {
    let data = checked(&dir.join("dependencies.zip"), expected)?;
    let mut zip = ZipArchive::new(Cursor::new(data))?;
    ensure!(
        zip.len() == 1,
        "Unexpected dependency graph archive contents"
    );
    let file = zip.by_index(0)?;
    let size = file.size();
    ensure!(
        file.is_file()
            && file.name()? == "dependencies.json"
            && size > 0
            && size <= 2 * 1024 * 1024 * 1024,
        "Invalid dependency graph member"
    );
    let mut bytes = Vec::new();
    file.take(size + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == size,
        "Different dependency graph length"
    );
    Ok(serde_json::from_slice(&bytes)?)
}

pub(super) fn checked(path: &Path, expected: &FileDigest) -> Result<Vec<u8>> {
    jdk::plain_chain(path)?;
    ensure!(
        expected.size > 0 && fs::metadata(path)?.len() == expected.size,
        "Client dependency size changed"
    );
    let bytes = fs::read(path)?;
    ensure!(
        files::digest_bytes(&bytes) == *expected,
        "Client dependency digest changed"
    );
    Ok(bytes)
}

pub(super) fn verify(
    dir: &Path,
    key: &str,
    identity: &str,
    requests: &[Request],
    expected: &FileDigest,
    phases: &[usize],
    expected_lookup: &client_lookup::Roots,
    literals: &BTreeMap<String, usize>,
) -> Result<Summary> {
    let graph = read_graph(dir, expected)?;
    let roots: Ids = requests.iter().map(|r| r.method_id).collect();
    ensure!(
        graph.key == key
            && graph.ir_identity == identity
            && !graph.linked
            && !graph.game_executed
            && !roots.is_empty()
            && graph.roots == roots
            && &graph.lookup == expected_lookup,
        "Wrong client dependency graph"
    );
    let mut state = LinkInputs::roots(dir, &roots)?;
    let mut refs = state.unresolved();
    ensure!(
        graph
            .entry_dispatch
            .keys()
            .all(|label| label.starts_with("boom_batch_call_") && refs.contains(label)),
        "Foreign client entry dispatch request"
    );
    let mut seen = roots;
    let mut classes = Ids::new();
    let mut index = 0;
    let mut methods = 0;
    let mut vulkan = 0;
    let mut withheld = BTreeMap::new();
    let lookup = |cid| {
        graph
            .initializers
            .get(&cid)
            .cloned()
            .context("Missing class dependency")
    };
    let mut imports = CallImports::default();
    let mut expansions = graph.expansions.iter();
    // Replay the terminal frontier too, including expansions with no new code.
    for (wave_index, wave) in graph
        .waves
        .iter()
        .map(Some)
        .chain(std::iter::once(None))
        .enumerate()
    {
        imports.observe(&refs);
        let mut needed = frontier(
            &refs,
            &graph.entry_dispatch,
            &mut seen,
            &mut classes,
            lookup,
        )?;
        if needed.is_empty() {
            let expansion = expansions
                .next()
                .context("Missing client dispatch expansion")?;
            ensure!(
                expansion.after_waves == wave_index && expansion.imports == imports.take(),
                "Dispatch expansion differs from emitted imports"
            );
            needed = expand_methods(expansion, &mut seen, &mut classes, lookup)?;
            add_vm_roots(&mut needed, &mut seen, phases);
            expected_lookup.extend(&mut needed, &mut seen);
            state.extend_reflection(
                expected_lookup,
                literals.iter().map(|(s, &id)| (s.as_str(), id)),
                &mut needed,
                &mut seen,
                &mut classes,
                lookup,
            )?;
        }
        let Some(wave) = wave else {
            ensure!(needed.is_empty(), "Unfinished client dependency wave");
            break;
        };
        ensure!(
            !needed.is_empty() && wave.methods.iter().map(|m| m.id).eq(needed.iter().copied()),
            "Unexpected client dependency requests"
        );
        refs.clear();
        let mut emitted = Ids::new();
        for item in &wave.methods {
            ensure!(
                item.bindings
                    .iter()
                    .all(|b| b.caller_class == item.class_id && b.caller_method == item.id),
                "Changed client dependency binding"
            );
            let requires_adapter = needs_vulkan(&item.owner, &item.name);
            ensure!(
                requires_adapter == (item.diagnostic.as_deref() == Some(VULKAN)),
                "Unverified client graphics provider"
            );
            if requires_adapter {
                vulkan += 1;
            }
            if item.diagnostic.is_none() {
                ensure!(item.code_sha256.is_some(), "Client method without Code");
                emitted.insert(item.id);
            } else {
                withheld.insert(
                    item.id,
                    format!("{}.{}{}", item.owner, item.name, item.descriptor),
                );
            }
        }
        for pack in &wave.objects {
            verify_source(dir, index, pack)?;
            let obj = checked(&dir.join(format!("deps-{index}.obj")), &pack.object)?;
            ensure!(
                pack.members.iter().all(|id| emitted.remove(id)),
                "Unexpected packaged client method"
            );
            refs.extend(state.add(&obj, &pack.members)?);
            state.object(dir.join(format!("deps-{index}.obj")), &pack.object)?;
            methods += pack.members.len();
            index += 1;
        }
        ensure!(emitted.is_empty(), "Client dependency missing from objects");
    }
    ensure!(
        expansions.next().is_none()
            && literals.keys().all(|s| state.imports(s))
            && classes.len() == graph.initializers.len()
            && graph.unresolved == state.unresolved(),
        "Incomplete client dependency graph"
    );
    ensure!(
        phases
            .iter()
            .all(|id| state.defines(&format!("boom_m{id}_body"))),
        "Missing Java System initialization body"
    );
    state.lambda_hosts =
        super::client_domains::LambdaHosts::collect(expected_lookup, &graph.expansions, &state)?;
    Ok(Summary {
        methods,
        link: state,
        withheld,
        entry_dispatch: graph.entry_dispatch,
        expansions: graph.expansions,
        vulkan,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn literal_roots_follow_linked_code_without_forcing_initialization() -> Result<()> {
        let mut roots = client_lookup::Roots::default();
        roots.providers.literal_constructors = BTreeMap::from([(9, 90), (10, 100), (11, 110)]);
        let sites = [
            ("first", 9),
            ("alias", 9),
            ("later", 10),
            ("unused", 11),
            ("array", 42),
        ];
        let mut link = LinkInputs::default();
        link.imports
            .extend(["first".into(), "array".into(), "alias".into()]);
        let mut seen = Ids::from([1, 91]);
        let mut classes = Ids::from([10]);
        let mut needed = Ids::from([1]);
        let mut expand = |link: &mut LinkInputs, needed: &mut Ids| {
            link.extend_reflection(
                &roots,
                sites.into_iter(),
                needed,
                &mut seen,
                &mut classes,
                |id| {
                    ensure!(id == 9, "unrequested initializer");
                    Ok(Ids::from([91, 92]))
                },
            )
        };
        expand(&mut link, &mut needed)?;
        assert!(link.reflective.is_empty());
        needed.clear();
        expand(&mut link, &mut needed)?;
        assert_eq!(needed, Ids::from([90, 92]));
        assert_eq!(link.reflective, Ids::from([9]));
        link.imports.insert("later".into());
        needed.clear();
        expand(&mut link, &mut needed)?;
        assert_eq!(needed, Ids::from([100]));
        needed.clear();
        expand(&mut link, &mut needed)?;
        assert!(needed.is_empty());
        assert_eq!(link.reflective, Ids::from([9, 10]));
        Ok(())
    }

    #[test]
    fn plugin_roots_follow_literals_and_share_the_same_class_state() -> Result<()> {
        let mut roots = client_lookup::Roots::default();
        roots.providers.literal_constructors.insert(7, 70);
        roots.providers.log4j.constructors = BTreeMap::from([(7, 70), (8, 80), (9, 90)]);
        let mut link = LinkInputs::default();
        link.imports.insert("lit".into());
        let mut seen = Ids::new();
        let mut classes = Ids::from([9]);
        let mut inits = vec![];
        for expected in [Ids::from([70, 71]), Ids::from([80, 81, 90]), Ids::new()] {
            let mut needed = Ids::new();
            link.extend_reflection(
                &roots,
                [("lit", 7)].into_iter(),
                &mut needed,
                &mut seen,
                &mut classes,
                |id| {
                    inits.push(id);
                    Ok(Ids::from([id * 10 + 1]))
                },
            )?;
            assert_eq!(needed, expected);
        }
        assert_eq!(inits, [7, 8]);
        assert_eq!(link.reflective, Ids::from([7, 8, 9]));
        Ok(())
    }

    #[test]
    fn module_providers_follow_existing_roots_and_retain_distinct_factories() -> Result<()> {
        let mut roots = client_lookup::Roots::default();
        roots.providers.log4j.constructors.insert(7, 70);
        for (owner, method, factory) in [(7, 72, true), (8, 80, false), (9, 90, false)] {
            roots.module_providers.insert(
                owner,
                super::super::client_module_services::Target {
                    module: "jdk.example".into(),
                    services: BTreeSet::from(["api/Spi".into()]),
                    method,
                    factory,
                },
            );
        }
        let mut link = LinkInputs::default();
        let mut seen = Ids::from([90]);
        let mut classes = Ids::from([9]);
        let mut inits = vec![];
        for expected in [Ids::from([70, 71]), Ids::from([72, 80, 81]), Ids::new()] {
            let mut needed = Ids::new();
            link.extend_reflection(
                &roots,
                std::iter::empty(),
                &mut needed,
                &mut seen,
                &mut classes,
                |id| {
                    inits.push(id);
                    Ok(Ids::from([id * 10 + 1]))
                },
            )?;
            assert_eq!(needed, expected);
        }
        assert_eq!(inits, [7, 8]);
        assert_eq!(link.reflective, Ids::from([7, 8, 9]));
        Ok(())
    }

    #[test]
    fn converter_factories_survive_a_previous_class_root_and_partial_reuse() -> Result<()> {
        let mut roots = client_lookup::Roots::default();
        roots.module_providers.insert(
            4,
            super::super::client_module_services::Target {
                module: "jdk.test".into(),
                services: BTreeSet::from(["api/Service".into()]),
                method: 40,
                factory: false,
            },
        );
        roots.providers.log4j.factories =
            BTreeMap::from([(5, Ids::from([50, 51])), (6, Ids::from([60, 61]))]);
        roots.providers.log4j.configuration_methods =
            BTreeMap::from([(6, Ids::from([63])), (7, Ids::from([70]))]);
        roots.providers.log4j.visitor_methods = BTreeMap::from([(8, Ids::from([80]))]);
        roots.locale_bundles = BTreeMap::from([(9, Ids::from([90]))]);
        roots.providers.log4j.plugin_methods =
            BTreeMap::from([(5, Ids::from([50, 53])), (10, Ids::from([100]))]);
        roots.providers.log4j.validator_methods =
            BTreeMap::from([(8, Ids::from([83])), (11, Ids::from([110]))]);
        roots
            .providers
            .log4j_extensions
            .entry("libraries/extension.jar".into())
            .or_default()
            .plugin_methods = BTreeMap::from([(5, Ids::from([53, 54])), (12, Ids::from([120]))]);
        let mut link = LinkInputs::default();
        link.reflective.insert(5);
        let mut seen = Ids::from([50, 60]);
        let mut classes = Ids::from([5]);
        let mut inits = vec![];
        for expected in [
            Ids::from([40, 42]),
            Ids::from([51, 61, 62]),
            Ids::from([63, 70, 72]),
            Ids::from([80, 82]),
            Ids::from([90, 92]),
            Ids::from([53, 100, 102]),
            Ids::from([83, 110, 112]),
            Ids::from([54, 120, 122]),
            Ids::new(),
        ] {
            let mut needed = Ids::new();
            link.extend_reflection(
                &roots,
                std::iter::empty(),
                &mut needed,
                &mut seen,
                &mut classes,
                |id| {
                    inits.push(id);
                    Ok(Ids::from([id * 10 + 2]))
                },
            )?;
            assert_eq!(needed, expected);
        }
        assert_eq!(inits, [4, 6, 7, 8, 9, 10, 11, 12]);
        assert_eq!(link.reflective, Ids::from([4, 5, 6, 7, 8, 9, 10, 11, 12]));
        Ok(())
    }

    #[test]
    fn translation_batches_keep_order_and_limit_code_and_count() {
        let cases = [
            (0, 1),
            (1, CODE_WINDOW - 1),
            (2, 1),
            (3, CODE_WINDOW),
            (4, CODE_WINDOW + 1),
            (5, 0),
            (6, 1),
        ];
        let mut inputs = cases.into_iter().peekable();
        for expected in [vec![0, 1], vec![2], vec![3], vec![4], vec![5, 6], vec![]] {
            assert_eq!(next_translation_batch(&mut inputs), expected);
        }
        let mut inputs = (0..METHOD_WINDOW + 2).map(|n| (n, 0)).peekable();
        assert_eq!(
            next_translation_batch(&mut inputs),
            (0..METHOD_WINDOW).collect::<Vec<_>>()
        );
        assert_eq!(
            next_translation_batch(&mut inputs),
            vec![METHOD_WINDOW, METHOD_WINDOW + 1]
        );
        assert_eq!(inputs.next(), None);
    }

    #[cfg(windows)]
    pub(super) fn pack_input(id: usize) -> PackSource {
        PackSource {
            body: format!(
                "boom_m{id} PROC\n jmp boom_m{id}_body\nboom_m{id} ENDP\n\
                 boom_m{id}_body PROC\n call boom_m{}\n ret\nboom_m{id}_body ENDP\n",
                id + 100
            ),
            members: Ids::from([id]),
        }
    }

    #[cfg(windows)]
    #[test]
    fn assembly_workers_preserve_pack_order_across_wave_boundaries() -> Result<()> {
        let mut baseline = vec![];
        for jobs in [1, 2, 64] {
            let tmp = tempfile::tempdir()?;
            let dir = tmp.path();
            let mut packs = Packs::new(dir, jobs, None)?;
            assert_eq!(packs.width, jobs.min(MAX_ASSEMBLERS));
            let mut state = LinkInputs::default();
            let mut seen = vec![];
            for ids in [&[7, 9, 10, 12][..], &[24, 26][..]] {
                let mut wave = Wave::default();
                let mut refs = Names::new();
                for &id in ids {
                    packs.submit(pack_input(id), &mut wave, &mut state, &mut refs)?;
                    assert!(packs.pending.len() < packs.width);
                }
                packs.flush(&mut wave, &mut state, &mut refs)?;
                assert!(packs.pending.is_empty());
                assert_eq!(wave.objects.len(), ids.len());
                assert_eq!(
                    refs,
                    ids.iter().map(|i| format!("boom_m{}", i + 100)).collect()
                );
                for (p, &id) in wave.objects.iter().zip(ids) {
                    let index = seen.len();
                    assert_eq!(p.members, Ids::from([id]));
                    verify_source(dir, index, p)?;
                    let bytes = checked(&dir.join(format!("deps-{index}.obj")), &p.object)?;
                    let (defs, imports) = assembly_cache::coff_symbols(&bytes)?;
                    assert_eq!(defs, definitions(&p.members));
                    assert_eq!(imports, Names::from([format!("boom_m{}", id + 100)]));
                    seen.push((p.assembly.clone(), defs, imports));
                }
                assert_eq!(packs.next, seen.len());
            }
            if jobs == 1 {
                baseline = seen;
            } else {
                assert_eq!(seen, baseline);
            }
        }
        Ok(())
    }

    #[test]
    fn only_generated_signature_comments_are_ignored_for_retry() {
        let header =
            "; class=java/lang/ProcessEnvironment method=getenv()V\n; /other/Included;)V\n";
        assert!(!assembly_cache::self_contained(header.as_bytes()));
        assert!(retry_self_contained(&format!("{header}.code\nret\nEND\n")));
        for other in [
            "INCLUDE file.inc",
            "incbin data",
            "db @Environ(PATH)",
            "db @FileName",
            "db @Time",
            "% expand",
            "; Environment",
            "db 1, \\\n",
            "\r",
            "\x1a",
        ] {
            assert!(
                !retry_self_contained(&format!("{header}.code\n{other}\nEND\n")),
                "{other}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn retry_reuses_only_identical_packs_and_rechecks_imports() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut prior = None;
        for (pass, hits) in [(0, 0), (1, 2), (2, 0)] {
            let dir = root.path().join(pass.to_string());
            fs::create_dir(&dir)?;
            let mut packs = Packs::new(&dir, 3, prior.take())?;
            let mut state = LinkInputs::default();
            let mut wave = Wave::default();
            let mut refs = Names::new();
            for id in 1..=3 {
                let mut src = pack_input(id);
                if id == 1 {
                    src.body
                        .insert_str(0, "; class=java/lang/ProcessEnvironment method=getenv()V\n");
                }
                if id == 2 && pass != 0 {
                    src.body = src.body.replace("boom_m102", "boom_m902");
                }
                packs.submit(src, &mut wave, &mut state, &mut refs)?;
            }
            packs.flush(&mut wave, &mut state, &mut refs)?;
            assert_eq!(packs.reused, hits);
            let second = if pass == 0 { "boom_m102" } else { "boom_m902" };
            assert_eq!(
                refs,
                Names::from(["boom_m101".into(), second.into(), "boom_m103".into()])
            );
            for (index, pack) in wave.objects.iter().enumerate() {
                verify_source(&dir, index, pack)?;
                checked(&dir.join(format!("deps-{index}.obj")), &pack.object)?;
            }
            let mut next = packs.snapshot(vec![wave]);
            if pass == 1 {
                next.assembler.clear();
            }
            prior = Some(next);
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn reordered_packs_rebuild_source_names_and_recheck_method_sets() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut previous = None;
        for (pass, order) in [[1, 2, 3, 4], [4, 1, 3, 2], [1, 2, 3, 4]]
            .into_iter()
            .enumerate()
        {
            let dir = root.path().join(pass.to_string());
            fs::create_dir(&dir)?;
            let mut packs = Packs::new(&dir, 3, previous.take())?;
            let mut wave = Wave::default();
            let mut state = LinkInputs::default();
            let mut refs = Names::new();
            for id in order {
                let mut src = pack_input(id);
                if id == 2 && pass == 1 {
                    src.body = src.body.replace("boom_m102", "boom_m602");
                }
                packs.submit(src, &mut wave, &mut state, &mut refs)?;
            }
            packs.flush(&mut wave, &mut state, &mut refs)?;
            assert_eq!(
                (packs.reused, packs.reordered),
                if pass == 0 { (0, 0) } else { (3, 2) }
            );
            assert!(refs.contains(if pass == 1 { "boom_m602" } else { "boom_m102" }));
            for (i, p) in wave.objects.iter().enumerate() {
                assert_eq!(p.members, Ids::from([order[i]]));
                verify_source(&dir, i, p)?;
                assert!(state.defines(&format!("boom_m{}_body", order[i])));
            }
            previous = Some(packs.snapshot(vec![wave]));
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn retry_rejects_changed_archive_or_object_before_recording_imports() -> Result<()> {
        for ext in ["obj", "zip"] {
            let first = tempfile::tempdir()?;
            let second = tempfile::tempdir()?;
            let mut packs = Packs::new(first.path(), 1, None)?;
            let mut wave = Wave::default();
            packs.submit(
                pack_input(7),
                &mut wave,
                &mut LinkInputs::default(),
                &mut Names::new(),
            )?;
            let prior = packs.snapshot(vec![wave]);
            let path = first.path().join(format!("deps-0.{ext}"));
            let mut contents = fs::read(&path)?;
            contents[0] ^= 1;
            fs::write(path, contents)?;
            let mut retry = Packs::new(second.path(), 1, Some(prior))?;
            let mut wave = Wave::default();
            let mut refs = Names::new();
            let mut link = LinkInputs::default();
            let err = retry
                .submit(pack_input(7), &mut wave, &mut link, &mut refs)
                .unwrap_err();
            assert!(err.to_string().contains("dependency digest changed"));
            assert!(wave.objects.is_empty() && refs.is_empty() && link.defined.is_empty());
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn assembler_failure_in_a_group_cannot_publish_a_partial_wave() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut packs = Packs::new(tmp.path(), 2, None)?;
        let mut state = LinkInputs::default();
        let mut wave = Wave::default();
        let mut refs = Names::new();
        packs.submit(pack_input(1), &mut wave, &mut state, &mut refs)?;
        let mut invalid = pack_input(2);
        invalid.body.push_str("invalid_instruction_for_test eax\n");
        let err = packs
            .submit(invalid, &mut wave, &mut state, &mut refs)
            .unwrap_err();
        assert!(err.to_string().contains("assembly failed for pack 1"));
        assert_eq!(packs.next, 0);
        assert!(wave.objects.is_empty() && refs.is_empty());
        assert!(state.defined.is_empty() && state.imports.is_empty());
        assert!(!tmp.path().join("dependencies.zip").exists());
        Ok(())
    }

    #[test]
    fn source_archive_binds_the_member_name_and_contents() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("0000.asm.zip");
        let body = b"option casemap:none\nEND\n";
        let digest = files::digest_bytes(body);
        let archive = archive_file(&path, "0000.asm", body)?;
        verify_archive(&path, &archive, "0000.asm", &digest)?;
        assert!(verify_archive(&path, &archive, "0001.asm", &digest).is_err());
        let other = files::digest_bytes(&vec![0; body.len()]);
        assert!(verify_archive(&path, &archive, "0000.asm", &other).is_err());
        fs::write(&path, b"bad")?;
        assert!(verify_archive(&path, &archive, "0000.asm", &digest).is_err());
        Ok(())
    }

    #[test]
    fn vm_roots_follow_the_original_graph_and_are_requested_once() {
        let mut needed = Ids::from([3]);
        let mut seen = Ids::from([2, 3]);
        let phases = [2, 4, 7];
        add_vm_roots(&mut needed, &mut seen, &phases);
        assert_eq!(needed, Ids::from([3]));
        needed.clear();
        add_vm_roots(&mut needed, &mut seen, &phases);
        assert_eq!(needed, Ids::from([4, 7]));
        needed.clear();
        add_vm_roots(&mut needed, &mut seen, &phases);
        assert!(needed.is_empty());
    }

    fn object(ids: &[usize], refs: &[&str]) -> Vec<u8> {
        let mut data = vec![0u8; 60];
        data[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        data[2] = 1;
        data[8] = 60;
        let names = definitions(&ids.iter().copied().collect());
        let count = (names.len() + refs.len()) as u32;
        data[12..16].copy_from_slice(&count.to_le_bytes());
        let mut strings = vec![0u8; 4];
        for (name, section) in names
            .iter()
            .map(|n| (n.as_str(), 1))
            .chain(refs.iter().map(|n| (*n, 0)))
        {
            let mut row = [0u8; 18];
            if name.len() <= 8 {
                row[..name.len()].copy_from_slice(name.as_bytes());
            } else {
                row[4..8].copy_from_slice(&(strings.len() as u32).to_le_bytes());
                strings.extend_from_slice(name.as_bytes());
                strings.push(0);
            }
            row[12] = section;
            row[16] = 2;
            data.extend(row);
        }
        let len = strings.len() as u32;
        strings[..4].copy_from_slice(&len.to_le_bytes());
        data.extend(strings);
        data
    }

    #[test]
    fn coff_requires_unique_strong_providers_and_bounded_names() -> Result<()> {
        let source = object(&[1], &["boom_m20", "boom_class7"]);
        let (defs, refs) = assembly_cache::coff_symbols(&source)?;
        assert_eq!(defs, definitions(&Ids::from([1])));
        assert_eq!(refs, Names::from(["boom_m20".into(), "boom_class7".into()]));
        for (offset, byte) in [
            (0, 0),
            (8, 0),
            (12, 240),
            (60 + 12, 2),
            (60 + 16, 105),
            (60 + 17, 9),
            (60 + 18 + 4, 1),
            (60 + 36 + 8, 1),
        ] {
            let mut bad = source.clone();
            bad[offset] = byte;
            assert!(assembly_cache::coff_symbols(&bad).is_err(), "{offset}");
        }
        assert!(assembly_cache::coff_symbols(&object(&[1], &["boom_m1"])).is_err());
        assert!(assembly_cache::coff_symbols(&source[..source.len() - 1]).is_err());
        let mut state = LinkInputs::default();
        assert!(state.add(&source, &Ids::from([2])).is_err());
        state.add(&source, &Ids::from([1]))?;
        assert!(state.add(&source, &Ids::from([1])).is_err());
        Ok(())
    }

    #[test]
    fn gl_calls_require_vulkan_but_unrelated_calls_remain_available() {
        for (owner, name) in [
            ("org/lwjgl/opengl/GL11", "glClear"),
            ("org/lwjgl/opengl/GL", "<clinit>"),
            ("org/lwjgl/glfw/GLFWNativeWGL", "glfwGetWGLContext"),
            ("org/lwjgl/glfw/GLFW", "nglfwCreateWindow"),
            ("org/lwjgl/glfw/GLFW", "glfwMakeContextCurrent"),
            ("org/lwjgl/glfw/GLFW", "glfwSwapBuffers"),
        ] {
            assert!(needs_vulkan(owner, name));
        }
        for (owner, name) in [
            ("org/lwjgl/vulkan/VK10", "vkCreateImage"),
            ("org/lwjgl/glfw/GLFW", "glfwGetMonitors"),
            ("org/lwjgl/glfw/GLFWNativeWin32", "glfwGetWin32Window"),
            ("example/GLFW", "glfwSwapBuffers"),
        ] {
            assert!(!needs_vulkan(owner, name));
        }
    }

    #[test]
    fn class_initializers_and_direct_methods_only_enter_once() -> Result<()> {
        let refs = [
            "boom_m5",
            "boom_m4_body",
            "boom_m1",
            "boom_class10",
            "boom_s10_0",
            "boom_s20_0",
            "boom_s20_1",
            "boom_system_dispatch",
            "boom_class_ensure32",
            "boom_batch_call_8_9_182",
            "boom_trace_method8",
        ];
        let names = refs.into_iter().map(String::from).collect();
        let mut seen = Ids::from([1]);
        let mut classes = Ids::new();
        let dispatch =
            EntryTargets::from([("boom_batch_call_8_9_182".into(), Ids::from([1, 4, 30, 31]))]);
        let required = frontier(&names, &dispatch, &mut seen, &mut classes, |id| {
            Ok(match id {
                10 => Ids::from([5, 7]),
                20 => Ids::from([8]),
                _ => panic!("unexpected class state"),
            })
        })?;
        assert_eq!(required, Ids::from([4, 5, 7, 8, 30, 31]));
        assert_eq!(classes, Ids::from([10, 20]));
        assert!(
            frontier(&names, &dispatch, &mut seen, &mut classes, |_| panic!(
                "repeated initializer"
            ))?
            .is_empty()
        );
        assert_eq!(state_owner("boom_system_helper_01")?, None);
        assert!(state_owner("boom_s01_1").is_err());
        assert!(method("boom_m0004").is_err());
        assert!(method("boom_m9999999999999999999999999999").is_err());
        Ok(())
    }

    #[test]
    fn dispatch_and_concat_share_the_existing_method_and_class_sets() -> Result<()> {
        let mut seen = Ids::from([1, 2]);
        let mut classes = Ids::from([8]);
        let plan = Expansion {
            targets: Ids::from([2, 3, 4]),
            concat_owner: Some(12),
            record_owner: Some(13),
            ..Expansion::default()
        };
        let needed = expand_methods(&plan, &mut seen, &mut classes, |owner| {
            Ok(match owner {
                12 => Ids::from([1, 3, 5]),
                13 => Ids::from([1, 5, 6]),
                _ => panic!("unexpected bootstrap class"),
            })
        })?;
        assert_eq!(needed, Ids::from([3, 4, 5, 6]));
        assert_eq!(classes, Ids::from([8, 12, 13]));
        assert!(
            expand_methods(&plan, &mut seen, &mut classes, |_| panic!("duplicate init"))?
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn graph_verification_replays_direct_imports_and_dispatch_expansion() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let request = [Request {
            class_id: 0,
            method_id: 1,
            name: "main".into(),
            descriptor: "()V".into(),
            class_sha256: "a".into(),
            code_sha256: "b".into(),
        }];
        fs::write(
            dir.join("method-1.obj"),
            object(&[1], &["boom_m2", "boom_class8"]),
        )?;
        let obj = object(&[2, 3], &["boom_m1", "boom_m4", "boom_batch_call_8_50_185"]);
        let asm = b"test dependency assembly";
        fs::write(dir.join("deps-0.obj"), &obj)?;
        let archive = archive_source(dir, 0, asm)?;
        let item = |id, native: bool| Method {
            id,
            class_id: 8,
            owner: "test/Client".into(),
            source_id: "test".into(),
            class_sha256: "a".into(),
            name: "java".into(),
            descriptor: "()V".into(),
            code_sha256: (!native).then(|| "b".into()),
            bindings: vec![],
            diagnostic: native.then(|| "native provider required".into()),
        };
        // This synthetic graph has no VM methods. Make every VM callback
        // resolve to the already compiled root, leaving dispatch as the
        // only source of new bodies after the two direct import waves.
        let lookup = client_lookup::Roots {
            callbacks: [1; super::super::client_process::CALLBACKS.len()],
            ..client_lookup::Roots::default()
        };
        let mut graph = Graph {
            key: "key".into(),
            ir_identity: "ir".into(),
            roots: Ids::from([1]),
            entry_dispatch: EntryTargets::new(),
            expansions: vec![Expansion {
                after_waves: 2,
                imports: Names::from(["boom_batch_call_8_50_185".into()]),
                targets: Ids::from([2, 4]),
                concat_owner: None,
                record_owner: None,
                lambdas: vec![],
            }],
            initializers: BTreeMap::from([(8, Ids::from([3]))]),
            lookup: lookup.clone(),
            waves: vec![
                Wave {
                    methods: vec![item(2, false), item(3, false)],
                    objects: vec![Pack {
                        members: Ids::from([2, 3]),
                        source_archive: archive,
                        assembly: files::digest_bytes(asm),
                        object: files::digest_bytes(&obj),
                    }],
                },
                Wave {
                    methods: vec![item(4, true)],
                    objects: vec![],
                },
            ],
            unresolved: Names::from([
                "boom_m4".into(),
                "boom_class8".into(),
                "boom_batch_call_8_50_185".into(),
            ]),
            linked: false,
            game_executed: false,
        };
        let check = |g: &Graph| -> Result<Summary> {
            verify(
                dir,
                "key",
                "ir",
                &request,
                &write_graph(dir, g)?,
                &[],
                &lookup,
                &BTreeMap::new(),
            )
        };
        let result = check(&graph)?;
        assert_eq!((result.methods, result.link.unresolved().len()), (2, 3));
        let mut stale = lookup.clone();
        stale.callbacks[0] = 6;
        graph.lookup = stale.clone();
        assert!(check(&graph).is_err());
        assert!(
            verify(
                dir,
                "key",
                "ir",
                &request,
                &write_graph(dir, &graph)?,
                &[],
                &stale,
                &BTreeMap::new(),
            )
            .is_err()
        );
        graph.lookup = lookup.clone();
        check(&graph)?;
        assert!(!dir.join("dependencies.json").exists());
        let path = dir.join("dependencies.zip");
        let digest = files::digest(&path)?;
        fs::write(&path, b"truncated")?;
        assert!(read_graph(dir, &digest).is_err());
        assert!(read_graph(dir, &files::digest(&path)?).is_err());
        graph.expansions[0].after_waves = 1;
        assert!(check(&graph).is_err());
        graph.expansions[0].after_waves = 3;
        assert!(check(&graph).is_err());
        graph.expansions[0].after_waves = 2;
        graph.expansions[0].imports.clear();
        assert!(check(&graph).is_err());
        graph.expansions[0]
            .imports
            .insert("boom_batch_call_8_50_185".into());
        graph.expansions[0].targets.insert(5);
        assert!(check(&graph).is_err());
        // A newly compiled dispatch target references the old adapter and
        // a new one. Only the second belongs to the next expansion.
        let more = object(
            &[5],
            &["boom_batch_call_8_50_185", "boom_batch_call_8_51_182"],
        );
        fs::write(dir.join("deps-1.obj"), &more)?;
        graph.waves.push(Wave {
            methods: vec![item(5, false)],
            objects: vec![Pack {
                members: Ids::from([5]),
                source_archive: archive_source(dir, 1, asm)?,
                assembly: files::digest_bytes(asm),
                object: files::digest_bytes(&more),
            }],
        });
        graph.unresolved.insert("boom_batch_call_8_51_182".into());
        assert!(check(&graph).is_err());
        graph.expansions.push(Expansion {
            after_waves: 3,
            imports: Names::from(["boom_batch_call_8_51_182".into()]),
            targets: Ids::from([2, 5]),
            concat_owner: None,
            record_owner: None,
            lambdas: vec![],
        });
        assert_eq!(check(&graph)?.methods, 3);
        graph.expansions[1]
            .imports
            .insert("boom_batch_call_8_50_185".into());
        assert!(check(&graph).is_err());
        graph.expansions[1]
            .imports
            .remove("boom_batch_call_8_50_185");
        graph.expansions.push(Expansion::default());
        assert!(check(&graph).is_err());
        graph.expansions.pop();
        graph.waves[2].objects[0].assembly = files::digest_bytes(&vec![b'x'; asm.len()]);
        assert!(check(&graph).is_err());
        graph.waves[2].objects[0].assembly = files::digest_bytes(asm);
        fs::copy(dir.join("deps-0.zip"), dir.join("deps-1.zip"))?;
        graph.waves[2].objects[0].source_archive = files::digest(&dir.join("deps-1.zip"))?;
        assert!(check(&graph).is_err());
        graph.expansions.pop();
        graph.waves.pop();
        graph.unresolved.remove("boom_batch_call_8_51_182");
        graph.expansions[0].targets.remove(&5);
        graph.waves[0].methods[0].owner = "org/lwjgl/opengl/GL11".into();
        assert!(check(&graph).is_err());
        graph.waves[0].methods[0].owner = "test/Client".into();
        graph.linked = true;
        assert!(check(&graph).is_err());
        graph.linked = false;
        let last = graph.waves.pop().unwrap();
        assert!(check(&graph).is_err());
        graph.waves.push(last);
        graph.unresolved.remove("boom_m4");
        assert!(check(&graph).is_err());
        graph.unresolved.insert("boom_m4".into());
        graph.initializers.clear();
        assert!(check(&graph).is_err());
        graph.initializers.insert(8, Ids::from([3]));
        graph.waves[0].objects[0].members.remove(&3);
        assert!(check(&graph).is_err());
        graph.waves[0].objects[0].members.insert(3);
        check(&graph)?;
        fs::write(
            dir.join("deps-0.obj"),
            object(&[2, 3], &["boom_m1", "boom_m5", "boom_batch_call_8_50_185"]),
        )?;
        assert!(check(&graph).is_err());
        Ok(())
    }
}
