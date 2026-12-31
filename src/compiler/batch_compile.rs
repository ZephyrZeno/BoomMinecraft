//! Persistent IR -> nominal operands -> existing MASM emitter, without JVM fallback.
//! Object code remains unlinked until runtime/layout/module contracts are satisfied.
use super::{
    batch_array_clone, batch_bitcasts,
    batch_catalog::{Catalog, Header, Layout},
    batch_class_bootstrap, batch_class_lookup, batch_class_state, batch_classes, batch_concat,
    batch_dispatch, batch_frames, batch_literals, batch_metadata, batch_properties,
    batch_runtime_resources, batch_string_intern, batch_system,
    batch_types::{Binding, DeferredType, Environment, Universe},
    batch_unsafe, batch_unsafe_fields, batch_unsafe_memory, batch_vm,
    classfile::ClassFile,
    numeric,
    translation_ir::{self, Store},
    translation_plan::Artifact,
};
use crate::{
    bytecode::ClassArchives,
    files,
    jdk_classes::{self, ClassInputs},
    lock::InputLock,
    parallel,
};
use anyhow::{Context, Result, ensure};
use regex::Regex;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufWriter, Write},
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};
use zip::{ZipWriter, write::SimpleFileOptions};

#[derive(Default, Debug, Serialize)]
pub struct Counts {
    pub declarations: usize,
    pub java_methods: usize,
    pub operand_verified: usize,
    pub assembly_emitted: usize,
    pub failed_methods: usize,
    pub instructions: usize,
    pub reference_maps: usize,
}
#[derive(Serialize)]
pub struct MethodResult {
    pub id: usize,
    pub name: String,
    pub descriptor: String,
    pub code_sha256: Option<String>,
    pub stage: String,
    pub operand_verified: bool,
    pub assembly_emitted: bool,
    pub assembly_unit: Option<usize>,
    pub diagnostic: Option<String>,
    pub references: Vec<numeric::ReferenceMap>,
    pub bindings: Vec<Binding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub deferred_types: Vec<DeferredType>,
}
#[derive(Serialize)]
pub struct ClassResult {
    pub class_id: usize,
    pub source_sha256: String,
    pub name: String,
    pub methods: Vec<MethodResult>,
}
#[derive(Serialize)]
pub struct ShardResult {
    pub id: usize,
    pub zip: Artifact,
    pub counts: Counts,
    pub units: Vec<AssemblyUnit>,
}
#[derive(Serialize)]
pub struct AssemblyUnit {
    pub id: usize,
    pub body_bytes: usize,
    pub assembly: Artifact,
    pub object: Option<Artifact>,
    pub assembler_diagnostic: Option<String>,
    pub external_procedures: usize,
    pub external_data: usize,
    pub assembler_cache: Option<crate::assembly_cache::CacheRecord>,
}
#[derive(Serialize)]
pub struct Group {
    pub stage: String,
    pub reason: String,
    pub methods: usize,
    pub examples: Vec<String>,
}
#[derive(Serialize)]
pub struct Summary {
    pub schema: u32,
    pub mode: &'static str,
    pub input_fingerprint: String,
    pub ir_identity: String,
    pub compiler_sha256: String,
    pub workers: usize,
    pub elapsed_ms: u128,
    pub classes: usize,
    pub counts: Counts,
    pub candidate_layouts: usize,
    pub hierarchy_failures: usize,
    pub arrays: usize,
    pub assembled_shards: usize,
    pub assembler_failures: usize,
    pub assembly_units: usize,
    pub assembled_units: usize,
    pub assembly_body_budget_bytes: usize,
    pub layouts: Artifact,
    pub array_types: Artifact,
    pub numeric_kernel: Artifact,
    pub numeric_kernel_object: Option<Artifact>,
    pub numeric_kernel_assembler_diagnostic: Option<String>,
    pub numeric_kernel_assembler_cache: Option<crate::assembly_cache::CacheRecord>,
    pub string_literals: batch_literals::Summary,
    pub runtime_metadata: batch_metadata::Summary,
    pub class_state: batch_class_state::Summary,
    pub dispatch: batch_dispatch::Summary,
    pub array_clone: batch_array_clone::Summary,
    pub system_natives: batch_system::Summary,
    pub class_literals: batch_classes::Summary,
    pub string_intern: batch_string_intern::Summary,
    pub properties: batch_properties::Summary,
    pub string_concat: batch_concat::Summary,
    pub class_bootstrap: batch_class_bootstrap::Summary,
    pub unsafe_bootstrap: batch_unsafe::Summary,
    pub vm_registration: batch_vm::Summary,
    pub runtime_resources: batch_runtime_resources::Summary,
    pub bitcasts: batch_bitcasts::Summary,
    pub unsafe_fields: batch_unsafe_fields::Summary,
    pub unsafe_memory: batch_unsafe_memory::Summary,
    pub class_lookup: batch_class_lookup::Summary,
    pub frames: batch_frames::Summary,
    pub shards: Vec<ShardResult>,
    pub diagnostics: Vec<Group>,
    pub runtime_layout_abi: &'static str,
    pub runtime_abi_verified: bool,
    pub module_access_verified: bool,
    pub linked: bool,
    pub automatic_memory_reclamation: bool,
    pub game_started: bool,
    pub world_created: bool,
    pub full_game_ready: bool,
}
fn write_rows<T: Serialize>(path: &Path, rows: &[T]) -> Result<Artifact> {
    let temp = tempfile::NamedTempFile::new_in(path.parent().context("Missing output directory")?)?;
    {
        let mut writer = BufWriter::new(temp.as_file());
        for row in rows {
            serde_json::to_writer(&mut writer, row)?;
            writer.write_all(b"\n")?;
        }
        writer.flush()?;
    }
    temp.persist(path).map_err(|e| e.error)?;
    Ok(Artifact {
        path: path.display().to_string(),
        digest: files::digest(path)?,
    })
}
pub(super) fn context32_initialization_calls(body: &str) -> String {
    body.replace("call boom_class_ensure\n", "call boom_class_ensure32\n")
}

pub(super) struct Symbols {
    references: Regex,
    definitions: Regex,
    procedures: Regex,
    calls: Regex,
}
impl Symbols {
    pub(super) fn new() -> Result<Self> {
        Ok(Self {
            references: Regex::new(r"\bboom_[A-Za-z0-9_]+\b")?,
            definitions: Regex::new(
                r"(?m)^\s*(boom_[A-Za-z0-9_]+)(?::|\s+(?:PROC|LABEL|QWORD|DWORD|WORD|BYTE)\b)",
            )?,
            procedures: Regex::new(
                r"(?m)^\s*(boom_[A-Za-z0-9_]+)[ \t]+PROC\b(?:[ \t]+(?i:(PRIVATE))\b)?",
            )?,
            calls: Regex::new(r"(?m)^\s*(?:call|jmp)\s+(boom_[A-Za-z0-9_]+)\b")?,
        })
    }
    pub(super) fn module(&self, body: &str) -> (String, usize, usize) {
        let definitions = self
            .definitions
            .captures_iter(body)
            .map(|c| c[1].to_string())
            .collect::<BTreeSet<_>>();
        let procedures = self
            .procedures
            .captures_iter(body)
            // PRIVATE helpers are defined in this unit but cannot be exported by MASM.
            .filter(|c| c.get(2).is_none())
            .map(|c| c[1].to_string())
            .collect::<BTreeSet<_>>();
        let calls = self
            .calls
            .captures_iter(body)
            .map(|c| c[1].to_string())
            .collect::<BTreeSet<_>>();
        let references = self
            .references
            .find_iter(body)
            .map(|m| m.as_str().to_string())
            .filter(|s| !definitions.contains(s))
            .collect::<BTreeSet<_>>();
        let mut module = String::from(
            "; Self-authored candidate MASM; unresolved contracts are externals, not implementations.\noption casemap:none\n",
        );
        let mut external_procedures = 0;
        let mut external_data = 0;
        for symbol in references {
            if calls.contains(&symbol) {
                module.push_str(&format!("EXTERN {symbol}:PROC\n"));
                external_procedures += 1;
            } else {
                module.push_str(&format!("EXTERN {symbol}:BYTE\n"));
                external_data += 1;
            }
        }
        for symbol in procedures {
            module.push_str(&format!("PUBLIC {symbol}\n"));
        }
        module.push_str(".code\n");
        module.push_str(body);
        module.push_str("\nEND\n");
        (module, external_procedures, external_data)
    }
}
struct Work<'a> {
    inputs: &'a InputLock,
    base: &'a ClassInputs,
    jdk_path: &'a Path,
    store: &'a Store,
    catalog: &'a Catalog,
    universe: &'a Universe,
    layouts: &'a [Layout],
    output: &'a Path,
    assemble: bool,
}
struct Completed {
    shard: ShardResult,
    groups: BTreeMap<(String, String), Group>,
    literals: Vec<batch_literals::Request>,
    class_states: Vec<batch_class_state::ClassState>,
    contracts: batch_dispatch::Requests,
    frames: Vec<batch_frames::FrameMethod>,
}
pub(super) const ASSEMBLY_BODY_BUDGET: usize = 8 * 1024 * 1024;
/// Retain whole generated functions while bounding assembler symbol-table work.
/// Relocations cross units through the same source-bound method symbols.
pub(super) struct AssemblyBodies {
    budget: usize,
    pub(super) parts: Vec<String>,
}
impl AssemblyBodies {
    pub(super) fn new(budget: usize) -> Self {
        Self {
            budget,
            parts: vec![],
        }
    }
    pub(super) fn push(&mut self, body: &str) -> usize {
        if self.parts.last().is_none_or(|part| {
            !part.is_empty()
                && part.len().saturating_add(body.len()).saturating_add(1) > self.budget
        }) {
            self.parts.push(String::new());
        }
        let id = self.parts.len() - 1;
        self.parts[id].push_str(body);
        self.parts[id].push('\n');
        id
    }
}
fn compile_shard(
    work: &Work<'_>,
    id: usize,
    archives: &ClassArchives,
    symbols: &Symbols,
) -> Result<Completed> {
    let classes = work.store.read_shard::<translation_ir::Class>(id)?;
    let directory = work.output.join("shards");
    let zip_path = directory.join(format!("{id:05}.zip"));
    let mut temporary = tempfile::NamedTempFile::new_in(&directory)?;
    let mut counts = Counts::default();
    let mut groups = BTreeMap::<(String, String), Group>::new();
    let mut assembly = AssemblyBodies::new(ASSEMBLY_BODY_BUDGET);
    let mut literals = vec![];
    let mut class_states = vec![];
    let mut contracts = batch_dispatch::Requests::default();
    let mut frames = vec![];
    {
        let mut zip = ZipWriter::new(temporary.as_file_mut());
        let options = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(1));
        for class in classes {
            let node = work
                .catalog
                .nodes
                .get(class.class_id)
                .context("Invalid IR class identity")?;
            ensure!(
                node.origin == class.origin,
                "IR class source differs from nominal catalog"
            );
            let bytes = if jdk_classes::is_system(&class.origin) {
                let (bytes, origin) = work
                    .base
                    .read_class(work.jdk_path, &class.origin.binary_name)?;
                ensure!(origin == class.origin, "IR JDK source changed");
                bytes
            } else {
                archives.read(
                    &work.inputs.file(&class.origin.source_id)?.path,
                    &class.origin,
                )?
            };
            let source = ClassFile::parse(&bytes)?;
            ensure!(
                source.name == class.name
                    && source.access == class.access
                    && source.super_name == class.superclass
                    && source.interface_names == class.interfaces
                    && source.nest_host == class.nest_host
                    && source.nest_members == class.nest_members
                    && source.field_info.len() == class.fields.len()
                    && source
                        .field_info
                        .iter()
                        .zip(&class.fields)
                        .all(|(a, b)| a.name == b.name
                            && a.descriptor == b.descriptor
                            && a.access == b.access
                            && a.constant_value == b.constant_value)
                    && source.methods.len() == class.methods.len()
                    && source
                        .methods
                        .iter()
                        .zip(&class.methods)
                        .all(|(a, b)| a.name == b.name
                            && a.descriptor == b.descriptor
                            && a.access == b.access
                            && a.code
                                .as_ref()
                                .map(|code| files::digest_bytes(&code.bytes).sha256)
                                == b.code_sha256),
                "IR/source class differs"
            );
            for (index, value) in &class.constants {
                ensure!(
                    super::symbolic::constant(&source, *index)? == *value,
                    "IR symbolic constant differs from original source"
                );
                if let super::symbolic::Constant::StringUtf16(utf16) = value {
                    literals.push(batch_literals::Request {
                        class_id: class.class_id,
                        constant: *index,
                        utf16: utf16.clone(),
                    });
                }
            }
            let mut methods = vec![];
            for (index, method) in class.methods.iter().enumerate() {
                let mut row = MethodResult {
                    id: method.id,
                    name: method.name.clone(),
                    descriptor: method.descriptor.clone(),
                    code_sha256: method.code_sha256.clone(),
                    stage: "declaration".into(),
                    operand_verified: false,
                    assembly_emitted: false,
                    assembly_unit: None,
                    diagnostic: None,
                    references: vec![],
                    bindings: vec![],
                    deferred_types: vec![],
                };
                if method.code_sha256.is_none() {
                    counts.declarations += 1;
                    methods.push(row);
                    continue;
                }
                counts.java_methods += 1;
                let env = Environment::new(
                    work.catalog,
                    work.universe,
                    work.layouts,
                    class.class_id,
                    index,
                );
                row.stage = "operand_verification".into();
                let result = (|| -> Result<()> {
                    ensure!(
                        method.id == node.method_ids[index],
                        "IR method identity differs from nominal catalog"
                    );
                    let prepared = numeric::prepare_symbolic_method(&source, index, &class, &env)?;
                    row.operand_verified = true;
                    counts.operand_verified += 1;
                    counts.instructions += prepared.instruction_count();
                    row.references = prepared.reference_maps();
                    counts.reference_maps += row.references.len();
                    row.stage = "assembly_generation".into();
                    let (body, _) = numeric::emit_prepared_linked_function(
                        &source, index, method.id, &env, &prepared,
                    )?;
                    // This environment always uses Context32 and descriptor ABI2.
                    // The legacy Context16 state machine must never receive it.
                    let body = context32_initialization_calls(&body);
                    row.assembly_unit = Some(assembly.push(&body));
                    row.assembly_emitted = true;
                    counts.assembly_emitted += 1;
                    row.stage = "assembly_emitted_unlinked".into();
                    Ok(())
                })();
                row.bindings = env.bindings.into_inner();
                row.deferred_types = env.deferred_types.into_inner();
                if row.assembly_emitted {
                    contracts.record(
                        row.id,
                        &class.origin.sha256,
                        &row.bindings,
                        &class.constants,
                    )?;
                }
                if let Err(error) = result {
                    counts.failed_methods += 1;
                    let reason = format!("{error:#}");
                    row.diagnostic = Some(reason.clone());
                    let key = (row.stage.clone(), reason.clone());
                    let group = groups.entry(key).or_insert_with(|| Group {
                        stage: row.stage.clone(),
                        reason,
                        methods: 0,
                        examples: vec![],
                    });
                    group.methods += 1;
                    if group.examples.len() < 6 {
                        group.examples.push(format!(
                            "{}.{}{}",
                            class.name, method.name, method.descriptor
                        ));
                    }
                }
                methods.push(row);
            }
            frames.extend(batch_frames::capture(
                work.catalog,
                &source,
                class.class_id,
                &class.origin,
                |index| methods[index].assembly_emitted,
            ));
            class_states.push(batch_class_state::ClassState::from_source(&class, &methods));
            zip.start_file(format!("classes/{:06}.json", class.class_id), options)?;
            serde_json::to_writer(
                &mut zip,
                &ClassResult {
                    class_id: class.class_id,
                    source_sha256: class.origin.sha256,
                    name: class.name,
                    methods,
                },
            )?;
        }
        zip.finish()?;
    }
    temporary.persist(&zip_path).map_err(|e| e.error)?;
    let mut result = ShardResult {
        id,
        zip: Artifact {
            path: zip_path.display().to_string(),
            digest: files::digest(&zip_path)?,
        },
        counts,
        units: vec![],
    };
    for (unit_id, body) in assembly.parts.into_iter().enumerate() {
        let path = directory.join(format!("{id:05}-{unit_id:04}.asm"));
        result
            .units
            .push(write_unit(symbols, &path, unit_id, &body, work.assemble)?);
    }
    Ok(Completed {
        shard: result,
        groups,
        literals,
        class_states,
        contracts,
        frames,
    })
}

pub(super) fn write_unit(
    symbols: &Symbols,
    path: &Path,
    id: usize,
    body: &str,
    assemble: bool,
) -> Result<AssemblyUnit> {
    let (module, external_procedures, external_data) = symbols.module(body);
    files::write_atomic(path, module.as_bytes())?;
    let mut unit = AssemblyUnit {
        id,
        body_bytes: body.len(),
        assembly: Artifact {
            path: path.display().to_string(),
            digest: files::digest(path)?,
        },
        object: None,
        assembler_diagnostic: None,
        external_procedures,
        external_data,
        assembler_cache: None,
    };
    if assemble {
        let object = path.with_extension("obj");
        let run = crate::assembly_cache::assemble(
            path,
            &object,
            &path.with_extension("assembler.log"),
            Some(Path::new(".boom/assembly-object-cache/v1")),
        )?;
        unit.assembler_cache = Some(run.cache);
        if run.success {
            unit.object = Some(Artifact {
                path: object.display().to_string(),
                digest: files::digest(&object)?,
            });
        } else {
            unit.assembler_diagnostic = Some(format!(
                "Assembler failed: {}",
                path.with_extension("assembler.log").display()
            ));
        }
    }
    Ok(unit)
}

pub fn compile(
    inputs: &InputLock,
    jdk_path: &Path,
    ir_path: &Path,
    output: &Path,
    workers: usize,
    assemble: bool,
) -> Result<Summary> {
    let started = Instant::now();
    ensure!(
        (1..=64).contains(&workers),
        "Batch worker budget must be 1..=64"
    );
    inputs.verify()?;
    let base = ClassInputs::read(jdk_path, inputs)?;
    let store = Store::open(ir_path, &inputs.fingerprint)?;
    ensure!(
        store.jdk_fingerprint == base.fingerprint(),
        "IR JDK image differs from locked inputs"
    );
    eprintln!(
        "Reading {} nominal class headers from source-bound IR",
        store.classes
    );
    let work = parallel::ordered_map(&store.shards, workers, |index, _| {
        store.read_shard::<Header>(index)
    })?;
    let headers = work
        .results
        .into_iter()
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect();
    let catalog = Catalog::with_packages(headers, base.packages()?)?;
    // Validate new VM contracts before paying for whole-input Java codegen.
    batch_class_bootstrap::source_methods(&catalog)?;
    batch_unsafe::source_methods(&catalog)?;
    batch_vm::source_methods(&catalog)?;
    batch_runtime_resources::source_methods(&catalog)?;
    batch_bitcasts::source_methods(&catalog)?;
    batch_unsafe_fields::source_methods(&catalog)?;
    batch_unsafe_memory::source_methods(&catalog)?;
    batch_class_lookup::source_methods(&catalog)?;
    batch_frames::source_methods(&catalog)?;
    ensure!(
        catalog.methods == store.methods,
        "Nominal method coverage differs from IR"
    );
    let universe = Universe::new(&catalog)?;
    let layouts = catalog.layouts();
    fs::create_dir_all(output.join("shards"))?;
    let output = files::absolute(output)?;
    let layout_artifact = write_rows(&output.join("layouts.jsonl"), &layouts)?;
    let array_types = write_rows(&output.join("arrays.jsonl"), &universe.arrays)?;
    let symbols = Symbols::new()?;
    let (kernel, _, _) = symbols.module(&numeric::shared_numeric_module());
    let kernel_path = output.join("numeric-kernel.asm");
    files::write_atomic(&kernel_path, kernel.as_bytes())?;
    let numeric_kernel = Artifact {
        path: kernel_path.display().to_string(),
        digest: files::digest(&kernel_path)?,
    };
    let mut numeric_kernel_object = None;
    let mut numeric_kernel_assembler_diagnostic = None;
    let mut numeric_kernel_assembler_cache = None;
    if assemble {
        let object = output.join("numeric-kernel.obj");
        let run = crate::assembly_cache::assemble(
            &kernel_path,
            &object,
            &output.join("numeric-kernel-assembler.log"),
            Some(Path::new(".boom/assembly-object-cache/v1")),
        )?;
        numeric_kernel_assembler_cache = Some(run.cache);
        if run.success {
            numeric_kernel_object = Some(Artifact {
                path: object.display().to_string(),
                digest: files::digest(&object)?,
            });
        } else {
            numeric_kernel_assembler_diagnostic =
                Some("Shared numeric kernel assembler failed".into());
        }
    }
    let work = Work {
        inputs,
        base: &base,
        jdk_path,
        store: &store,
        catalog: &catalog,
        universe: &universe,
        layouts: &layouts,
        output: &output,
        assemble,
    };
    let next = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    eprintln!(
        "Generating typed MASM candidates for {} methods; native/runtime contracts remain unlinked",
        store.methods
    );
    let mut completed = std::thread::scope(|scope| -> Result<Vec<Completed>> {
        let mut handles = vec![];
        for _ in 0..workers.min(store.shards.len().max(1)) {
            let work = &work;
            let next = &next;
            let done = &done;
            handles.push(scope.spawn(move || -> Result<Vec<Completed>> {
                let archives = ClassArchives::default();
                let symbols = Symbols::new()?;
                let mut rows = vec![];
                loop {
                    let id = next.fetch_add(1, Ordering::Relaxed);
                    if id >= work.store.shards.len() {
                        break;
                    }
                    rows.push(compile_shard(work, id, &archives, &symbols)?);
                    let count = done.fetch_add(1, Ordering::Relaxed) + 1;
                    if count.is_multiple_of(16) || count == work.store.shards.len() {
                        eprintln!(
                            "Typed/codegen shards complete: {count}/{}",
                            work.store.shards.len()
                        );
                    }
                }
                Ok(rows)
            }));
        }
        let mut rows = vec![];
        for handle in handles {
            rows.extend(
                handle
                    .join()
                    .map_err(|_| anyhow::anyhow!("Batch codegen worker panicked"))??,
            );
        }
        Ok(rows)
    })?;
    completed.sort_by_key(|r| r.shard.id);
    let requests = completed
        .iter_mut()
        .flat_map(|r| std::mem::take(&mut r.literals))
        .collect();
    let string_literals =
        batch_literals::generate(&catalog, &layouts, &universe, requests, &output, assemble)?;
    let runtime_metadata =
        batch_metadata::generate(&catalog, &layouts, &universe, &output, assemble)?;
    let frame_methods = completed
        .iter_mut()
        .flat_map(|r| std::mem::take(&mut r.frames))
        .collect();
    let (frames, frame_natives) = batch_frames::generate(
        &catalog,
        &runtime_metadata,
        frame_methods,
        inputs,
        jdk_path,
        &output,
        assemble,
    )?;
    let class_states = completed
        .iter_mut()
        .flat_map(|r| std::mem::take(&mut r.class_states))
        .collect();
    let class_state = batch_class_state::generate(&catalog, class_states, &output, assemble)?;
    let mut contracts = batch_dispatch::Requests::default();
    for result in &mut completed {
        contracts.merge(std::mem::take(&mut result.contracts))?;
    }
    let array_clone = batch_array_clone::generate(
        &catalog,
        &universe,
        std::mem::take(&mut contracts.array_clones),
        &output,
        assemble,
    )?;
    let (system_natives, mut provided_natives) =
        batch_system::generate(&catalog, &output, assemble)?;
    provided_natives.extend(frame_natives);
    let (class_literals, class_natives) = batch_classes::generate(
        &catalog,
        &layouts,
        &runtime_metadata,
        &string_literals,
        std::mem::take(&mut contracts.class_literals),
        None,
        &output,
        assemble,
    )?;
    provided_natives.extend(class_natives);
    let (class_bootstrap, bootstrap_natives) =
        batch_class_bootstrap::generate(&catalog, &runtime_metadata, &output, assemble)?;
    provided_natives.extend(bootstrap_natives);
    let (unsafe_bootstrap, unsafe_natives) =
        batch_unsafe::generate(&catalog, &runtime_metadata, &class_state, &output, assemble)?;
    provided_natives.extend(unsafe_natives);
    let (vm_registration, vm_natives) = batch_vm::generate(&catalog, &output, assemble)?;
    provided_natives.extend(vm_natives);
    let (runtime_resources, resource_natives) =
        batch_runtime_resources::generate(&catalog, &output, assemble)?;
    provided_natives.extend(resource_natives);
    let (bitcasts, bitcast_natives) = batch_bitcasts::generate(&catalog, &output, assemble)?;
    let (unsafe_fields, unsafe_field_natives) = batch_unsafe_fields::generate(
        &catalog,
        &universe,
        &runtime_metadata,
        &string_literals.source_layout,
        None,
        &output,
        assemble,
    )?;
    provided_natives.extend(bitcast_natives);
    provided_natives.extend(unsafe_field_natives);
    let (unsafe_memory, memory_natives) =
        batch_unsafe_memory::generate(&catalog, &output, assemble, false)?;
    provided_natives.extend(memory_natives);
    let (class_lookup, lookup_natives) = batch_class_lookup::generate(
        &catalog,
        &runtime_metadata,
        &class_state,
        &string_literals,
        &output,
        assemble,
    )?;
    provided_natives.extend(lookup_natives);
    let (string_intern, intern_natives) =
        batch_string_intern::generate(&catalog, &string_literals.source_layout, &output, assemble)?;
    provided_natives.extend(intern_natives);
    let (properties, property_natives) = batch_properties::generate(
        super::vm_properties::Profile::for_image(inputs, &output)?,
        &catalog,
        &string_literals.source_layout,
        &runtime_metadata,
        &class_state,
        &output,
        assemble,
    )?;
    provided_natives.extend(property_natives);
    contracts.resolve_native_methods(&provided_natives);
    let (string_concat, rejected_concat) = batch_concat::generate(
        &catalog,
        &string_literals.source_layout,
        std::mem::take(&mut contracts.concat_sites),
        &output,
        assemble,
    )?;
    contracts.reject_concat(rejected_concat)?;
    let dispatch = batch_dispatch::generate(
        &catalog, &universe, &layouts, contracts, &output, assemble, workers,
    )?;
    let mut counts = Counts::default();
    let mut groups = BTreeMap::<(String, String), Group>::new();
    for result in &completed {
        let c = &result.shard.counts;
        counts.declarations += c.declarations;
        counts.java_methods += c.java_methods;
        counts.operand_verified += c.operand_verified;
        counts.assembly_emitted += c.assembly_emitted;
        counts.failed_methods += c.failed_methods;
        counts.instructions += c.instructions;
        counts.reference_maps += c.reference_maps;
        for (key, value) in &result.groups {
            let group = groups.entry(key.clone()).or_insert_with(|| Group {
                stage: value.stage.clone(),
                reason: value.reason.clone(),
                methods: 0,
                examples: vec![],
            });
            group.methods += value.methods;
            for example in &value.examples {
                if group.examples.len() < 6 {
                    group.examples.push(example.clone());
                }
            }
        }
    }
    ensure!(
        counts.java_methods + counts.declarations == store.methods,
        "Batch method coverage differs from IR"
    );
    let summary = Summary {
        schema: 23,
        mode: "typed_assembly_candidates_unlinked",
        input_fingerprint: inputs.fingerprint.clone(),
        ir_identity: store.identity,
        compiler_sha256: files::digest(&std::env::current_exe()?)?.sha256,
        workers,
        elapsed_ms: started.elapsed().as_millis(),
        classes: store.classes,
        counts,
        candidate_layouts: layouts.iter().filter(|l| l.candidate.is_some()).count(),
        hierarchy_failures: catalog
            .nodes
            .iter()
            .filter(|n| n.hierarchy_error.is_some())
            .count(),
        arrays: universe.arrays.len(),
        assembled_shards: completed
            .iter()
            .filter(|r| {
                !r.shard.units.is_empty() && r.shard.units.iter().all(|unit| unit.object.is_some())
            })
            .count(),
        assembler_failures: completed
            .iter()
            .filter(|r| {
                r.shard
                    .units
                    .iter()
                    .any(|unit| unit.assembler_diagnostic.is_some())
            })
            .count(),
        assembly_units: completed.iter().map(|r| r.shard.units.len()).sum(),
        assembled_units: completed
            .iter()
            .flat_map(|r| &r.shard.units)
            .filter(|unit| unit.object.is_some())
            .count(),
        assembly_body_budget_bytes: ASSEMBLY_BODY_BUDGET,
        layouts: layout_artifact,
        array_types,
        numeric_kernel,
        numeric_kernel_object,
        numeric_kernel_assembler_diagnostic,
        numeric_kernel_assembler_cache,
        string_literals,
        runtime_metadata,
        class_state,
        dispatch,
        array_clone,
        system_natives,
        class_literals,
        string_intern,
        properties,
        string_concat,
        class_bootstrap,
        unsafe_bootstrap,
        vm_registration,
        runtime_resources,
        bitcasts,
        unsafe_fields,
        unsafe_memory,
        class_lookup,
        frames,
        shards: completed.into_iter().map(|r| r.shard).collect(),
        diagnostics: groups.into_values().collect(),
        runtime_layout_abi: "batch-original-java-layout-candidate-v1",
        runtime_abi_verified: false,
        module_access_verified: false,
        linked: false,
        automatic_memory_reclamation: false,
        game_started: false,
        world_created: false,
        full_game_ready: false,
    };
    files::write_atomic(
        &output.join("summary.json"),
        &serde_json::to_vec_pretty(&summary)?,
    )?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialization_lowering_preserves_already_normal_monitor_calls() {
        let normal = super::super::monitors::wrapper(7, 8, Some(8), true, true);
        assert_eq!(context32_initialization_calls(&normal), normal);
        let legacy = super::super::monitors::wrapper(7, 8, Some(8), true, false);
        let lowered = context32_initialization_calls(&legacy);
        assert!(lowered.contains("call boom_class_ensure32\n"));
        assert!(!lowered.contains("boom_class_ensure3232"));
    }

    #[test]
    fn private_procedures_are_local_definitions_even_with_a_frame() {
        let body = "boom_api PROC FRAME\n call boom_ds_bits\n call boom_ds_build\n call boom_other\n ret\nboom_api ENDP\n\
                    boom_ds_bits PROC PRIVATE\n ret\nboom_ds_bits ENDP\n\
                    boom_ds_build PROC PRIVATE FRAME\n ret\nboom_ds_build ENDP\n";
        let (module, procs, data) = Symbols::new().unwrap().module(body);
        assert_eq!((procs, data), (1, 0));
        assert!(module.contains("PUBLIC boom_api\n"));
        assert!(module.contains("EXTERN boom_other:PROC\n"));
        assert!(!module.contains("PUBLIC boom_ds_"));
        assert!(!module.contains("EXTERN boom_ds_"));
    }

    #[test]
    fn assembly_units_preserve_whole_methods_and_cross_unit_relocations() {
        let first = "boom_m0 PROC\n call boom_m1\n ret\nboom_m0 ENDP\nboom_m0_body PROC\n ret\nboom_m0_body ENDP\n";
        let second =
            "boom_m1 PROC\n ret\nboom_m1 ENDP\nboom_m1_body PROC\n ret\nboom_m1_body ENDP\n";
        let mut bodies = AssemblyBodies::new(first.len() + 1);
        assert_eq!(bodies.push(first), 0);
        assert_eq!(bodies.push(second), 1);
        assert_eq!(bodies.parts.concat(), format!("{first}\n{second}\n"));
        let symbols = Symbols::new().unwrap();
        let (a, _, _) = symbols.module(&bodies.parts[0]);
        let (b, _, _) = symbols.module(&bodies.parts[1]);
        assert!(a.contains("EXTERN boom_m1:PROC"));
        assert!(!a.contains("PUBLIC boom_m1\n"));
        assert!(b.contains("PUBLIC boom_m1\n"));
        assert!(!b.contains("EXTERN boom_m1:"));
    }
    #[test]
    fn one_oversized_method_stays_atomic_and_empty_shards_have_no_units() {
        let mut bodies = AssemblyBodies::new(3);
        assert!(bodies.parts.is_empty());
        assert_eq!(bodies.push("whole function"), 0);
        assert_eq!(bodies.push("next function"), 1);
        assert_eq!(bodies.parts, vec!["whole function\n", "next function\n"]);
    }
    #[test]
    fn external_contracts_are_declarations_and_local_labels_are_not_external() {
        let symbols = Symbols::new().unwrap();
        let (module,procedures,data)=symbols.module("boom_m0 PROC\n call boom_native\n lea rax,boom_global\n jmp boom_m0_done\nboom_m0_done:\n ret\nboom_m0 ENDP\n");
        assert_eq!((procedures, data), (1, 1));
        assert!(
            module.contains("EXTERN boom_native:PROC")
                && module.contains("EXTERN boom_global:BYTE")
        );
        assert!(!module.contains("EXTERN boom_m0_done"));
        assert!(!module.contains("boom_native PROC"));
    }
    #[test]
    fn persistent_ir_and_original_frontend_emit_identical_scalar_and_array_functions() {
        for (descriptor, code) in [
            (6, &[0x1a, 0x04, 0x60, 0xac][..]),
            (6, &[0x1a, 0x99, 0, 5, 0x04, 0xac, 0x03, 0xac][..]),
            (24, &[0x05, 0xbc, 0x0a, 0xbe, 0xac][..]),
            (24, &[0x0c, 0x8b, 0xac][..]),
            (24, &[0x0f, 0x8e, 0xac][..]),
        ] {
            let (source, unit, catalog, universe, layouts) = fixture(descriptor, code);
            let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
            let prepared = numeric::prepare_symbolic_method(&source, 0, &unit, &env).unwrap();
            let actual =
                numeric::emit_prepared_linked_function(&source, 0, 0, &env, &prepared).unwrap();
            let expected = numeric::emit_linked_function(&source, 0, 0, &env).unwrap();
            assert_eq!(actual, expected);
        }
    }
    fn fixture(
        descriptor: u16,
        code: &[u8],
    ) -> (
        ClassFile,
        translation_ir::Class,
        Catalog,
        Universe,
        Vec<Layout>,
    ) {
        use super::super::symbolic;
        let bytes = symbolic::fixture(&[(5, descriptor, code)]);
        fixture_bytes(bytes, false)
    }
    fn fixture_bytes(
        bytes: Vec<u8>,
        handlers: bool,
    ) -> (
        ClassFile,
        translation_ir::Class,
        Catalog,
        Universe,
        Vec<Layout>,
    ) {
        use super::super::symbolic;
        let source = ClassFile::parse(&bytes).unwrap();
        let mut decoder = symbolic::Decoder::new(&source);
        let body = decoder.method(&source.methods[0]).unwrap();
        let origin = crate::bytecode::ClassOrigin {
            loader: "vanilla-application".into(),
            binary_name: "p.IR".into(),
            source_id: "fixture".into(),
            jar_entry: "p/IR.class".into(),
            java_class_major: 65,
            sha256: files::digest_bytes(&bytes).sha256,
            generated: None,
        };
        let method = &source.methods[0];
        let unit = translation_ir::Class {
            schema: 1,
            class_id: 1,
            origin,
            name: source.name.clone(),
            access: source.access,
            superclass: source.super_name.clone(),
            interfaces: vec![],
            fields: source
                .field_info
                .iter()
                .map(|field| translation_ir::Field {
                    name: field.name.clone(),
                    descriptor: field.descriptor.clone(),
                    access: field.access,
                    constant_value: None,
                })
                .collect(),
            nest_host: None,
            nest_members: None,
            record_components: None,
            source_file: None,
            constants: decoder.constants,
            methods: vec![translation_ir::Method {
                id: 0,
                name: method.name.clone(),
                descriptor: method.descriptor.clone(),
                access: method.access,
                signature: Some(symbolic::MethodType::parse(&method.descriptor).unwrap()),
                code_sha256: Some(files::digest_bytes(&method.code.as_ref().unwrap().bytes).sha256),
                body_kind: "java".into(),
                body: Some(body),
                line_numbers: vec![],
                diagnostic: None,
            }],
            diagnostic: None,
            type_layout_and_link_verified: false,
            assembly_emitted: false,
        };
        let mut root = serde_json::to_value(&unit).unwrap();
        root["class_id"] = serde_json::json!(0);
        root["name"] = serde_json::json!("java/lang/Object");
        root["superclass"] = serde_json::json!("");
        root["methods"] = serde_json::json!([]);
        root["fields"] = serde_json::json!([]);
        root["constants"] = serde_json::json!({});
        root["origin"]["loader"] = serde_json::json!("bootstrap");
        root["origin"]["binary_name"] = serde_json::json!("java.lang.Object");
        let mut headers = vec![
            serde_json::from_value(root.clone()).unwrap(),
            serde_json::from_value(serde_json::to_value(&unit).unwrap()).unwrap(),
        ];
        if handlers {
            for (name, parent) in [
                ("java/lang/Throwable", "java/lang/Object"),
                ("java/lang/Error", "java/lang/Throwable"),
                ("java/lang/LinkageError", "java/lang/Error"),
                ("java/lang/NoClassDefFoundError", "java/lang/LinkageError"),
                ("java/lang/Exception", "java/lang/Throwable"),
                ("java/io/IOException", "java/lang/Exception"),
            ] {
                let mut header = root.clone();
                header["class_id"] = serde_json::json!(headers.len());
                header["name"] = serde_json::json!(name);
                header["superclass"] = serde_json::json!(parent);
                header["origin"]["binary_name"] = serde_json::json!(name.replace('/', "."));
                headers.push(serde_json::from_value(header).unwrap());
            }
            // This class is present, but cannot be linked without its optional interface.
            let mut optional = root.clone();
            optional["class_id"] = serde_json::json!(headers.len());
            optional["name"] = serde_json::json!("p/Optional");
            optional["superclass"] = serde_json::json!("java/lang/Object");
            optional["origin"]["loader"] = serde_json::json!("vanilla-application");
            optional["origin"]["binary_name"] = serde_json::json!("p.Optional");
            optional["interfaces"] = serde_json::json!(["p/Unavailable"]);
            headers.push(serde_json::from_value(optional).unwrap());
        }
        let catalog = Catalog::new(headers).unwrap();
        let universe = Universe::new(&catalog).unwrap();
        let layouts = catalog.layouts();
        (source, unit, catalog, universe, layouts)
    }
    // Complete tiny Classfiles exercise the ordinary decoder, nominal verifier
    // and emitter; these are compiler fixtures, not active Java namespace rows.
    fn deferred_fixture(
        descriptor: &str,
        code: &[u8],
        field: Option<(&str, u16)>,
        catches: bool,
    ) -> Vec<u8> {
        let handlers: &[[u16; 4]] = if catches { &[[0, 4, 5, 18]] } else { &[] };
        deferred_fixture_with_handlers(descriptor, code, field, handlers)
    }
    fn deferred_fixture_with_handlers(
        descriptor: &str,
        code: &[u8],
        field: Option<(&str, u16)>,
        handlers: &[[u16; 4]],
    ) -> Vec<u8> {
        let utf = |text: &str| {
            let mut row = vec![1];
            row.extend((text.len() as u16).to_be_bytes());
            row.extend(text.as_bytes());
            row
        };
        let mut cp = vec![
            utf("p/IR"),
            vec![7, 0, 1],
            utf("java/lang/Object"),
            vec![7, 0, 3],
            utf("eval"),
            utf(descriptor),
            utf("Code"),
            utf("p/Missing"),
            vec![7, 0, 8],
            utf("call"),
            vec![12, 0, 10, 0, 6],
            vec![10, 0, 9, 0, 11],
            utf("value"),
            utf(field.map_or("Lp/Missing;", |row| row.0)),
            vec![12, 0, 13, 0, 14],
            vec![9, 0, 2, 0, 15],
        ];
        if !handlers.is_empty() {
            cp.extend([
                utf("java/lang/LinkageError"),
                vec![7, 0, 17],
                utf("p/Optional"),
                vec![7, 0, 19],
                vec![10, 0, 20, 0, 11],
            ]);
        }
        let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 65];
        bytes.extend(((cp.len() + 1) as u16).to_be_bytes());
        for row in cp {
            bytes.extend(row);
        }
        for value in [0x21u16, 2, 4, 0, u16::from(field.is_some())] {
            bytes.extend(value.to_be_bytes());
        }
        if let Some((_, flags)) = field {
            for value in [flags, 13, 14, 0] {
                bytes.extend(value.to_be_bytes());
            }
        }
        for value in [1u16, 9, 5, 6, 1, 7] {
            bytes.extend(value.to_be_bytes());
        }
        bytes.extend((12 + code.len() as u32 + 8 * handlers.len() as u32).to_be_bytes());
        bytes.extend([0, 16, 0, 16]);
        bytes.extend((code.len() as u32).to_be_bytes());
        bytes.extend(code);
        bytes.extend((handlers.len() as u16).to_be_bytes());
        for value in handlers.iter().flatten() {
            bytes.extend(value.to_be_bytes());
        }
        bytes.extend([0, 0, 0, 0]);
        bytes
    }
    #[test]
    fn deferred_linkage_preserves_prior_store_and_exact_callsite() {
        let (source, unit, catalog, universe, layouts) = fixture_bytes(
            deferred_fixture(
                "(I)I",
                &[0x04, 0xb3, 0, 16, 0x1a, 0xb8, 0, 12, 0xac],
                Some(("I", 9)),
                false,
            ),
            false,
        );
        let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
        let prepared = numeric::prepare_symbolic_method(&source, 0, &unit, &env).unwrap();
        let (asm, _) =
            numeric::emit_prepared_linked_function(&source, 0, 771, &env, &prepared).unwrap();
        assert!(
            asm.find("boom_s1_0").unwrap()
                < asm.find("call boom_batch_missing_class_1_12_184").unwrap()
        );
        assert!(
            asm.contains("mov DWORD PTR [rcx+4],5") && asm.contains("mov DWORD PTR [rcx+8],771")
        );
        assert!(!asm.contains("boom_m771_body_L8:"));
        let bindings = env.bindings.borrow();
        let site = bindings
            .iter()
            .find(|binding| binding.kind == "missing_class_resolution")
            .unwrap();
        assert_eq!(site.protocol.as_deref(), Some("p/Missing"));
        assert!(!site.implemented && site.resolved_method.is_none());
    }
    #[test]
    fn deferred_linkage_keeps_branch_that_never_resolves_missing_owner() {
        let (source, unit, catalog, universe, layouts) =
            fixture(6, &[0x1a, 0x99, 0, 8, 0x1a, 0xb8, 0, 12, 0xac, 0x05, 0xac]);
        let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
        let prepared = numeric::prepare_symbolic_method(&source, 0, &unit, &env).unwrap();
        let (asm, _) =
            numeric::emit_prepared_linked_function(&source, 0, 772, &env, &prepared).unwrap();
        assert!(asm.contains("boom_m772_body_L9:") && asm.contains("boom_m772_body_L10:"));
        assert!(!asm.contains("boom_m772_body_L8:"));
    }
    #[test]
    fn deferred_owner_resolves_before_null_receiver_check() {
        let (source, unit, catalog, universe, layouts) =
            fixture(6, &[0x01, 0x1a, 0xb6, 0, 12, 0xac]);
        let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
        let prepared = numeric::prepare_symbolic_method(&source, 0, &unit, &env).unwrap();
        let (asm, _) =
            numeric::emit_prepared_linked_function(&source, 0, 773, &env, &prepared).unwrap();
        assert!(asm.contains("call boom_batch_missing_class_1_12_182"));
        assert!(!asm.contains("_external_receiver") && !asm.contains("mov DWORD PTR [r10],4"));
    }
    #[test]
    fn missing_descriptor_getfield_and_null_return_do_not_resolve_the_class() {
        let (source, unit, catalog, universe, layouts) = fixture_bytes(
            deferred_fixture(
                "(Lp/IR;)Lp/Missing;",
                &[0x2a, 0xb4, 0, 16, 0xb0],
                Some(("Lp/Missing;", 1)),
                false,
            ),
            false,
        );
        let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
        let prepared = numeric::prepare_symbolic_method(&source, 0, &unit, &env).unwrap();
        let (asm, _) =
            numeric::emit_prepared_linked_function(&source, 0, 774, &env, &prepared).unwrap();
        assert!(!asm.contains("boom_batch_missing_class"));
        assert!(asm.contains("boom_m774_body_L4:"));
        assert_eq!(
            env.deferred_types.borrow().as_slice(),
            &[DeferredType {
                initiating_loader: "vanilla-application".into(),
                descriptor: "Lp/Missing;".into()
            }]
        );
        let (source, unit, catalog, universe, layouts) = fixture_bytes(
            deferred_fixture("()Lp/Missing;", &[0x01, 0xb0], None, false),
            false,
        );
        let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
        let prepared = numeric::prepare_symbolic_method(&source, 0, &unit, &env).unwrap();
        let (asm, _) =
            numeric::emit_prepared_linked_function(&source, 0, 775, &env, &prepared).unwrap();
        assert!(!asm.contains("boom_batch_missing_class"));
    }
    #[test]
    fn deferred_descriptor_identities_do_not_become_generic_anyref() {
        let (source, unit, catalog, universe, layouts) = fixture_bytes(
            deferred_fixture("(Lp/Other;)Lp/Missing;", &[0x2a, 0xb0], None, false),
            false,
        );
        let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
        assert!(numeric::prepare_symbolic_method(&source, 0, &unit, &env).is_err());
        assert_eq!(env.deferred_types.borrow().len(), 2);
    }
    #[test]
    fn deferred_linkage_retains_ordered_typed_exception_handlers() {
        let (source, unit, catalog, universe, layouts) = fixture_bytes(
            deferred_fixture(
                "(I)I",
                &[0x1a, 0xb8, 0, 12, 0xac, 0x57, 0x10, 7, 0xac],
                None,
                true,
            ),
            true,
        );
        let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
        let prepared = numeric::prepare_symbolic_method(&source, 0, &unit, &env).unwrap();
        let (asm, _) =
            numeric::emit_prepared_linked_function(&source, 0, 776, &env, &prepared).unwrap();
        assert!(asm.contains("DWORD 0, 4, 5, 0\n    QWORD OFFSET boom_t4"));
        assert!(asm.contains("boom_m776_body_L5:") && asm.contains("call boom_exception_match32"));
        assert!(asm.contains("call boom_exception_materialize"));
    }
    #[test]
    fn terminal_resolution_preserves_table_but_branches_only_to_emitted_handlers() {
        let code = [
            0x1a, 0xb8, 0, 12, // p/Missing.call always fails resolution
            0xbb, 0, 20, 0x57, 0xb8, 0, 21, 0xac, // p/Optional in dead fallthrough
            0x57, 0x04, 0xac, // reachable handler at 12
            0x57, 0x05, 0xac, // dead handler at 15
        ];
        let handlers = [[0, 4, 12, 18], [4, 12, 15, 0], [15, 16, 15, 0]];
        let (source, unit, catalog, universe, layouts) = fixture_bytes(
            deferred_fixture_with_handlers("(I)I", &code, None, &handlers),
            true,
        );
        let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
        let prepared = numeric::prepare_symbolic_method(&source, 0, &unit, &env).unwrap();
        let (asm, _) =
            numeric::emit_prepared_linked_function(&source, 0, 779, &env, &prepared).unwrap();
        let (module, _, _) = Symbols::new().unwrap().module(&asm);
        assert!(module.contains("call boom_batch_missing_class_1_12_184"));
        assert!(module.contains("boom_handlers779 DWORD 045584348h, 1, 3, 0"));
        assert!(module.contains("DWORD 4, 12, 15, 0"));
        assert!(module.contains("DWORD 15, 16, 15, 0"));
        assert!(module.contains("je boom_m779_body_L12"));
        assert!(module.contains("boom_m779_body_L12:"));
        assert!(!module.contains("boom_m779_body_L15"));
        assert!(!module.contains("boom_m779_body_L4"));
    }
    #[test]
    fn handler_reached_from_another_handler_keeps_its_label() {
        let code = [0x1a, 0xb8, 0, 12, 0xac, 0xbf, 0x57, 0x04, 0xac];
        let handlers = [[0, 4, 5, 18], [5, 6, 6, 0], [6, 7, 6, 0]];
        let (source, unit, catalog, universe, layouts) = fixture_bytes(
            deferred_fixture_with_handlers("(I)I", &code, None, &handlers),
            true,
        );
        let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
        let prepared = numeric::prepare_symbolic_method(&source, 0, &unit, &env).unwrap();
        let (asm, _) =
            numeric::emit_prepared_linked_function(&source, 0, 780, &env, &prepared).unwrap();
        for pc in [5, 6] {
            assert!(asm.contains(&format!("boom_m780_body_L{pc}:")));
            assert_eq!(
                asm.matches(&format!("je boom_m780_body_L{pc}\n")).count(),
                1
            );
        }
    }
    #[test]
    fn unlinked_hierarchy_is_an_error_on_normal_and_exceptional_edges() {
        for (code, target, pc) in [
            // ifeq reaches new even though the other path terminates at p/Missing.call.
            (
                &[
                    0x1a, 0x99, 0, 8, 0x1a, 0xb8, 0, 12, 0xac, 0xbb, 0, 20, 0x57, 0x03, 0xac, 0xbf,
                ][..],
                15,
                9,
            ),
            (
                &[0x1a, 0xb8, 0, 12, 0xac, 0x57, 0xbb, 0, 20, 0x57, 0x03, 0xac][..],
                5,
                6,
            ),
            (
                &[0x1a, 0xb8, 0, 12, 0xac, 0x57, 0x1a, 0xb8, 0, 21, 0xac][..],
                5,
                7,
            ),
        ] {
            let (source, unit, catalog, universe, layouts) = fixture_bytes(
                deferred_fixture_with_handlers("(I)I", code, None, &[[0, 4, target, 18]]),
                true,
            );
            let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
            let err = numeric::prepare_symbolic_method(&source, 0, &unit, &env)
                .err()
                .unwrap();
            let diagnostic = format!("{err:#}");
            assert!(
                diagnostic.contains(&format!("bytecode {pc}")),
                "{diagnostic}"
            );
            assert!(
                diagnostic.contains("Definition required: p/Unavailable"),
                "{diagnostic}"
            );
        }
    }
    #[test]
    fn original_replay_reads_the_field_before_resolving_the_unlinked_method_owner() {
        // Load the available host's field, then pass the host to Optional.call.
        let code = [0x2a, 0xb4, 0, 16, 0x2a, 0xb6, 0, 21, 0xac, 0x57, 0x04, 0xac];
        let (source, unit, catalog, universe, layouts) = fixture_bytes(
            deferred_fixture_with_handlers(
                "(Lp/IR;)I",
                &code,
                Some(("Lp/Optional;", 1)),
                &[[5, 8, 9, 18]],
            ),
            true,
        );
        let id = catalog.find("vanilla-application", "p/Optional").unwrap();
        let env = Environment::new(&catalog, &universe, &layouts, 1, 0).with_hierarchy_replay();
        let prepared = numeric::prepare_symbolic_method(&source, 0, &unit, &env).unwrap();
        let (asm, _) =
            numeric::emit_prepared_linked_function(&source, 0, 783, &env, &prepared).unwrap();
        let rows = env.bindings.borrow();
        let row = rows.iter().find(|r| r.constant == 21).unwrap();
        assert_eq!(row.resolution_path, vec![id]);
        assert_eq!(row.resolution_owner.as_deref(), Some("p/Optional"));
        assert_eq!(row.protocol.as_deref(), Some("p/Unavailable"));
        assert_eq!(row.descriptor, "(Lp/IR;)I");
        assert_eq!(env.deferred_types.borrow().len(), 1);
        assert!(asm.contains("boom_m783_body_L1:"));
        assert!(asm.contains("boom_m783_body_L5:"));
        assert!(asm.contains("call boom_batch_missing_class_1_21_182"));
        assert!(asm.contains("je boom_m783_body_L9"));
        assert!(!asm.contains("boom_m783_body_L8:"));
    }
    #[test]
    fn original_replay_rejects_an_incompatible_unlinked_receiver() {
        let code = [0x2a, 0x2a, 0xb6, 0, 21, 0xac, 0x57, 0x04, 0xac];
        let (source, unit, catalog, universe, layouts) = fixture_bytes(
            deferred_fixture_with_handlers("(Lp/IR;)I", &code, None, &[[2, 5, 6, 18]]),
            true,
        );
        let env = Environment::new(&catalog, &universe, &layouts, 1, 0).with_hierarchy_replay();
        let err = numeric::prepare_symbolic_method(&source, 0, &unit, &env)
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("bytecode 2"));
    }
    #[test]
    fn original_replay_resolves_the_missing_interface_at_the_class_operand() {
        for (code, opcode) in [
            (&[0x12, 20, 0x57, 0x03, 0xac, 0x57, 0x04, 0xac][..], 18),
            (&[0x13, 0, 20, 0x57, 0x03, 0xac, 0x57, 0x04, 0xac][..], 19),
            (&[0xbb, 0, 20, 0x57, 0x03, 0xac, 0x57, 0x04, 0xac][..], 187),
        ] {
            let target = (code.len() - 3) as u16;
            let (source, unit, catalog, universe, layouts) = fixture_bytes(
                deferred_fixture_with_handlers("(I)I", code, None, &[[0, target, target, 18]]),
                true,
            );
            let id = catalog.find("vanilla-application", "p/Optional").unwrap();
            assert!(catalog.lookup("vanilla-application", "p/Optional").is_err());
            let env = Environment::new(&catalog, &universe, &layouts, 1, 0).with_hierarchy_replay();
            let prepared = numeric::prepare_symbolic_method(&source, 0, &unit, &env).unwrap();
            let (asm, _) =
                numeric::emit_prepared_linked_function(&source, 0, 781, &env, &prepared).unwrap();
            let rows = env.bindings.borrow();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].resolution_path, vec![id]);
            assert_eq!(rows[0].descriptor, "p/Optional");
            assert_eq!(rows[0].protocol.as_deref(), Some("p/Unavailable"));
            assert!(asm.contains(&format!("call boom_batch_missing_class_1_20_{opcode}")));
            assert!(asm.contains(&format!("je boom_m781_body_L{target}")));
            assert!(!asm.contains("boom_m781_body_L2:") && !asm.contains("boom_m781_body_L3:"));
            assert!(!asm.contains("call boom_object_new"));
        }
    }
    #[test]
    fn original_replay_preserves_null_when_the_cast_target_has_an_unavailable_parent() {
        for opcode in [0xc0, 0xc1] {
            let code = [0x01, opcode, 0, 20, 0x57, 0x03, 0xac, 0x57, 0x04, 0xac];
            let (source, unit, catalog, universe, layouts) = fixture_bytes(
                deferred_fixture_with_handlers("(I)I", &code, None, &[[0, 4, 7, 18]]),
                true,
            );
            let env = Environment::new(&catalog, &universe, &layouts, 1, 0).with_hierarchy_replay();
            let prepared = numeric::prepare_symbolic_method(&source, 0, &unit, &env).unwrap();
            let (asm, _) =
                numeric::emit_prepared_linked_function(&source, 0, 782, &env, &prepared).unwrap();
            assert!(asm.contains("je boom_m782_body_P1_unresolved_null"));
            assert!(asm.contains("boom_m782_body_L4:"));
            assert!(asm.contains(&format!("call boom_batch_missing_class_1_20_{opcode}")));
            assert_eq!(env.deferred_types.borrow()[0].descriptor, "Lp/Optional;");
        }
    }
    #[test]
    fn deferred_class_literal_allocation_and_array_resolve_at_their_original_pc() {
        for (code, pc, opcode) in [
            (&[0x12, 9, 0x57, 0x03, 0xac][..], 0, 0x12),
            (&[0xbb, 0, 9, 0x57, 0x03, 0xac][..], 0, 0xbb),
            (&[0x02, 0xbd, 0, 9, 0x57, 0x03, 0xac][..], 1, 0xbd),
        ] {
            let (source, unit, catalog, universe, layouts) = fixture(24, code);
            let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
            let prepared = numeric::prepare_symbolic_method(&source, 0, &unit, &env).unwrap();
            let (asm, _) =
                numeric::emit_prepared_linked_function(&source, 0, 777, &env, &prepared).unwrap();
            assert!(asm.contains(&format!("call boom_batch_missing_class_1_9_{opcode}")));
            assert!(asm.contains(&format!("mov DWORD PTR [rcx+4],{pc}")));
            assert!(!asm.contains("call boom_array_new_typed"));
        }
    }
    #[test]
    fn deferred_checkcast_and_instanceof_preserve_null_success_paths() {
        // JVMS 6.5: a null operand succeeds before resolving the target.
        for (code, opcode, last_pc) in [
            (&[0x01, 0xc0, 0, 9, 0x57, 0x03, 0xac][..], 0xc0, 6),
            (&[0x01, 0xc1, 0, 9, 0xac][..], 0xc1, 4),
        ] {
            let (source, unit, catalog, universe, layouts) = fixture(24, code);
            let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
            let prepared = numeric::prepare_symbolic_method(&source, 0, &unit, &env).unwrap();
            let (asm, _) =
                numeric::emit_prepared_linked_function(&source, 0, 778, &env, &prepared).unwrap();
            assert!(
                asm.find("je boom_m778_body_P1_unresolved_null").unwrap()
                    < asm
                        .find(&format!("call boom_batch_missing_class_1_9_{opcode}"))
                        .unwrap()
            );
            assert!(asm.contains("boom_m778_body_P1_unresolved_null:"));
            assert!(asm.contains(&format!("boom_m778_body_L{last_pc}:")));
        }
    }
    #[test]
    fn missing_owner_does_not_hide_invalid_cp_or_special_invocation() {
        // Methodref is invalid for invokeinterface; unresolved invokespecial
        // cannot bypass its declaring-class/uninitialized-receiver proof.
        use super::super::symbolic;
        let bytes = symbolic::fixture(&[(5, 6, &[0x01, 0x1a, 0xb9, 0, 12, 2, 0, 0xac])]);
        let source = ClassFile::parse(&bytes).unwrap();
        assert!(
            symbolic::Decoder::new(&source)
                .method(&source.methods[0])
                .is_err()
        );
        let (source, unit, catalog, universe, layouts) =
            fixture(6, &[0x01, 0x1a, 0xb7, 0, 12, 0xac]);
        let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
        assert!(numeric::prepare_symbolic_method(&source, 0, &unit, &env).is_err());
        let mut bytes = deferred_fixture("(I)V", &[0x01, 0x1a, 0xb7, 0, 12, 0xb1], None, false);
        let needle = b"\x01\x00\x04call";
        let offset = bytes
            .windows(needle.len())
            .position(|part| part == needle)
            .unwrap();
        bytes.splice(
            offset..offset + needle.len(),
            b"\x01\x00\x06<init>".iter().copied(),
        );
        let (source, unit, catalog, universe, layouts) = fixture_bytes(bytes, false);
        let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
        assert!(numeric::prepare_symbolic_method(&source, 0, &unit, &env).is_err());
    }
    #[test]
    fn primitive_aaload_is_rejected_and_float_remainder_uses_assembly_kernel() {
        let (source, unit, catalog, universe, layouts) =
            fixture(24, &[0x04, 0xbc, 0x0a, 0x03, 0x32, 0xac]);
        let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
        assert!(numeric::prepare_symbolic_method(&source, 0, &unit, &env).is_err());
        let (source, unit, catalog, universe, layouts) =
            fixture(24, &[0x0d, 0x0c, 0x72, 0x8b, 0xac]);
        let env = Environment::new(&catalog, &universe, &layouts, 1, 0);
        let prepared = numeric::prepare_symbolic_method(&source, 0, &unit, &env).unwrap();
        let (assembly, _) =
            numeric::emit_prepared_linked_function(&source, 0, 0, &env, &prepared).unwrap();
        assert!(assembly.contains("call boom_frem32"));
    }
}
