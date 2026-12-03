//! Finite original-JAR Source projection through the production IR backend.
//! No assembler, linker, VM, native helper or Java code is executed here.
use super::{
    batch_catalog::{Catalog, Header},
    batch_compile::{Symbols, context32_initialization_calls},
    batch_types::{Environment, Universe},
    classfile::ClassFile,
    numeric, symbolic,
    translation_ir::{self, Store},
    translation_plan::Artifact,
};
use crate::files;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub ir_root: PathBuf,
    pub input_fingerprint: String,
    pub class_ids: Vec<usize>,
    /// Immutable original JARs, keyed by their original IR source_id.
    pub archives: BTreeMap<String, PathBuf>,
    pub output: PathBuf,
}
fn artifact(path: &Path) -> Result<Artifact> {
    Ok(Artifact {
        path: path.display().to_string(),
        digest: files::digest(path)?,
    })
}
fn write(path: &Path, bytes: &[u8]) -> Result<Artifact> {
    ensure!(!path.exists(), "Fresh immutable Source output required");
    files::write_atomic(path, bytes)?;
    artifact(path)
}
#[derive(Serialize)]
pub struct ResultSource {
    pub schema: &'static str,
    pub verified: bool,
    pub source_only: bool,
    pub ir_identity: String,
    pub class_sources: Vec<serde_json::Value>,
    pub methods: Vec<serde_json::Value>,
    pub inputs: BTreeMap<String, Artifact>,
    pub inputs_before_after_equal: bool,
    pub all_selected_java_code_emitted: bool,
    pub unresolved_contracts_are_implemented: bool,
    pub method_code_is_machine_admitted: bool,
    pub new_java_ids: usize,
    pub loaded_state_seeded: bool,
    pub ml_link_native_jvm_gpu_executed: bool,
    pub full_game_ready: bool,
}

pub fn prepare(request_path: &Path) -> Result<Artifact> {
    let request_path = files::absolute(request_path)?;
    let request: Request = serde_json::from_slice(&fs::read(&request_path)?)?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = files::absolute(request.output.parent().context("Source output parent")?)?.join(
        request
            .output
            .file_name()
            .context("Fresh Source output directory name")?,
    );
    ensure!(
        output.starts_with(root.join(".boom")) && !output.exists(),
        "Fresh ignored Source directory required"
    );
    let wanted: BTreeSet<_> = request.class_ids.iter().copied().collect();
    ensure!(
        !wanted.is_empty() && wanted.len() == request.class_ids.len() && wanted.len() <= 256,
        "Finite unique original Class selection required"
    );
    let store = Store::open(&request.ir_root, &request.input_fingerprint)?;
    ensure!(
        wanted.iter().all(|cid| *cid < store.classes),
        "Selected Class outside original IR namespace"
    );
    let mut inputs = BTreeMap::new();
    inputs.insert("request".into(), artifact(&request_path)?);
    inputs.insert(
        "IR_summary".into(),
        artifact(&store.root.join("summary.json"))?,
    );
    inputs.insert(
        "IR_index".into(),
        artifact(&store.root.join("shards.jsonl"))?,
    );
    for relative in [
        "src/compiler/deferred_source.rs",
        "src/compiler/batch_types.rs",
        "src/compiler/numeric.rs",
        "src/compiler/batch_compile.rs",
        "src/compiler/batch_catalog.rs",
        "src/compiler/symbolic.rs",
        "src/compiler/translation_ir.rs",
        "src/compiler/mod.rs",
        "src/compiler/managed.rs",
        "src/bin/boom-deferred-source.rs",
    ] {
        inputs.insert(relative.into(), artifact(&root.join(relative))?);
    }
    inputs.insert(
        "Source_tool_binary".into(),
        artifact(&std::env::current_exe()?)?,
    );
    // Decode only nominal headers, once. Source methods/bodies are loaded below
    // only for the requested classes; no old ASM or machine object is scanned.
    let mut headers = Vec::with_capacity(store.classes);
    for shard in &store.shards {
        let path = store.root.join("shards").join(
            Path::new(&shard.zip.path)
                .file_name()
                .context("IR ZIP filename")?,
        );
        inputs.insert(format!("IR_headers/{}", shard.id), artifact(&path)?);
        headers.extend(store.read_shard::<Header>(shard.id)?);
    }
    let catalog = Catalog::new(headers)?;
    let universe = Universe::new(&catalog)?;
    let layouts = catalog.layouts();
    let symbols = Symbols::new()?;
    fs::create_dir_all(&output)?;
    let mut class_sources = vec![];
    let mut methods = vec![];
    for cid in wanted {
        let shard = store
            .shards
            .iter()
            .find(|shard| shard.entries.iter().any(|entry| entry.class_id == cid))
            .context("Selected original IR entry")?;
        let entry = shard
            .entries
            .iter()
            .find(|entry| entry.class_id == cid)
            .unwrap();
        let shard_path = store
            .root
            .join("shards")
            .join(Path::new(&shard.zip.path).file_name().unwrap());
        let mut zip = zip::ZipArchive::new(File::open(shard_path)?)?;
        let mut bytes = vec![];
        zip.by_name(&entry.path)?.read_to_end(&mut bytes)?;
        ensure!(
            files::digest_bytes(&bytes) == entry.digest,
            "Selected complete IR Class changed"
        );
        let class: translation_ir::Class = serde_json::from_slice(&bytes)?;
        ensure!(
            class.class_id == cid && class.origin == catalog.nodes[cid].origin,
            "Selected source identity"
        );
        ensure!(
            !class.origin.source_id.starts_with("jdk:"),
            "This finite tool currently accepts original JAR entries"
        );
        let jar = files::absolute(
            request
                .archives
                .get(&class.origin.source_id)
                .context("Original source JAR not supplied")?,
        )?;
        let pin = artifact(&jar)?;
        let key = format!("original_JAR/{}", class.origin.source_id);
        ensure!(
            inputs
                .get(&key)
                .is_none_or(|old| old.path == pin.path && old.digest == pin.digest),
            "Conflicting original JAR alias"
        );
        inputs.insert(key, pin);
        let mut archive = zip::ZipArchive::new(File::open(jar)?)?;
        let mut raw = vec![];
        archive
            .by_name(&class.origin.jar_entry)?
            .read_to_end(&mut raw)?;
        ensure!(
            files::digest_bytes(&raw).sha256 == class.origin.sha256,
            "Entire original Class bytes"
        );
        let source = ClassFile::parse(&raw)?;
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
            "Complete original Class/IR field/method inventory"
        );
        for (index, constant) in &class.constants {
            ensure!(
                symbolic::constant(&source, *index)? == *constant,
                "Original CP identity"
            );
        }
        let raw_ref = write(&output.join(format!("{cid}.class")), &raw)?;
        class_sources.push(
            serde_json::json!({"class_id":cid,"origin":class.origin,"raw_Class":raw_ref,
            "original_IR": {"zip":shard.zip,"entry":entry}, "methods":class.methods.len()}),
        );
        for (index, method) in class.methods.iter().enumerate() {
            let env = Environment::new(&catalog, &universe, &layouts, cid, index);
            let code = source.methods[index].code.as_ref();
            let mut row = serde_json::json!({"class_id":cid,"method_id":method.id,"name":method.name,
                "descriptor":method.descriptor,"access":method.access,"original_Class_SHA256":class.origin.sha256,
                "original_Code_SHA256":method.code_sha256,"original_Code":code.map(|code| &code.bytes),
                "original_handlers":code.map(|code| code.handlers.iter().map(|h| serde_json::json!({
                    "start_pc":h.start_pc,"end_pc":h.end_pc,"handler_pc":h.handler_pc,"catch_type":h.catch_type})).collect::<Vec<_>>()),
                "assembly_emitted":false,"diagnostic":null});
            if code.is_some() {
                let emitted = (|| -> Result<_> {
                    let prepared = numeric::prepare_symbolic_method(&source, index, &class, &env)?;
                    let (body, _) = numeric::emit_prepared_linked_function(
                        &source, index, method.id, &env, &prepared,
                    )?;
                    let body = context32_initialization_calls(&body);
                    let (assembly, _, _) = symbols.module(&body);
                    let assembly_ref = write(
                        &output.join(format!("method-{}.asm", method.id)),
                        assembly.as_bytes(),
                    )?;
                    Ok((assembly_ref, prepared.reference_maps()))
                })();
                match emitted {
                    Ok((assembly, maps)) => {
                        row["assembly_emitted"] = true.into();
                        row["assembly"] = serde_json::to_value(assembly)?;
                        row["reference_maps"] = serde_json::to_value(maps)?;
                    }
                    Err(error) => row["diagnostic"] = format!("{error:#}").into(),
                }
            }
            row["bindings"] = serde_json::to_value(env.bindings.into_inner())?;
            row["deferred_types"] = serde_json::to_value(env.deferred_types.into_inner())?;
            methods.push(row);
        }
    }
    ensure!(inputs.values().all(|pin| files::digest(Path::new(&pin.path)).is_ok_and(|digest| digest == pin.digest)),
        "Original Source inputs changed during projection");
    let result = ResultSource {
        schema: "finite_original_deferred_linkage_Source_v1",
        verified: true,
        source_only: true,
        ir_identity: store.identity,
        class_sources,
        all_selected_java_code_emitted: methods
            .iter()
            .all(|row| row["original_Code_SHA256"].is_null() || row["assembly_emitted"] == true),
        methods,
        inputs,
        inputs_before_after_equal: true,
        unresolved_contracts_are_implemented: false,
        method_code_is_machine_admitted: false,
        new_java_ids: 0,
        loaded_state_seeded: false,
        ml_link_native_jvm_gpu_executed: false,
        full_game_ready: false,
    };
    write(
        &output.join("verification.json"),
        &serde_json::to_vec_pretty(&result)?,
    )
}
