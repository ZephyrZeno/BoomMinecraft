//! Offline intake and identity reservations for source-bound captured Classfiles.
//!
//! This module reads locked bytes and reuses the original Classfile/symbolic
//! frontend. It does not authorize a runtime definition or emit executable code.
//! Logical verifier indices and stable runtime TypeIDs deliberately stay separate.
use crate::{
    compiler::{classfile::ClassFile, symbolic},
    files,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest as ShaDigest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
};

const MAX_ARTIFACT: u64 = 32 * 1024 * 1024;
const MAX_PARENT_SEAL: u64 = 512 * 1024 * 1024;
const MAX_CLASS: usize = 16 * 1024 * 1024;

fn bounded_read(path: &Path) -> Result<Vec<u8>> {
    ensure!(
        fs::metadata(path)?.len() <= MAX_ARTIFACT,
        "Derived source artifact exceeds limit"
    );
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_ARTIFACT + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_ARTIFACT,
        "Derived source artifact grew beyond limit"
    );
    Ok(bytes)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Digest {
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub path: PathBuf,
    pub digest: Digest,
}
impl Artifact {
    pub fn lock(path: &Path) -> Result<Self> {
        let path = files::absolute(path)?;
        let digest = files::digest_bytes(&bounded_read(&path)?);
        Ok(Self {
            path,
            digest: Digest {
                size: digest.size,
                sha256: digest.sha256,
            },
        })
    }
    pub fn read_verified(&self) -> Result<Vec<u8>> {
        files::validate_hash(&self.digest.sha256, 64)?;
        ensure!(
            self.digest.size <= MAX_ARTIFACT && fs::metadata(&self.path)?.len() == self.digest.size,
            "Derived source artifact size changed"
        );
        let bytes = bounded_read(&self.path)?;
        let digest = files::digest_bytes(&bytes);
        ensure!(
            digest.size == self.digest.size && digest.sha256 == self.digest.sha256,
            "Derived source artifact digest changed: {}",
            self.path.display()
        );
        Ok(bytes)
    }
}

/// The caller supplies the already verified parent seal, without relabelling it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParentScope {
    pub source_epoch: String,
    pub namespace: String,
    pub source_seal: Artifact,
}

impl ParentScope {
    /// Parent receipts are hashed as opaque bytes, never parsed as Class inputs.
    pub fn verify_source_seal(&self) -> Result<()> {
        let seal = &self.source_seal;
        files::validate_hash(&seal.digest.sha256, 64)?;
        ensure!(
            seal.digest.size <= MAX_PARENT_SEAL,
            "Derived parent seal exceeds limit"
        );
        let file = fs::File::open(&seal.path)?;
        ensure!(
            file.metadata()?.len() == seal.digest.size,
            "Derived parent seal size changed"
        );
        let mut reader = file.take(seal.digest.size + 1);
        let mut hash = Sha256::new();
        let mut buffer = [0_u8; 65536];
        let mut size = 0_u64;
        loop {
            let count = reader.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            size += count as u64;
            hash.update(&buffer[..count]);
        }
        ensure!(
            size == seal.digest.size && reader.get_ref().metadata()?.len() == size,
            "Derived parent seal size changed while hashing"
        );
        ensure!(
            format!("{:x}", hash.finalize()) == seal.digest.sha256,
            "Derived parent seal digest changed: {}",
            seal.path.display()
        );
        Ok(())
    }
}

/// A separately locked source statement, joined to actual capture and raw Code.
/// Loader/module authorization is still a required input to the later emitter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub schema: u32,
    pub parent_epoch: String,
    pub namespace: String,
    pub parent_seal_sha256: String,
    pub class_file_sha256: String,
    pub capture_sha256: String,
    pub loader: String,
    pub loader_generation: u64,
    pub module: String,
    pub lookup_host_name: String,
    pub lookup_host: Artifact,
    pub generator_name: String,
    pub generator: Artifact,
    pub generator_method: String,
    pub generator_descriptor: String,
    pub generator_code_sha256: String,
    pub transform_chain_sha256: String,
    pub hidden: bool,
    pub definition_flags: u32,
    pub class_data_present: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedInput {
    pub class_file: Artifact,
    pub capture: Artifact,
    pub provenance: Artifact,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Field {
    pub ordinal: u32,
    pub name: String,
    pub descriptor: String,
    pub access: u16,
    pub constant_value: Option<u16>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Method {
    pub ordinal: u32,
    pub name: String,
    pub descriptor: String,
    pub access: u16,
    pub code_sha256: Option<String>,
    pub body: Option<symbolic::Body>,
    pub diagnostic: Option<String>,
    pub runtime_visible_annotations: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Constant {
    pub index: u16,
    pub tag: u8,
    pub used_symbol: Option<symbolic::Constant>,
    pub source_bootstrap: Option<crate::compiler::classfile::DynamicSite>,
    pub required_binding: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefinitionName {
    pub raw_class_name: String,
    pub requested_binary_name: String,
    pub source_proof: Artifact,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Template {
    pub schema: u32,
    pub key: String,
    pub parent: ParentScope,
    pub input: CapturedInput,
    pub provenance: Provenance,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition_name: Option<DefinitionName>,
    pub major: u16,
    pub access: u16,
    pub superclass: String,
    pub interfaces: Vec<String>,
    pub raw_nest_host: Option<String>,
    pub raw_nest_members: Option<Vec<String>>,
    pub fields: Vec<Field>,
    pub methods: Vec<Method>,
    pub constants: Vec<Constant>,
    pub opcode_counts: BTreeMap<u8, u64>,
    pub symbolic_decode_complete: bool,
    pub remaining: Vec<String>,
    pub bytecode_type_verified: bool,
    pub assembly_emitted: bool,
    pub runtime_admission_complete: bool,
}

fn contains_class_ref(value: &serde_json::Value, expected: &Artifact) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            let matched = map
                .get("path")
                .and_then(|p| p.as_str())
                .is_some_and(|p| Path::new(p) == expected.path)
                && map.get("digest").is_some_and(|d| {
                    d.get("size").and_then(|n| n.as_u64()) == Some(expected.digest.size)
                        && d.get("sha256").and_then(|s| s.as_str())
                            == Some(expected.digest.sha256.as_str())
                });
            matched || map.values().any(|v| contains_class_ref(v, expected))
        }
        serde_json::Value::Array(values) => values.iter().any(|v| contains_class_ref(v, expected)),
        _ => false,
    }
}
fn package(name: &str) -> &str {
    name.rsplit_once('/').map_or("", |(p, _)| p)
}

/// Intake only: SHA/source joins and original symbolic decoding, never Java execution.
pub fn analyze_captured(input: &CapturedInput, parent: &ParentScope) -> Result<Template> {
    analyze_captured_source(input, parent, None, false)
}

/// DefineClass0 may supply a source-bound binary name distinct from the raw
/// Classfile name. Keep the bytes and both names; this is not runtime authority.
pub fn analyze_captured_named(
    input: &CapturedInput,
    parent: &ParentScope,
    definition_name_source: &Artifact,
) -> Result<Template> {
    analyze_captured_source(input, parent, Some(definition_name_source), false)
}

/// Intake for a normal named Class generated by original Java Code. A separate
/// locked contract binds its actual native request, name, loader and module.
/// This preserves every declaration and Code body; it grants no VM admission.
pub fn analyze_named_generated(
    input: &CapturedInput,
    parent: &ParentScope,
    definition_source: &Artifact,
) -> Result<Template> {
    analyze_captured_source(input, parent, Some(definition_source), true)
}

/// ClassSpecializer uses Lookup.defineClass (defineClass0, STRONG_LOADER_LINK).
/// This observation is after the unsupported-definition store. It carries
/// neither a clean Context nor permission to publish the Class at runtime.
fn lookup_species(
    capture: &serde_json::Value,
    proof: &serde_json::Value,
    input: &CapturedInput,
    parent: &ParentScope,
    provenance: &Provenance,
    class: &ClassFile,
) -> Result<()> {
    const HOST: &str = "java/lang/invoke/BoundMethodHandle";
    let suffix = class
        .name
        .strip_prefix("java/lang/invoke/BoundMethodHandle$Species_")
        .context("Expected a BoundMethodHandle Species name")?;
    ensure!(
        !suffix.is_empty()
            && suffix.bytes().all(|c| b"LIJFD".contains(&c))
            && class.major == 65
            && class.access & 0x610 == 0x10
            && class.super_name == HOST
            && class.interface_names.is_empty()
            && provenance.lookup_host_name == HOST
            && provenance.generator_name == "java/lang/invoke/ClassSpecializer$Factory"
            && provenance.generator_method == "generateConcreteSpeciesCodeFile"
            && provenance.generator_descriptor
                == "(Ljava/lang/String;Ljava/lang/invoke/ClassSpecializer$SpeciesData;)[B"
            && provenance.loader == "bootstrap"
            && provenance.loader_generation == 0
            && provenance.module == "java.base"
            && !provenance.hidden
            && provenance.definition_flags == 4
            && !provenance.class_data_present,
        "Named Species must preserve its bootstrap host, generator and definition flags"
    );
    let argv = capture["argv"]
        .as_array()
        .context("Missing original defineClass0 arguments")?;
    ensure!(
        argv.len() == 10
            && argv.iter().all(|v| v.is_u64())
            && argv[0] == 0
            && argv[0] == capture["loader_argument"]["oop"]
            && argv[1] != 0
            && argv[1] == capture["lookup_class"]["oop"]
            && argv[2] != 0
            && argv[2] == capture["name"]["oop"]
            && argv[3] != 0
            && argv[3] == capture["source_byte_array"]["oop"]
            && argv[4] == 0
            && argv[4] == capture["offset"]
            && argv[5] == input.class_file.digest.size
            && argv[5] == capture["length"]
            && argv[5] == capture["source_byte_array"]["payload"]
            && argv[6] == 0
            && argv[6] == capture["protection_domain"]["oop"]
            && argv[7] == 0
            && argv[7] == capture["initialize"]
            && argv[8] == 4
            && argv[8] == capture["definition_flags"]
            && argv[9] == 0
            && capture["class_data"] == serde_json::json!({"oop":0}),
        "Original bootstrap defineClass0 argument vector differs"
    );
    ensure!(
        capture["verified"] == true
            && capture["complete_original_arguments_observed"] == true
            && capture["classfile"] == serde_json::to_value(&input.class_file)?
            && capture["parent_build"] == serde_json::to_value(&parent.source_seal)?
            && capture["name"]["text"] == class.name
            && capture["lookup_class"]["loader_index"] == 0
            && capture["lookup_class"]["module_index"] == 0
            && capture["lookup_class"]["represented_type_id"].is_u64()
            && capture["lookup_class"]["represented_type_id"] == proof["lookup_type_id"]
            && capture["captured_after_only_Context_kind_store"] == true
            && capture["captured_Context_kind"] == 20
            && capture["clean_Context_not_claimed"] == true
            && capture["request_uses_entry_Context"] == true
            && capture["guest_code_Context_and_data_written"] == false
            && proof["verified"] == true
            && proof["schema"] == "captured_lookup_species_v1"
            && proof["source_epoch"] == parent.source_epoch
            && proof["namespace"] == parent.namespace
            && proof["parent_seal_sha256"] == parent.source_seal.digest.sha256
            && proof["class_file_sha256"] == input.class_file.digest.sha256
            && proof["capture_sha256"] == input.capture.digest.sha256
            && proof["lookup_host_sha256"] == provenance.lookup_host.digest.sha256
            && proof["generator_code_sha256"] == provenance.generator_code_sha256
            && proof["loader"] == provenance.loader
            && proof["module"] == provenance.module
            && proof["raw_class_name"] == class.name
            && proof["hidden"] == false
            && proof["definition_flags"] == 4
            && proof["runtime_admission_complete"] == false,
        "Named Species request does not bind the exact Class, host, parent and observation"
    );
    Ok(())
}

fn analyze_captured_source(
    input: &CapturedInput,
    parent: &ParentScope,
    definition_name_source: Option<&Artifact>,
    named_generated: bool,
) -> Result<Template> {
    ensure!(
        !parent.source_epoch.is_empty() && !parent.namespace.is_empty(),
        "Missing parent namespace"
    );
    parent.verify_source_seal()?;
    let bytes = input.class_file.read_verified()?;
    ensure!(bytes.len() <= MAX_CLASS, "Captured Classfile exceeds limit");
    let capture: serde_json::Value = serde_json::from_slice(&input.capture.read_verified()?)?;
    ensure!(
        contains_class_ref(&capture, &input.class_file),
        "Capture does not bind exact Classfile"
    );
    let provenance: Provenance = serde_json::from_slice(&input.provenance.read_verified()?)?;
    ensure!(
        provenance.schema == 1
            && provenance.parent_epoch == parent.source_epoch
            && provenance.namespace == parent.namespace
            && provenance.parent_seal_sha256 == parent.source_seal.digest.sha256,
        "Derived provenance belongs to another parent"
    );
    ensure!(
        provenance.class_file_sha256 == input.class_file.digest.sha256
            && provenance.capture_sha256 == input.capture.digest.sha256,
        "Derived provenance capture/Classfile mismatch"
    );
    ensure!(
        !provenance.loader.is_empty()
            && !provenance.module.is_empty()
            && provenance.hidden != named_generated,
        "Explicit matching hidden/named loader/module source contract required"
    );
    files::validate_hash(&provenance.transform_chain_sha256, 64)?;
    let host_bytes = provenance.lookup_host.read_verified()?;
    let host = ClassFile::parse(&host_bytes)?;
    ensure!(
        host.name == provenance.lookup_host_name,
        "Lookup host Class identity mismatch"
    );
    let generator_bytes = provenance.generator.read_verified()?;
    let generator = ClassFile::parse(&generator_bytes)?;
    ensure!(
        generator.name == provenance.generator_name,
        "Generator Class identity mismatch"
    );
    let method = generator.method(
        &provenance.generator_method,
        Some(&provenance.generator_descriptor),
    )?;
    let code = method
        .code
        .as_ref()
        .context("Generator source requires original Java Code")?;
    ensure!(
        files::digest_bytes(&code.bytes).sha256 == provenance.generator_code_sha256,
        "Generator Code identity mismatch"
    );
    let class = ClassFile::parse(&bytes)?;
    ensure!(
        class.access & 0x8000 == 0,
        "Derived Classfile cannot be a module declaration"
    );
    let definition_name = if let Some(source) = definition_name_source {
        let proof: serde_json::Value = serde_json::from_slice(&source.read_verified()?)?;
        let is_species = named_generated && provenance.definition_flags == 4;
        let requested = capture[if named_generated && !is_species {
            "class_name"
        } else {
            "name"
        }]["text"]
            .as_str()
            .context("Named definition capture has no actual binary-name argument")?;
        if is_species {
            lookup_species(&capture, &proof, input, parent, &provenance, &class)?;
        } else if named_generated {
            ensure!(
                capture["verified"] == true
                    && capture["Context_kind"] == 0
                    && capture["pending_clear"] == true
                    && capture["Context_or_Java_or_code_writes"] == false
                    && capture["bootstrap_loader_key"].as_u64().is_some_and(|key| {
                        key <= 2
                            && (key == 0) == (provenance.loader == "bootstrap")
                            && capture["ClassLoader_NULL"] == (key == 0)
                    }),
                "Named generated intake needs the exact clean native-loader observation"
            );
            ensure!(
                proof["verified"] == true
                    && proof["schema"] == "captured_named_generated_class_source_v1"
                    && proof["source_epoch"] == parent.source_epoch
                    && proof["namespace"] == parent.namespace
                    && proof["parent_seal_sha256"] == parent.source_seal.digest.sha256
                    && proof["class_file_sha256"] == input.class_file.digest.sha256
                    && proof["capture_sha256"] == input.capture.digest.sha256
                    && proof["lookup_host_sha256"] == provenance.lookup_host.digest.sha256
                    && proof["loader"] == provenance.loader
                    && proof["module"] == provenance.module
                    && proof["raw_class_name"] == class.name
                    && proof["requested_binary_name"] == requested
                    && proof["hidden"] == false
                    && proof["definition_flags"] == 0,
                "Named generated source does not bind actual request/domain/bytes/parent"
            );
            ensure!(
                provenance.definition_flags == 0
                    && !provenance.class_data_present
                    && !class.name.is_empty()
                    && !class.name.contains(['.', '[', ';'])
                    && class.name.split('/').all(|part| !part.is_empty())
                    && requested == class.name.replace('/', "."),
                "Named generated Class must keep its exact native binary name"
            );
        } else {
            ensure!(
                proof["verified"] == true
                    && proof["schema"] == "captured_hidden_definition_name_v1"
                    && proof["source_epoch"] == parent.source_epoch
                    && proof["parent_seal_sha256"] == parent.source_seal.digest.sha256
                    && proof["class_file_sha256"] == input.class_file.digest.sha256
                    && proof["capture_sha256"] == input.capture.digest.sha256
                    && proof["lookup_host_sha256"] == provenance.lookup_host.digest.sha256
                    && proof["definition_flags"] == provenance.definition_flags
                    && proof["raw_class_name"] == class.name
                    && proof["requested_binary_name"] == requested,
                "Definition-name source does not bind actual capture/host/bytes/parent"
            );
            ensure!(
                provenance.definition_flags == 3
                    && !class.name.is_empty()
                    && !class.name.contains(['/', '.', '[', ';'])
                    && requested == format!("{}$${}", host.name, class.name)
                    && package(requested) == package(&host.name),
                "Named hidden definition is outside the source-bound host-name domain"
            );
        }
        Some(DefinitionName {
            raw_class_name: class.name.clone(),
            requested_binary_name: if is_species {
                requested.replace('/', ".")
            } else {
                requested.into()
            },
            source_proof: source.clone(),
        })
    } else {
        ensure!(
            package(&class.name) == package(&host.name),
            "Hidden Classfile must retain lookup host runtime package"
        );
        None
    };
    let mut decoder = symbolic::Decoder::new(&class);
    let mut methods = Vec::new();
    let mut opcode_counts = BTreeMap::new();
    for (ordinal, method) in class.methods.iter().enumerate() {
        symbolic::MethodType::parse(&method.descriptor)?;
        ensure!(
            method.code.is_none() || method.access & 0x500 == 0,
            "Native/abstract method contains Java Code"
        );
        ensure!(
            method.code.is_some() || method.access & 0x500 != 0,
            "Concrete method has no Java Code"
        );
        let (body, diagnostic) = if method.code.is_some() {
            match decoder.method(method) {
                Ok(body) => (Some(body), None),
                Err(error) => (None, Some(format!("{error:#}"))),
            }
        } else {
            (
                None,
                Some("No Java Code; executable provider not admitted".into()),
            )
        };
        if let Some(body) = &body {
            for instruction in &body.instructions {
                *opcode_counts.entry(instruction.opcode).or_insert(0) += 1;
            }
        }
        methods.push(Method {
            ordinal: ordinal as u32,
            name: method.name.clone(),
            descriptor: method.descriptor.clone(),
            access: method.access,
            code_sha256: method
                .code
                .as_ref()
                .map(|c| files::digest_bytes(&c.bytes).sha256),
            body,
            diagnostic,
            runtime_visible_annotations: method.runtime_visible_annotations.clone(),
        });
    }
    let mut fields = Vec::new();
    for (ordinal, field) in class.field_info.iter().enumerate() {
        symbolic::JavaType::field(&field.descriptor)?;
        fields.push(Field {
            ordinal: ordinal as u32,
            name: field.name.clone(),
            descriptor: field.descriptor.clone(),
            access: field.access,
            constant_value: field.constant_value,
        });
    }
    let count = u16::from_be_bytes(bytes[8..10].try_into()?);
    let mut constants = Vec::new();
    let mut index = 1;
    while index < count {
        let tag = class.constant_tag(index)?;
        let required = match tag {
            7 => Some("source_type"),
            8 => Some("normal_string_literal"),
            9 => Some("normal_field"),
            10 | 11 => Some("ordinary_or_signature_polymorphic_call"),
            15 | 16 => Some("runtime_handle_or_MethodType_constant"),
            17 | 18 => Some("source_bound_bootstrap_lowering"),
            _ => None,
        };
        let source_bootstrap = match tag {
            17 => Some(class.dynamic_constant(index)?),
            18 => Some(class.dynamic_site(index)?),
            _ => None,
        };
        constants.push(Constant {
            index,
            tag,
            used_symbol: decoder.constants.get(&index).cloned(),
            source_bootstrap,
            required_binding: required.map(str::to_owned),
        });
        index += if matches!(tag, 5 | 6) { 2 } else { 1 };
    }
    let mut material = serde_json::json!({"schema":1,"parent_epoch":parent.source_epoch,"namespace":parent.namespace,"parent_seal":parent.source_seal.digest,
        "class":input.class_file.digest,"loader":provenance.loader,"generation":provenance.loader_generation,"module":provenance.module,
        "host":provenance.lookup_host.digest,"generator":provenance.generator.digest,"generator_method":provenance.generator_method,
        "generator_descriptor":provenance.generator_descriptor,"generator_Code":provenance.generator_code_sha256,
        "transforms":provenance.transform_chain_sha256,"definition_flags":provenance.definition_flags,"hidden":provenance.hidden});
    if let Some(name) = &definition_name {
        material
            .as_object_mut()
            .unwrap()
            .insert("definition_name".into(), serde_json::to_value(name)?);
        name.source_proof.read_verified()?;
    }
    let key = files::digest_bytes(&serde_json::to_vec(&material)?).sha256;
    let symbolic_decode_complete = methods
        .iter()
        .all(|m| m.code_sha256.is_none() || m.body.is_some());
    parent.verify_source_seal()?;
    for artifact in [
        &input.class_file,
        &input.capture,
        &input.provenance,
        &provenance.lookup_host,
        &provenance.generator,
    ] {
        artifact.read_verified()?;
    }
    Ok(Template {
        schema: 1,
        key,
        parent: parent.clone(),
        input: input.clone(),
        provenance,
        name: class.name,
        definition_name,
        major: class.major,
        access: class.access,
        superclass: class.super_name,
        interfaces: class.interface_names,
        raw_nest_host: class.nest_host,
        raw_nest_members: class.nest_members,
        fields,
        methods,
        constants,
        opcode_counts,
        symbolic_decode_complete,
        remaining: vec![
            "source-authorized loader/module/effective-nest and VM annotations".into(),
            "Context32 typed verification and stable emission-ID mapping".into(),
            "source-bound CP/condy/native/signature-polymorphic providers".into(),
            "normal member/Frame/layout/static/init/GC metadata".into(),
            "complete COFF/link and ASM definition publication/lifetime".into(),
        ],
        bytecode_type_verified: false,
        assembly_emitted: false,
        runtime_admission_complete: false,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Cursors {
    pub class: u32,
    pub runtime_type: u32,
    pub method: u32,
    pub field: u32,
    pub symbol: u32,
    pub definition: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub key: String,
    pub template: String,
    pub loader: String,
    pub loader_generation: u64,
    pub nonce: u64,
    pub logical_class_id: u32,
    pub runtime_type_id: u32,
    pub methods: Vec<u32>,
    pub fields: Vec<u32>,
    pub symbols: Vec<u32>,
    pub class_data_present: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ledger {
    pub schema: u32,
    pub parent: ParentScope,
    pub next: Cursors,
    pub classes: BTreeMap<String, u32>,
    pub types: BTreeMap<String, u32>,
    pub arrays: BTreeMap<String, u32>,
    pub methods: BTreeMap<String, u32>,
    pub fields: BTreeMap<String, u32>,
    pub symbols: BTreeMap<String, u32>,
    pub definitions: Vec<Definition>,
}
fn unique_below(map: &BTreeMap<String, u32>, next: u32) -> bool {
    let mut ids = BTreeSet::new();
    map.iter()
        .all(|(key, id)| !key.is_empty() && *id < next && ids.insert(*id))
}
impl Ledger {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == 1
                && !self.parent.source_epoch.is_empty()
                && !self.parent.namespace.is_empty(),
            "Invalid derived ledger scope"
        );
        self.parent.verify_source_seal()?;
        ensure!(
            unique_below(&self.classes, self.next.class)
                && unique_below(&self.types, self.next.runtime_type)
                && unique_below(&self.arrays, self.next.runtime_type)
                && unique_below(&self.methods, self.next.method)
                && unique_below(&self.fields, self.next.field)
                && unique_below(&self.symbols, self.next.symbol),
            "Conflicting or out-of-range derived IDs"
        );
        let types: BTreeSet<_> = self.types.values().collect();
        ensure!(
            self.arrays.values().all(|id| !types.contains(id))
                && self.classes.keys().all(|key| self.types.contains_key(key)),
            "Class/array type identity collision or missing class mapping"
        );
        let mut definitions = BTreeSet::new();
        for d in &self.definitions {
            files::validate_hash(&d.template, 64)?;
            ensure!(
                d.nonce < self.next.definition
                    && definitions.insert((&d.loader, d.loader_generation, d.nonce))
                    && self.classes.get(&d.key) == Some(&d.logical_class_id)
                    && self.types.get(&d.key) == Some(&d.runtime_type_id),
                "Invalid or repeated definition identity"
            );
            ensure!(
                d.methods.iter().all(|id| *id < self.next.method)
                    && d.fields.iter().all(|id| *id < self.next.field)
                    && d.symbols.iter().all(|id| *id < self.next.symbol),
                "Definition member IDs escape ledger"
            );
            ensure!(
                d.symbols.len() == 1 + d.methods.len() + d.fields.len()
                    && self.symbols.get(&d.key) == d.symbols.first(),
                "Definition symbol membership mismatch"
            );
            for (ordinal, id) in d.methods.iter().enumerate() {
                let key = format!("{}:method:{ordinal}", d.key);
                ensure!(
                    self.methods.get(&key) == Some(id)
                        && self.symbols.get(&key) == d.symbols.get(ordinal + 1),
                    "Definition method identity mismatch"
                );
            }
            for (ordinal, id) in d.fields.iter().enumerate() {
                let key = format!("{}:field:{ordinal}", d.key);
                ensure!(
                    self.fields.get(&key) == Some(id)
                        && self.symbols.get(&key) == d.symbols.get(1 + d.methods.len() + ordinal),
                    "Definition field identity mismatch"
                );
            }
        }
        Ok(())
    }
    /// Existing mappings are explicit. Do not infer an array base from class count.
    pub fn type_mappings(&self) -> Vec<(u32, u32)> {
        self.classes
            .iter()
            .filter_map(|(key, id)| self.types.get(key).map(|ty| (*id, *ty)))
            .collect()
    }
}
fn reserve(map: &mut BTreeMap<String, u32>, cursor: &mut u32, key: String) -> Result<u32> {
    ensure!(
        !map.contains_key(&key),
        "Derived identity key already exists"
    );
    let id = *cursor;
    *cursor = cursor
        .checked_add(1)
        .context("Derived ID space exhausted")?;
    map.insert(key, id);
    Ok(id)
}
/// Reservation and emission must replay the same intake domain and proof.
pub(crate) fn replay_template(template: &Template) -> Result<Template> {
    let input = &template.input;
    let parent = &template.parent;
    match (&template.definition_name, template.provenance.hidden) {
        (Some(name), false) => analyze_named_generated(input, parent, &name.source_proof),
        (Some(name), true) => analyze_captured_named(input, parent, &name.source_proof),
        (None, _) => analyze_captured(input, parent),
    }
}

/// Pure append transaction. Failed validation never mutates the supplied ledger.
pub fn reserve_definition(ledger: &Ledger, template: &Template) -> Result<(Ledger, Definition)> {
    ledger.validate()?;
    ensure!(
        template.schema == 1
            && template.parent == ledger.parent
            && template.symbolic_decode_complete,
        "Template/ledger parent or symbolic decode mismatch"
    );
    let actual = replay_template(template)?;
    ensure!(
        serde_json::to_value(&actual)? == serde_json::to_value(template)?,
        "Derived template changed after intake"
    );
    let mut next = ledger.clone();
    if !template.provenance.hidden {
        ensure!(
            !ledger
                .definitions
                .iter()
                .any(|d| d.loader == template.provenance.loader
                    && d.loader_generation == template.provenance.loader_generation
                    && d.key
                        == format!(
                            "definition:{}:{}:{}:{}",
                            d.loader, d.loader_generation, d.nonce, template.name
                        )),
            "Duplicate named definition in this loader generation"
        );
    }
    let nonce = next.next.definition;
    next.next.definition = nonce
        .checked_add(1)
        .context("Definition identity space exhausted")?;
    let key = format!(
        "definition:{}:{}:{}:{}",
        template.provenance.loader, template.provenance.loader_generation, nonce, template.name
    );
    let class = reserve(&mut next.classes, &mut next.next.class, key.clone())?;
    let runtime_type = reserve(&mut next.types, &mut next.next.runtime_type, key.clone())?;
    let mut methods = Vec::new();
    let mut fields = Vec::new();
    let mut symbols = Vec::new();
    symbols.push(reserve(
        &mut next.symbols,
        &mut next.next.symbol,
        key.clone(),
    )?);
    for method in &template.methods {
        let member = format!("{key}:method:{}", method.ordinal);
        methods.push(reserve(
            &mut next.methods,
            &mut next.next.method,
            member.clone(),
        )?);
        symbols.push(reserve(&mut next.symbols, &mut next.next.symbol, member)?);
    }
    for field in &template.fields {
        let member = format!("{key}:field:{}", field.ordinal);
        fields.push(reserve(
            &mut next.fields,
            &mut next.next.field,
            member.clone(),
        )?);
        symbols.push(reserve(&mut next.symbols, &mut next.next.symbol, member)?);
    }
    let definition = Definition {
        key,
        template: template.key.clone(),
        loader: template.provenance.loader.clone(),
        loader_generation: template.provenance.loader_generation,
        nonce,
        logical_class_id: class,
        runtime_type_id: runtime_type,
        methods,
        fields,
        symbols,
        class_data_present: template.provenance.class_data_present,
    };
    next.definitions.push(definition.clone());
    next.validate()?;
    ensure!(next.arrays == ledger.arrays, "Existing array IDs changed");
    Ok((next, definition))
}

#[cfg(test)]
#[path = "derived_source_tests.rs"]
mod tests;
