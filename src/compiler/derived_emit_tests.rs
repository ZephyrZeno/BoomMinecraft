use super::*;
use crate::derived_source::{CapturedInput, ParentScope, Provenance};
use std::{fs, path::Path};

fn u2(out: &mut Vec<u8>, n: u16) {
    out.extend(n.to_be_bytes());
}
fn u4(out: &mut Vec<u8>, n: u32) {
    out.extend(n.to_be_bytes());
}
struct Cp(Vec<Vec<u8>>);
impl Cp {
    fn utf(&mut self, text: &str) -> u16 {
        let mut v = vec![1];
        u2(&mut v, text.len() as u16);
        v.extend(text.as_bytes());
        self.0.push(v);
        self.0.len() as u16
    }
    fn words(&mut self, tag: u8, words: &[u16]) -> u16 {
        let mut v = vec![tag];
        for &n in words {
            u2(&mut v, n);
        }
        self.0.push(v);
        self.0.len() as u16
    }
}
fn class(
    name: &str,
    parent: &str,
    method: &str,
    descriptor: &str,
    code: &[u8],
    store: bool,
) -> Vec<u8> {
    let mut cp = Cp(vec![]);
    let n = cp.utf(name);
    let this = cp.words(7, &[n]);
    let parent = if parent.is_empty() {
        0
    } else {
        let n = cp.utf(parent);
        cp.words(7, &[n])
    };
    let run = cp.utf(method);
    let desc = cp.utf(descriptor);
    let attr = cp.utf("Code");
    let field = cp.utf("value");
    let field_ty = cp.utf("Ljava/lang/Object;");
    let nt = cp.words(12, &[field, field_ty]);
    let field_ref = cp.words(9, &[this, nt]);
    let code = if store {
        vec![1, 0xb3, (field_ref >> 8) as u8, field_ref as u8, 0xb1]
    } else {
        code.to_vec()
    };
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
    for n in [0, 65, cp.0.len() as u16 + 1] {
        u2(&mut bytes, n);
    }
    for entry in cp.0 {
        bytes.extend(entry);
    }
    for n in [
        0x21, this, parent, 0, 1, 0x18, field, field_ty, 0, 1, 9, run, desc, 1, attr,
    ] {
        u2(&mut bytes, n);
    }
    u4(&mut bytes, 12 + code.len() as u32);
    u2(&mut bytes, 1);
    u2(&mut bytes, 1);
    u4(&mut bytes, code.len() as u32);
    bytes.extend(code);
    for n in [0, 0, 0] {
        u2(&mut bytes, n);
    }
    bytes
}
fn write(dir: &Path, name: &str, bytes: &[u8]) -> Artifact {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    Artifact::lock(&path).unwrap()
}
struct Fixture {
    dir: tempfile::TempDir,
    template: Template,
    definition: Definition,
    plan: LinkPlan,
}
fn fixture(descriptor: &str, code: &[u8], store: Option<&str>) -> Fixture {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".boom/derived-emitter-tests");
    fs::create_dir_all(&root).unwrap();
    let dir = tempfile::tempdir_in(root).unwrap();
    let path = dir.path();
    let host = write(
        path,
        "Host.class",
        &class(
            "p/Host",
            "java/lang/Object",
            "run",
            "()I",
            &[3, 0xac],
            false,
        ),
    );
    let generator = write(
        path,
        "Generator.class",
        &class(
            "p/Generator",
            "java/lang/Object",
            "run",
            "()I",
            &[3, 0xac],
            false,
        ),
    );
    let original = write(
        path,
        "Object.class",
        &class("java/lang/Object", "", "run", "()I", &[3, 0xac], false),
    );
    let raw = class(
        "p/Generated",
        "java/lang/Object",
        store.unwrap_or("identity"),
        descriptor,
        code,
        store.is_some(),
    );
    let class_file = write(path, "Captured.class", &raw);
    let capture = write(
        path,
        "capture.json",
        &serde_json::to_vec(&serde_json::json!({"class_file":class_file})).unwrap(),
    );
    let seal = write(path, "parent.json", b"{\"fixture\":true}");
    let parent = ParentScope {
        source_epoch: "fixture-epoch".into(),
        namespace: "fixture-namespace".into(),
        source_seal: seal,
    };
    let provenance = Provenance {
        schema: 1,
        parent_epoch: parent.source_epoch.clone(),
        namespace: parent.namespace.clone(),
        parent_seal_sha256: parent.source_seal.digest.sha256.clone(),
        class_file_sha256: class_file.digest.sha256.clone(),
        capture_sha256: capture.digest.sha256.clone(),
        loader: "bootstrap".into(),
        loader_generation: 3,
        module: "java.base".into(),
        lookup_host_name: "p/Host".into(),
        lookup_host: host,
        generator_name: "p/Generator".into(),
        generator,
        generator_method: "run".into(),
        generator_descriptor: "()I".into(),
        generator_code_sha256: files::digest_bytes(&[3, 0xac]).sha256,
        transform_chain_sha256: files::digest_bytes(b"identity").sha256,
        hidden: true,
        definition_flags: 2,
        class_data_present: false,
    };
    let source = write(
        path,
        "provenance.json",
        &serde_json::to_vec(&provenance).unwrap(),
    );
    let template = derived_source::analyze_captured(
        &CapturedInput {
            class_file,
            capture,
            provenance: source,
        },
        &parent,
    )
    .unwrap();
    let definition = Definition {
        key: "explicit-reservation-1".into(),
        template: template.key.clone(),
        loader: "bootstrap".into(),
        loader_generation: 3,
        nonce: 1,
        logical_class_id: 2,
        runtime_type_id: 4_000_001,
        methods: vec![550001],
        fields: vec![250001],
        symbols: vec![11, 12, 13],
        class_data_present: false,
    };
    let domain=write(path,"domain.json",&serde_json::to_vec(&serde_json::json!({"template_key":template.key,"loader":"bootstrap","module":"java.base","lookup_host_sha256":provenance.lookup_host.digest.sha256,"definition_flags":2})).unwrap());
    let mut bindings = vec![];
    if store.is_some() {
        bindings.push(Binding::OwnStaticField {
            constant: 11,
            declared_slot: 0,
            field_id: 250001,
        });
    }
    let plan = LinkPlan {
        schema: 1,
        template_key: template.key.clone(),
        definition_key: definition.key.clone(),
        object_type: 40000,
        original_types: vec![OriginalType {
            runtime_type_id: 40000,
            class_file: original,
        }],
        bindings,
        domain_contract: domain,
    };
    Fixture {
        dir,
        template,
        definition,
        plan,
    }
}

#[test]
fn sparse_runtime_type_is_emitted_while_logical_class_id_is_retained() {
    let f = fixture(
        "(Ljava/lang/Object;)Ljava/lang/Object;",
        &[0x2a, 0xb0],
        None,
    );
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.bytecode_type_verified && out.assembly_emitted && !out.runtime_admission_complete);
    assert_eq!(out.logical_class_id, 2);
    assert_eq!(out.runtime_type_id, 4_000_001);
    assert!(out.assembly.contains("lea rcx, boom_class4000001\n"));
    assert!(!out.assembly.contains("lea rcx, boom_class2\n"));
    assert!(out.assembly.contains("call boom_class_ensure32\n"));
    assert!(out.assembly.contains("boom_trace_method550001"));
    assert_eq!(out.methods[0].original_pcs, vec![0, 1]);
    assert_eq!(out.methods[0].reference_maps[0].local_slots, vec![0]);
}
#[test]
fn original_numeric_type_checker_rejects_integer_as_reference_result() {
    let f = fixture("()Ljava/lang/Object;", &[3, 0xb0], None);
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}
#[test]
fn source_and_definition_loader_or_member_changes_are_not_relabelled() {
    let mut f = fixture(
        "(Ljava/lang/Object;)Ljava/lang/Object;",
        &[0x2a, 0xb0],
        None,
    );
    f.definition.loader_generation += 1;
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    f.definition.loader_generation -= 1;
    f.definition.fields.clear();
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}
#[test]
fn runtime_id_collision_and_ambiguous_source_name_are_rejected() {
    let mut f = fixture(
        "(Ljava/lang/Object;)Ljava/lang/Object;",
        &[0x2a, 0xb0],
        None,
    );
    f.plan.original_types[0].runtime_type_id = f.definition.runtime_type_id;
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    f.plan.original_types[0].runtime_type_id = 40000;
    f.plan.original_types.push(OriginalType {
        runtime_type_id: 40001,
        class_file: f.plan.original_types[0].class_file.clone(),
    });
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}
#[test]
fn unbound_array_descriptors_remain_explicit_not_renumbered() {
    let f = fixture(
        "([Ljava/lang/Object;)[Ljava/lang/Object;",
        &[0x2a, 0xb0],
        None,
    );
    let err = emit(&f.template, &f.definition, &f.plan).err().unwrap();
    assert!(format!("{err:#}").contains("retained array TypeID"));
}
#[test]
fn final_static_store_is_only_accepted_in_original_clinit() {
    let f = fixture("()V", &[], Some("illegalWrite"));
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    let good = fixture("()V", &[], Some("<clinit>"));
    let out = emit(&good.template, &good.definition, &good.plan).unwrap();
    assert!(
        out.assembly
            .contains("mov QWORD PTR [boom_s4000001_0], rax")
    );
    assert!(out.methods[0].clinit_uses_body_entry);
}
#[test]
fn changed_source_or_domain_contract_cannot_be_reused() {
    let f = fixture(
        "(Ljava/lang/Object;)Ljava/lang/Object;",
        &[0x2a, 0xb0],
        None,
    );
    let mut domain: serde_json::Value =
        serde_json::from_slice(&f.plan.domain_contract.read_verified().unwrap()).unwrap();
    domain["module"] = serde_json::json!("another.module");
    let mut plan = f.plan.clone();
    plan.domain_contract = write(
        f.dir.path(),
        "wrong-domain.json",
        &serde_json::to_vec(&domain).unwrap(),
    );
    assert!(emit(&f.template, &f.definition, &plan).is_err());
    fs::write(&f.template.input.class_file.path, b"modified").unwrap();
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}

#[test]
fn invalid_final_field_slot_returns_error_without_panicking() {
    let mut f = fixture("()V", &[], Some("<clinit>"));
    if let Binding::OwnStaticField { declared_slot, .. } = &mut f.plan.bindings[0] {
        *declared_slot = 9;
    }
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}
