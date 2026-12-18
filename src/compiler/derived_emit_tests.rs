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
    u2(&mut bytes, 2);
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
        retained_arrays: vec![],
        bindings,
        domain_contract: domain,
        allow_pending_provider_dependencies: false,
    };
    Fixture {
        dir,
        template,
        definition,
        plan,
    }
}

fn original_static_reader(opcode: u8) -> (Vec<u8>, u16) {
    let mut cp = Cp(vec![]);
    let name = cp.utf("p/Generated");
    let this = cp.words(7, &[name]);
    let name = cp.utf("java/lang/Object");
    let parent = cp.words(7, &[name]);
    let run = cp.utf("read");
    let desc = cp.utf("()Ljava/lang/Object;");
    let attr = cp.utf("Code");
    let name = cp.utf("p/Statics");
    let owner = cp.words(7, &[name]);
    let name = cp.utf("value");
    let ty = cp.utf("Ljava/lang/Object;");
    let nt = cp.words(12, &[name, ty]);
    let field = cp.words(9, &[owner, nt]);
    let code = if opcode == 0xb2 {
        vec![opcode, (field >> 8) as u8, field as u8, 0xb0]
    } else {
        vec![1, opcode, (field >> 8) as u8, field as u8, 1, 0xb0]
    };
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
    for n in [0, 65, cp.0.len() as u16 + 1] { u2(&mut bytes, n); }
    for entry in cp.0 { bytes.extend(entry); }
    for n in [0x21, this, parent, 0, 0, 1, 9, run, desc, 1, attr] { u2(&mut bytes, n); }
    u4(&mut bytes, code.len() as u32 + 12);
    u2(&mut bytes, 1); u2(&mut bytes, 0); u4(&mut bytes, code.len() as u32);
    bytes.extend(code);
    for n in [0, 0, 0] { u2(&mut bytes, n); }
    (bytes, field)
}

fn original_static_fixture(opcode: u8) -> Fixture {
    let mut f = fixture("()Ljava/lang/Object;", &[1, 0xb0], None);
    let (bytes, constant) = original_static_reader(opcode);
    rebind_fixture_capture(&mut f, &bytes);
    f.definition.fields.clear();
    let original = write(f.dir.path(), "Statics.class",
        &class("p/Statics", "java/lang/Object", "run", "()I", &[3, 0xac], false));
    f.plan.original_types.push(OriginalType { runtime_type_id: 40001, class_file: original.clone() });
    let proof = write(f.dir.path(), "original-static.json", &serde_json::to_vec(&serde_json::json!({
        "verified":true,"schema":"source_bound_original_static_field_read_v1",
        "template_key":f.template.key,"source_epoch":f.template.parent.source_epoch,
        "class_file_sha256":f.template.input.class_file.digest.sha256,
        "initiating_loader":"bootstrap","initiating_module":"java.base",
        "defining_loader":"bootstrap","defining_module":"java.base",
        "original_Class_SHA256":original.digest.sha256,
        "normal_static_storage_provided":true,"Class_state_provided":true,
        "read_only":true,"same_runtime_package_access":true,
        "rows":[{"constant":constant,"holder":40001,"declared_slot":0,"field_id":60001,
                 "name":"value","descriptor":"Ljava/lang/Object;","access":24,
                 "storage_symbol":"boom_s40001_0","Class_state_symbol":"boom_class40001"}]
    })).unwrap());
    f.plan.bindings = vec![Binding::OriginalStaticField {
        constant, holder:40001, declared_slot:0, field_id:60001,
        source_proof:proof, metadata_pointer:"/rows/0".into(),
    }];
    f
}

#[test]
fn original_static_read_uses_retained_storage_and_class_state() {
    let f = original_static_fixture(0xb2);
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly.contains("boom_s40001_0"));
    assert!(out.assembly.contains("boom_class40001"));
    assert!(out.assembly.contains("call boom_class_ensure"));
    assert!(!out.assembly.contains("boom_s4000001_0"));
    assert!(out.methods[0].reference_maps.iter().any(|r| r.pc == 3 && r.operand_values == [0]));
    let Binding::OriginalStaticField { source_proof, .. } = &f.plan.bindings[0] else { unreachable!() };
    assert!(out.inputs.contains(source_proof));
}

#[test]
fn original_static_read_rejects_unbound_or_changed_provenance() {
    for (key, value) in [
        ("verified", serde_json::json!(false)),
        ("source_epoch", serde_json::json!("stale")),
        ("class_file_sha256", serde_json::json!("0".repeat(64))),
        ("original_Class_SHA256", serde_json::json!("0".repeat(64))),
        ("initiating_loader", serde_json::json!("application")),
        ("defining_module", serde_json::json!("other")),
        ("normal_static_storage_provided", serde_json::json!(false)),
        ("Class_state_provided", serde_json::json!(false)),
        ("same_runtime_package_access", serde_json::json!(false)),
        ("read_only", serde_json::json!(false)),
    ] {
        let mut f = original_static_fixture(0xb2);
        let Binding::OriginalStaticField { source_proof, .. } = &mut f.plan.bindings[0] else { unreachable!() };
        let mut proof:serde_json::Value = serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
        proof[key] = value;
        *source_proof = write(f.dir.path(), "bad-original-static.json", &serde_json::to_vec(&proof).unwrap());
        assert!(emit(&f.template, &f.definition, &f.plan).is_err(), "{key}");
    }
}

#[test]
fn original_static_read_rejects_changed_field_identity() {
    for (key, value) in [
        ("constant", serde_json::json!(1)), ("holder", serde_json::json!(40000)),
        ("field_id", serde_json::json!(1)), ("declared_slot", serde_json::json!(1)),
        ("name", serde_json::json!("other")), ("descriptor", serde_json::json!("I")),
        ("access", serde_json::json!(25)), ("storage_symbol", serde_json::json!("boom_s40000_0")),
        ("Class_state_symbol", serde_json::json!("boom_class40000")),
    ] {
        let mut f = original_static_fixture(0xb2);
        let Binding::OriginalStaticField { source_proof, .. } = &mut f.plan.bindings[0] else { unreachable!() };
        let mut proof:serde_json::Value = serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
        proof["rows"][0][key] = value;
        *source_proof = write(f.dir.path(), "bad-field-identity.json", &serde_json::to_vec(&proof).unwrap());
        assert!(emit(&f.template, &f.definition, &f.plan).is_err(), "{key}");
    }
}

#[test]
fn original_static_read_never_admits_putstatic() {
    let f = original_static_fixture(0xb3);
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}

#[test]
fn original_static_read_requires_exact_metadata_pointer() {
    let mut f = original_static_fixture(0xb2);
    let Binding::OriginalStaticField { metadata_pointer, .. } = &mut f.plan.bindings[0] else { unreachable!() };
    *metadata_pointer = "/rows/9".into();
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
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

fn static_sigpoly_target(is_static: bool, annotated: bool) -> Vec<u8> {
    let mut cp = Cp(vec![]);
    let name = cp.utf("p/Native");
    let this = cp.words(7, &[name]);
    let object = cp.utf("java/lang/Object");
    let parent = cp.words(7, &[object]);
    let name = cp.utf("dispatch");
    let descriptor = cp.utf("([Ljava/lang/Object;)Ljava/lang/Object;");
    let attribute = cp.utf("RuntimeVisibleAnnotations");
    let annotation = cp.utf("Ljava/lang/invoke/MethodHandle$PolymorphicSignature;");
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
    for n in [0, 65, cp.0.len() as u16 + 1] {
        u2(&mut bytes, n);
    }
    for entry in cp.0 {
        bytes.extend(entry);
    }
    for n in [
        0x21,
        this,
        parent,
        0,
        0,
        1,
        if is_static { 0x188 } else { 0x180 },
        name,
        descriptor,
        u16::from(annotated),
    ] {
        u2(&mut bytes, n);
    }
    if annotated {
        u2(&mut bytes, attribute);
        u4(&mut bytes, 6);
        for n in [1, annotation, 0] {
            u2(&mut bytes, n);
        }
    }
    u2(&mut bytes, 0);
    bytes
}

fn static_sigpoly_caller(opcode: u8) -> (Vec<u8>, u16) {
    let mut cp = Cp(vec![]);
    let name = cp.utf("p/Generated");
    let this = cp.words(7, &[name]);
    let object = cp.utf("java/lang/Object");
    let parent = cp.words(7, &[object]);
    let name = cp.utf("identity");
    let descriptor = cp.utf("(Ljava/lang/Object;ILjava/lang/invoke/MemberName;)Ljava/lang/Object;");
    let code_attr = cp.utf("Code");
    let field = cp.utf("value");
    let field_type = cp.utf("Ljava/lang/Object;");
    let owner = cp.utf("p/Native");
    let owner = cp.words(7, &[owner]);
    let method = cp.utf("dispatch");
    let nat = cp.words(12, &[method, descriptor]);
    let reference = cp.words(10, &[owner, nat]);
    let code = [
        0x2a,
        0x1b,
        0x2c,
        opcode,
        (reference >> 8) as u8,
        reference as u8,
        0xb0,
    ];
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
    for n in [0, 65, cp.0.len() as u16 + 1] {
        u2(&mut bytes, n);
    }
    for entry in cp.0 {
        bytes.extend(entry);
    }
    for n in [
        0x21, this, parent, 0, 1, 0x18, field, field_type, 0, 1, 9, name, descriptor, 1, code_attr,
    ] {
        u2(&mut bytes, n);
    }
    u4(&mut bytes, 12 + code.len() as u32);
    u2(&mut bytes, 3);
    u2(&mut bytes, 3);
    u4(&mut bytes, code.len() as u32);
    bytes.extend(code);
    for n in [0, 0, 0] {
        u2(&mut bytes, n);
    }
    (bytes, reference)
}

fn static_sigpoly_fixture(opcode: u8, is_static: bool, annotated: bool) -> Fixture {
    let mut f = fixture("()I", &[3, 0xac], None);
    let path = f.dir.path();
    let (bytes, cp) = static_sigpoly_caller(opcode);
    let class_file = write(path, "CapturedStatic.class", &bytes);
    let capture = write(
        path,
        "static-capture.json",
        &serde_json::to_vec(&serde_json::json!({"class_file":class_file})).unwrap(),
    );
    let mut provenance: Provenance =
        serde_json::from_slice(&f.template.input.provenance.read_verified().unwrap()).unwrap();
    provenance.class_file_sha256 = class_file.digest.sha256.clone();
    provenance.capture_sha256 = capture.digest.sha256.clone();
    let provenance = write(
        path,
        "static-provenance.json",
        &serde_json::to_vec(&provenance).unwrap(),
    );
    f.template = derived_source::analyze_captured(
        &CapturedInput {
            class_file,
            capture,
            provenance,
        },
        &f.template.parent,
    )
    .unwrap();
    f.definition.template = f.template.key.clone();
    f.plan.template_key = f.template.key.clone();
    let mut domain: serde_json::Value =
        serde_json::from_slice(&f.plan.domain_contract.read_verified().unwrap()).unwrap();
    domain["template_key"] = serde_json::json!(f.template.key);
    f.plan.domain_contract = write(
        path,
        "static-domain.json",
        &serde_json::to_vec(&domain).unwrap(),
    );
    f.plan.original_types.push(OriginalType {
        runtime_type_id: 40001,
        class_file: write(
            path,
            "Native.class",
            &static_sigpoly_target(is_static, annotated),
        ),
    });
    f.plan.original_types.push(OriginalType {
        runtime_type_id: 40002,
        class_file: write(
            path,
            "MemberName.class",
            &class(
                "java/lang/invoke/MemberName",
                "java/lang/Object",
                "run",
                "()I",
                &[3, 0xac],
                false,
            ),
        ),
    });
    let source_proof = write(path, "static-site.json", &serde_json::to_vec(&serde_json::json!({
        "declaration_uid":77,"invocation_descriptor":"(Ljava/lang/Object;ILjava/lang/invoke/MemberName;)Ljava/lang/Object;",
        "source_opcode":184,"source_callsite_mode":3,"label":"boom_static_sigpoly_test"})).unwrap());
    f.plan.bindings = vec![Binding::StaticSignaturePolymorphic {
        constant: cp,
        holder: 40001,
        declared_slot: 0,
        declaration_uid: 77,
        label: "boom_static_sigpoly_test".into(),
        source_proof,
    }];
    f
}

#[test]
fn static_sigpoly_preserves_i_and_terminal_membername_without_receiver() {
    let f = static_sigpoly_fixture(0xb8, true, true);
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly.contains("call boom_static_sigpoly_test\n"));
    assert!(!out.assembly.contains("_external_receiver"));
    assert!(!out.assembly.contains("call boom_m77"));
    assert_eq!(out.methods[0].original_pcs, vec![0, 1, 2, 3, 6]);
    assert_eq!(out.methods[0].reference_maps[0].local_slots, vec![0, 2]);
    assert!(!out.runtime_admission_complete);
}

#[test]
fn static_sigpoly_requires_static_native_annotation_and_invokestatic() {
    for (opcode, is_static, annotated) in
        [(0xb6, true, true), (0xb8, false, true), (0xb8, true, false)]
    {
        let f = static_sigpoly_fixture(opcode, is_static, annotated);
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
}

#[test]
fn static_sigpoly_requires_exact_source_opcode_and_mode() {
    for (key, value) in [("source_opcode", 182), ("source_callsite_mode", 2)] {
        let mut f = static_sigpoly_fixture(0xb8, true, true);
        if let Binding::StaticSignaturePolymorphic { source_proof, .. } = &mut f.plan.bindings[0] {
            let mut proof: serde_json::Value =
                serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
            proof[key] = serde_json::json!(value);
            *source_proof = write(
                f.dir.path(),
                "wrong-static-site.json",
                &serde_json::to_vec(&proof).unwrap(),
            );
        }
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
}

fn static_sigpoly_result_fixture(result: &str, return_opcode: u8) -> Fixture {
    let mut f = static_sigpoly_fixture(0xb8, true, true);
    let old_descriptor = "(Ljava/lang/Object;ILjava/lang/invoke/MemberName;)Ljava/lang/Object;";
    let descriptor = format!("(Ljava/lang/Object;ILjava/lang/invoke/MemberName;){result}");
    let mut bytes = f.template.input.class_file.read_verified().unwrap();
    let mut needle = vec![1];
    u2(&mut needle, old_descriptor.len() as u16);
    needle.extend(old_descriptor.as_bytes());
    let starts: Vec<_> = bytes
        .windows(needle.len())
        .enumerate()
        .filter_map(|(at, value)| (value == needle).then_some(at))
        .collect();
    assert_eq!(starts.len(), 1);
    let mut replacement = vec![1];
    u2(&mut replacement, descriptor.len() as u16);
    replacement.extend(descriptor.as_bytes());
    bytes.splice(starts[0]..starts[0] + needle.len(), replacement);
    // This fixture has only Code and three empty trailing tables. Preserve all
    // original instructions except its explicit test return opcode.
    let at = bytes.len() - 7;
    assert_eq!(bytes[at], 0xb0);
    bytes[at] = return_opcode;
    let path = f.dir.path();
    let class_file = write(path, "CapturedStaticResult.class", &bytes);
    let capture = write(
        path,
        "result-capture.json",
        &serde_json::to_vec(&serde_json::json!({"class_file": class_file})).unwrap(),
    );
    let mut provenance: Provenance =
        serde_json::from_slice(&f.template.input.provenance.read_verified().unwrap()).unwrap();
    provenance.class_file_sha256 = class_file.digest.sha256.clone();
    provenance.capture_sha256 = capture.digest.sha256.clone();
    let provenance = write(
        path,
        "result-provenance.json",
        &serde_json::to_vec(&provenance).unwrap(),
    );
    f.template = derived_source::analyze_captured(
        &CapturedInput {
            class_file,
            capture,
            provenance,
        },
        &f.template.parent,
    )
    .unwrap();
    f.definition.template = f.template.key.clone();
    f.plan.template_key = f.template.key.clone();
    let mut domain: serde_json::Value =
        serde_json::from_slice(&f.plan.domain_contract.read_verified().unwrap()).unwrap();
    domain["template_key"] = serde_json::json!(f.template.key);
    f.plan.domain_contract = write(
        path,
        "result-domain.json",
        &serde_json::to_vec(&domain).unwrap(),
    );
    if let Binding::StaticSignaturePolymorphic { source_proof, .. } = &mut f.plan.bindings[0] {
        let mut proof: serde_json::Value =
            serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
        proof["invocation_descriptor"] = serde_json::json!(descriptor);
        *source_proof = write(
            path,
            "result-site.json",
            &serde_json::to_vec(&proof).unwrap(),
        );
    }
    f
}

#[test]
fn static_sigpoly_void_has_no_operand_result_and_preserves_i() {
    let f = static_sigpoly_result_fixture("V", 0xb1);
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly.contains("call boom_static_sigpoly_test\n"));
    assert!(!out.assembly.contains("_external_receiver"));
    assert!(!out.assembly.contains("call boom_m77"));
    assert!(out.methods[0].descriptor.ends_with(")V"));
    assert_eq!(out.methods[0].original_pcs, vec![0, 1, 2, 3, 6]);
    assert_eq!(out.methods[0].reference_maps[0].local_slots, vec![0, 2]);
    let returned = out.methods[0]
        .reference_maps
        .iter()
        .find(|map| map.pc == 6)
        .unwrap();
    assert!(returned.operand_values.is_empty());
    assert!(!out.runtime_admission_complete);
}

#[test]
fn static_sigpoly_void_cannot_satisfy_areturn() {
    let f = static_sigpoly_result_fixture("V", 0xb0);
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}

#[test]
fn static_sigpoly_scalar_results_remain_outside_the_machine_domain() {
    for (descriptor, opcode) in [
        ("I", 0xac),
        ("Z", 0xac),
        ("J", 0xad),
        ("F", 0xae),
        ("D", 0xaf),
    ] {
        let f = static_sigpoly_result_fixture(descriptor, opcode);
        assert!(
            emit(&f.template, &f.definition, &f.plan).is_err(),
            "{descriptor}"
        );
    }
}

fn static_special_fixture() -> Fixture {
    let mut f = static_sigpoly_result_fixture("V", 0xb1);
    let Binding::StaticSignaturePolymorphic {
        constant,
        holder,
        declared_slot,
        declaration_uid,
        label,
        source_proof,
    } = f.plan.bindings.remove(0)
    else {
        unreachable!()
    };
    let mut proof: serde_json::Value =
        serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
    proof
        .as_object_mut()
        .unwrap()
        .remove("source_callsite_mode");
    proof["source_signature_kind"] = serde_json::json!(3);
    proof["entry_point"] = serde_json::json!("boom_mhn_intrinsic_signature_invoke");
    let source_proof = write(
        f.dir.path(),
        "special-key-site.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    f.plan
        .bindings
        .push(Binding::StaticSpecialSignaturePolymorphic {
            constant,
            holder,
            declared_slot,
            declaration_uid,
            label,
            source_proof,
        });
    f
}

#[test]
fn static_special_key_keeps_real_receiver_i_and_void_without_implicit_mh() {
    let f = static_special_fixture();
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly.contains("call boom_static_sigpoly_test\n"));
    assert!(!out.assembly.contains("_external_receiver"));
    assert!(!out.assembly.contains("call boom_m77"));
    assert_eq!(out.methods[0].reference_maps[0].local_slots, vec![0, 2]);
    assert!(
        out.methods[0]
            .reference_maps
            .iter()
            .find(|map| map.pc == 6)
            .unwrap()
            .operand_values
            .is_empty()
    );
}

#[test]
fn static_special_key_does_not_accept_old_mode_or_different_provider() {
    for (key, value) in [
        ("source_signature_kind", serde_json::json!(2)),
        ("source_callsite_mode", serde_json::json!(3)),
        ("source_opcode", serde_json::json!(182)),
        (
            "entry_point",
            serde_json::json!("boom_mhn_link_static_external"),
        ),
    ] {
        let mut f = static_special_fixture();
        if let Binding::StaticSpecialSignaturePolymorphic { source_proof, .. } =
            &mut f.plan.bindings[0]
        {
            let mut proof: serde_json::Value =
                serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
            proof[key] = value;
            *source_proof = write(
                f.dir.path(),
                "wrong-special-key.json",
                &serde_json::to_vec(&proof).unwrap(),
            );
        }
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
}

fn replace_fixture_utf(bytes: &mut Vec<u8>, before: &str, after: &str) {
    let mut needle = vec![1];
    u2(&mut needle, before.len() as u16);
    needle.extend(before.as_bytes());
    let positions: Vec<_> = bytes
        .windows(needle.len())
        .enumerate()
        .filter_map(|(at, value)| (value == needle).then_some(at))
        .collect();
    assert_eq!(positions.len(), 1);
    let mut replacement = vec![1];
    u2(&mut replacement, after.len() as u16);
    replacement.extend(after.as_bytes());
    bytes.splice(positions[0]..positions[0] + needle.len(), replacement);
}

fn virtual_result_fixture(result: &str, opcode: u8) -> Fixture {
    let mut f = static_sigpoly_result_fixture(result, opcode);
    let Binding::StaticSignaturePolymorphic {
        constant,
        holder,
        declared_slot,
        declaration_uid,
        label,
        source_proof,
    } = f.plan.bindings.remove(0)
    else {
        unreachable!()
    };
    let mut caller = f.template.input.class_file.read_verified().unwrap();
    replace_fixture_utf(&mut caller, "p/Native", "java/lang/invoke/MethodHandle");
    replace_fixture_utf(&mut caller, "dispatch", "linkToVirtual");
    rebind_fixture_capture(&mut f, &caller);
    let target = f
        .plan
        .original_types
        .iter_mut()
        .find(|t| t.runtime_type_id == holder)
        .unwrap();
    let mut bytes = target.class_file.read_verified().unwrap();
    replace_fixture_utf(&mut bytes, "p/Native", "java/lang/invoke/MethodHandle");
    replace_fixture_utf(&mut bytes, "dispatch", "linkToVirtual");
    target.class_file = write(f.dir.path(), "VirtualMethodHandle.class", &bytes);
    let mut proof: serde_json::Value =
        serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
    proof
        .as_object_mut()
        .unwrap()
        .remove("source_callsite_mode");
    proof["source_signature_kind"] = serde_json::json!(1);
    proof["entry_point"] = serde_json::json!("boom_mhn_intrinsic_signature_invoke");
    let source_proof = write(
        f.dir.path(),
        "virtual-key-site.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    f.plan
        .bindings
        .push(Binding::StaticVirtualSignaturePolymorphic {
            constant,
            holder,
            declared_slot,
            declaration_uid,
            label,
            source_proof,
        });
    f
}

#[test]
fn static_virtual_key_preserves_exact_i_and_explicit_receiver() {
    let f = virtual_result_fixture("I", 0xac);
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly.contains("call boom_static_sigpoly_test\n"));
    assert!(!out.assembly.contains("_external_receiver"));
    assert!(!out.assembly.contains("call boom_m77"));
    assert_eq!(out.methods[0].original_pcs, vec![0, 1, 2, 3, 6]);
    assert_eq!(out.methods[0].reference_maps[0].local_slots, vec![0, 2]);
    assert!(
        out.methods[0]
            .reference_maps
            .iter()
            .find(|m| m.pc == 6)
            .unwrap()
            .operand_values
            .is_empty()
    );
    assert!(!out.runtime_admission_complete);
}

#[test]
fn static_virtual_key_keeps_reference_and_void_returns() {
    for (result, opcode) in [("Ljava/lang/Object;", 0xb0), ("V", 0xb1)] {
        let f = virtual_result_fixture(result, opcode);
        emit(&f.template, &f.definition, &f.plan).unwrap();
    }
}

#[test]
fn static_virtual_key_rejects_special_mode_provider_and_opcode() {
    for (key, value) in [
        ("source_signature_kind", serde_json::json!(3)),
        ("source_callsite_mode", serde_json::json!(3)),
        ("source_opcode", serde_json::json!(182)),
        (
            "entry_point",
            serde_json::json!("boom_mhn_link_static_external"),
        ),
    ] {
        let mut f = virtual_result_fixture("I", 0xac);
        let Binding::StaticVirtualSignaturePolymorphic { source_proof, .. } =
            &mut f.plan.bindings[0]
        else {
            unreachable!()
        };
        let mut proof: serde_json::Value =
            serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
        proof[key] = value;
        *source_proof = write(
            f.dir.path(),
            "wrong-virtual-key.json",
            &serde_json::to_vec(&proof).unwrap(),
        );
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
}

#[test]
fn static_virtual_key_requires_original_link_to_virtual_name() {
    let mut f = virtual_result_fixture("I", 0xac);
    let mut caller = f.template.input.class_file.read_verified().unwrap();
    replace_fixture_utf(&mut caller, "linkToVirtual", "linkToStatic");
    rebind_fixture_capture(&mut f, &caller);
    let target = f
        .plan
        .original_types
        .iter_mut()
        .find(|t| t.runtime_type_id == 40001)
        .unwrap();
    let mut bytes = target.class_file.read_verified().unwrap();
    replace_fixture_utf(&mut bytes, "linkToVirtual", "linkToStatic");
    target.class_file = write(f.dir.path(), "WrongMethodHandle.class", &bytes);
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}

#[test]
fn static_virtual_key_rejects_unprovided_scalar_results() {
    for (result, opcode) in [("Z", 0xac), ("J", 0xad), ("F", 0xae), ("D", 0xaf)] {
        let f = virtual_result_fixture(result, opcode);
        assert!(
            emit(&f.template, &f.definition, &f.plan).is_err(),
            "{result}"
        );
    }
}

fn static_key_result_fixture(result: &str, opcode: u8) -> Fixture {
    let mut f = virtual_result_fixture(result, opcode);
    let Binding::StaticVirtualSignaturePolymorphic {
        constant,
        holder,
        declared_slot,
        declaration_uid,
        label,
        source_proof,
    } = f.plan.bindings.remove(0)
    else {
        unreachable!()
    };
    let mut caller = f.template.input.class_file.read_verified().unwrap();
    replace_fixture_utf(&mut caller, "linkToVirtual", "linkToStatic");
    rebind_fixture_capture(&mut f, &caller);
    let target = f
        .plan
        .original_types
        .iter_mut()
        .find(|t| t.runtime_type_id == holder)
        .unwrap();
    let mut bytes = target.class_file.read_verified().unwrap();
    replace_fixture_utf(&mut bytes, "linkToVirtual", "linkToStatic");
    target.class_file = write(f.dir.path(), "StaticKeyMethodHandle.class", &bytes);
    let mut proof: serde_json::Value =
        serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
    proof["source_signature_kind"] = serde_json::json!(2);
    let source_proof = write(
        f.dir.path(),
        "static-key-site.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    f.plan
        .bindings
        .push(Binding::StaticKeySignaturePolymorphic {
            constant,
            holder,
            declared_slot,
            declaration_uid,
            label,
            source_proof,
        });
    f
}

#[test]
fn static_full_key_exact_i_has_no_implicit_receiver_or_oop_result() {
    let f = static_key_result_fixture("I", 0xac);
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly.contains("call boom_static_sigpoly_test\n"));
    assert!(!out.assembly.contains("_external_receiver"));
    assert!(!out.assembly.contains("call boom_m77"));
    assert_eq!(out.methods[0].original_pcs, vec![0, 1, 2, 3, 6]);
    assert_eq!(out.methods[0].reference_maps[0].local_slots, vec![0, 2]);
    assert!(
        out.methods[0]
            .reference_maps
            .iter()
            .find(|m| m.pc == 6)
            .unwrap()
            .operand_values
            .is_empty()
    );
}

#[test]
fn static_full_key_retains_reference_and_void_result_maps() {
    for (result, opcode) in [("Ljava/lang/Object;", 0xb0), ("V", 0xb1)] {
        let f = static_key_result_fixture(result, opcode);
        let out = emit(&f.template, &f.definition, &f.plan).unwrap();
        let roots = &out.methods[0]
            .reference_maps
            .iter()
            .find(|m| m.pc == 6)
            .unwrap()
            .operand_values;
        assert_eq!(
            roots.as_slice(),
            if opcode == 0xb0 { &[0][..] } else { &[][..] }
        );
    }
}

#[test]
fn static_full_key_rejects_virtual_special_mode3_and_foreign_provider() {
    for (key, value) in [
        ("source_signature_kind", serde_json::json!(1)),
        ("source_signature_kind", serde_json::json!(3)),
        ("source_callsite_mode", serde_json::json!(3)),
        ("source_opcode", serde_json::json!(182)),
        (
            "entry_point",
            serde_json::json!("boom_mhn_link_static_external"),
        ),
    ] {
        let mut f = static_key_result_fixture("I", 0xac);
        let Binding::StaticKeySignaturePolymorphic { source_proof, .. } = &mut f.plan.bindings[0]
        else {
            unreachable!()
        };
        let mut proof: serde_json::Value =
            serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
        proof[key] = value;
        *source_proof = write(
            f.dir.path(),
            "wrong-static-key.json",
            &serde_json::to_vec(&proof).unwrap(),
        );
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
}

#[test]
fn static_full_key_requires_original_link_to_static_declaration() {
    let mut f = static_key_result_fixture("I", 0xac);
    let mut caller = f.template.input.class_file.read_verified().unwrap();
    replace_fixture_utf(&mut caller, "linkToStatic", "linkToSpecial");
    rebind_fixture_capture(&mut f, &caller);
    let target = f
        .plan
        .original_types
        .iter_mut()
        .find(|t| t.runtime_type_id == 40001)
        .unwrap();
    let mut bytes = target.class_file.read_verified().unwrap();
    replace_fixture_utf(&mut bytes, "linkToStatic", "linkToSpecial");
    target.class_file = write(f.dir.path(), "WrongStaticKeyMethodHandle.class", &bytes);
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}

#[test]
fn static_full_key_rejects_other_scalar_result_descriptors() {
    for (result, opcode) in [
        ("Z", 0xac),
        ("B", 0xac),
        ("C", 0xac),
        ("S", 0xac),
        ("F", 0xae),
        ("D", 0xaf),
    ] {
        let f = static_key_result_fixture(result, opcode);
        assert!(
            emit(&f.template, &f.definition, &f.plan).is_err(),
            "{result}"
        );
    }
}

#[test]
fn static_full_key_long_result_keeps_original_pcs_and_scalar_roots() {
    for long_argument in [false, true] {
        let f = if long_argument {
            static_key_long_fixture("J", 0xad)
        } else {
            static_key_result_fixture("J", 0xad)
        };
        let out = emit(&f.template, &f.definition, &f.plan).unwrap();
        assert!(out.methods[0].descriptor.ends_with(")J"));
        assert_eq!(out.methods[0].original_pcs, vec![0, 1, 2, 3, 6]);
        let member_slot = if long_argument { 3 } else { 2 };
        for map in &out.methods[0].reference_maps {
            assert_eq!(map.local_slots, vec![0, member_slot]);
        }
        assert_eq!(
            out.methods[0]
                .reference_maps
                .iter()
                .find(|m| m.pc == 3)
                .unwrap()
                .operand_values,
            vec![0, 2]
        );
        assert!(
            out.methods[0]
                .reference_maps
                .iter()
                .find(|m| m.pc == 6)
                .unwrap()
                .operand_values
                .is_empty()
        );
        assert!(!out.runtime_admission_complete);
    }
}

#[test]
fn static_full_key_long_result_rejects_wrong_return_width() {
    for long_argument in [false, true] {
        let f = if long_argument {
            static_key_long_fixture("J", 0xac)
        } else {
            static_key_result_fixture("J", 0xac)
        };
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn static_full_key_long_result_executes_64bit_asm_and_error_paths() {
    use std::{
        ffi::{CString, c_void},
        os::windows::{ffi::OsStrExt, process::CommandExt},
    };
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
    }
    struct Library(*mut c_void);
    impl Library {
        unsafe fn symbol(&self, name: &str) -> *mut c_void {
            let name = CString::new(name).unwrap();
            let address = unsafe { GetProcAddress(self.0, name.as_ptr().cast()) };
            assert!(!address.is_null(), "Missing controlled export {name:?}");
            address
        }
    }
    impl Drop for Library {
        fn drop(&mut self) {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
    #[repr(C)]
    struct Context {
        kind: u32,
        pc: u32,
        method: u32,
        depth: u32,
        pending: u64,
        aux: u64,
    }
    let mut cases = 0;
    for long_argument in [false, true] {
        let f = if long_argument {
            static_key_long_fixture("J", 0xad)
        } else {
            static_key_result_fixture("J", 0xad)
        };
        let out = emit(&f.template, &f.definition, &f.plan).unwrap();
        let code = f.dir.path().join("original-emission.asm");
        let mut defined = std::collections::BTreeSet::new();
        for line in out.assembly.lines().map(str::trim) {
            if line.contains(" PROC") || line.contains(" LABEL") || line.ends_with(':') {
                defined.insert(
                    line.split_whitespace()
                        .next()
                        .unwrap()
                        .trim_end_matches(':')
                        .to_owned(),
                );
            }
        }
        let symbols = regex::Regex::new(r"\bboom_[A-Za-z0-9_]+\b").unwrap();
        let calls = regex::Regex::new(r"(?m)^\s*(?:call|jmp)\s+(boom_[A-Za-z0-9_]+)\s*$").unwrap();
        let functions: std::collections::BTreeSet<_> = calls
            .captures_iter(&out.assembly)
            .map(|c| c[1].to_owned())
            .collect();
        let imports: std::collections::BTreeSet<_> = symbols
            .find_iter(&out.assembly)
            .map(|m| m.as_str().to_owned())
            .filter(|name| !defined.contains(name))
            .collect();
        let mut header = String::from("option casemap:none\n");
        for name in &imports {
            header.push_str(&format!(
                "EXTERN {name}:{}\n",
                if functions.contains(name) {
                    "PROC"
                } else {
                    "QWORD"
                }
            ));
        }
        let label = format!("boom_m{}", out.methods[0].method_uid);
        let labels = [label.clone(), format!("{label}_body")];
        for name in &labels {
            header.push_str(&format!("PUBLIC {name}\n"));
        }
        fs::write(&code, header + ".code\n" + &out.assembly + "END\n").unwrap();
        // Peers exercise generated Code and its ABI; they do not execute
        // original MethodHandle objects, managed allocation or GC.
        let mut data = String::from(
            "option casemap:none\nEXTERN boom_mhn_intrinsic_signature_invoke:PROC\n.data\n",
        );
        let mut bodies = String::from(".code\n");
        let controls = ["result", "kind", "pending", "calls", "arg0", "arg1", "arg2"];
        for name in controls {
            data.push_str(&format!("PUBLIC test_{name}\ntest_{name} QWORD 0\n"));
        }
        for name in &imports {
            if functions.contains(name) {
                bodies.push_str(&format!("PUBLIC {name}\n{name} PROC\n"));
                if name == "boom_static_sigpoly_test" {
                    bodies.push_str(" lea r8,test_key\n jmp boom_mhn_intrinsic_signature_invoke\n");
                } else {
                    bodies.push_str(" xor eax,eax\n");
                }
                bodies.push_str(&format!(" ret\n{name} ENDP\n"));
            } else {
                data.push_str(&format!(
                    "ALIGN 16\nPUBLIC {name}\n{name} QWORD 32 DUP(0)\n"
                ));
            }
        }
        data.push_str("PUBLIC boom_mhn_intrinsic_owner\nboom_mhn_intrinsic_owner QWORD 16 DUP(0)\ntest_key QWORD 8 DUP(0)\ntest_record QWORD 5 DUP(0), OFFSET test_target\n");
        bodies.push_str("PUBLIC boom_mhn_intrinsic_owner_enter\nboom_mhn_intrinsic_owner_enter PROC\n xor eax,eax\n ret\nboom_mhn_intrinsic_owner_enter ENDP\nPUBLIC boom_mhn_intrinsic_owner_leave\nboom_mhn_intrinsic_owner_leave PROC\n xor eax,eax\n ret\nboom_mhn_intrinsic_owner_leave ENDP\nPUBLIC boom_mhn_intrinsic_owner_find_signature\nboom_mhn_intrinsic_owner_find_signature PROC\n lea rax,test_record\n ret\nboom_mhn_intrinsic_owner_find_signature ENDP\ntest_target PROC\n");
        for i in 0..3 {
            bodies.push_str(&format!(
                " mov rax,QWORD PTR [rdx+{}]\n mov QWORD PTR [test_arg{i}],rax\n",
                i * 8
            ));
        }
        bodies.push_str(" inc QWORD PTR [test_calls]\n mov eax,DWORD PTR [test_kind]\n mov DWORD PTR [rcx],eax\n mov rax,QWORD PTR [test_pending]\n mov QWORD PTR [rcx+16],rax\n mov rax,QWORD PTR [test_result]\n ret\ntest_target ENDP\n");
        let peers = f.dir.path().join("controlled-peers.asm");
        fs::write(&peers, data + &bodies + "END\n").unwrap();
        let bridge = f.dir.path().join("retained-signature-bridge.asm");
        fs::write(&bridge, String::from("option casemap:none\nEXTERN boom_mhn_intrinsic_owner:QWORD\nEXTERN boom_mhn_intrinsic_owner_enter:PROC\nEXTERN boom_mhn_intrinsic_owner_leave:PROC\nEXTERN boom_mhn_intrinsic_owner_find_signature:PROC\n") +
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/native/kernels/mhn_intrinsic_signature.asm.inc")) + "\nEND\n").unwrap();
        let mut objects = Vec::new();
        for source in [&code, &peers, &bridge] {
            let object = source.with_extension("obj");
            let output = crate::tools::msvc_command("ml64.exe")
                .unwrap()
                .creation_flags(0x08000000)
                .args(["/nologo", "/c"])
                .arg(format!("/Fo{}", object.display()))
                .arg(source)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            objects.push(object);
        }
        let dll = f.dir.path().join("controlled-long-result.dll");
        let mut command = crate::tools::msvc_command("link.exe").unwrap();
        command
            .creation_flags(0x08000000)
            .args([
                "/nologo",
                "/DLL",
                "/NOENTRY",
                "/NODEFAULTLIB",
                "/MACHINE:X64",
            ])
            .arg(format!("/OUT:{}", dll.display()))
            .args(&objects);
        for name in &labels {
            command.arg(format!("/EXPORT:{name}"));
        }
        for name in controls {
            command.arg(format!("/EXPORT:test_{name},DATA"));
        }
        let linked = command.output().unwrap();
        assert!(
            linked.status.success(),
            "{}",
            String::from_utf8_lossy(&linked.stdout)
        );
        let wide: Vec<u16> = dll.as_os_str().encode_wide().chain(Some(0)).collect();
        let library =
            Library(unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), 0x1100) });
        assert!(!library.0.is_null(), "{}", std::io::Error::last_os_error());
        for name in labels {
            let call: unsafe extern "C" fn(*mut Context, *const u64) -> u64 =
                unsafe { std::mem::transmute(library.symbol(&name)) };
            let arguments = [0x1234567812345678, 0xfedcba9880000001, 0x2345678923456789];
            for bits in [
                0,
                1,
                0xffff_ffff,
                0x1_0000_0000,
                0xffff_ffff_0000_0000,
                0x7fff_ffff_ffff_ffff,
                0x8000_0000_0000_0000,
                u64::MAX,
                0xfedc_ba98_8000_0001,
            ] {
                unsafe {
                    *library.symbol("test_result").cast::<u64>() = bits;
                }
                for (kind, pending) in [(0, 0), (20, 0), (0, 0xcafe1234), (20, 0xcafe1234)] {
                    unsafe {
                        *library.symbol("test_kind").cast::<u64>() = kind;
                        *library.symbol("test_pending").cast::<u64>() = pending;
                    }
                    let mut context = Context {
                        kind: 0,
                        pc: 0,
                        method: 0,
                        depth: 3,
                        pending: 0,
                        aux: 0xabcdef,
                    };
                    let result = unsafe { call(&mut context, arguments.as_ptr()) };
                    assert_eq!(
                        result,
                        if kind == 0 && pending == 0 { bits } else { 0 },
                        "{name}, {bits:x}"
                    );
                    assert_eq!(
                        (context.kind, context.pending, context.depth),
                        (kind as u32, pending, 3)
                    );
                    for (i, expected) in arguments.into_iter().enumerate() {
                        let expected = if !long_argument && i == 1 {
                            expected & 0xffff_ffff
                        } else {
                            expected
                        };
                        assert_eq!(
                            unsafe { *library.symbol(&format!("test_arg{i}")).cast::<u64>() },
                            expected
                        );
                    }
                    cases += 1;
                }
            }
            for (kind, pending) in [(23, 0), (0, 0xbeef1234)] {
                let before = unsafe { *library.symbol("test_calls").cast::<u64>() };
                let mut context = Context {
                    kind,
                    pc: 17,
                    method: 19,
                    depth: 3,
                    pending,
                    aux: 0xabcdef,
                };
                assert_eq!(unsafe { call(&mut context, arguments.as_ptr()) }, 0);
                assert_eq!(
                    (context.kind, context.pending, context.depth),
                    (kind, pending, 3)
                );
                assert_eq!(
                    unsafe { *library.symbol("test_calls").cast::<u64>() },
                    before
                );
                cases += 1;
            }
        }
        // Library drops before the fixture; all generated files are temporary.
    }
    assert_eq!(cases, 152);
    eprintln!(
        "{cases} controlled ASM long-result cases passed; no original game execution claimed"
    );
}

fn static_key_long_fixture(result: &str, opcode: u8) -> Fixture {
    let mut f = static_key_result_fixture(result, opcode);
    let descriptor = format!("(Ljava/lang/Object;JLjava/lang/invoke/MemberName;){result}");
    let mut bytes = f.template.input.class_file.read_verified().unwrap();
    replace_fixture_utf(
        &mut bytes,
        &format!("(Ljava/lang/Object;ILjava/lang/invoke/MemberName;){result}"),
        &descriptor,
    );
    let at = bytes.len() - 13;
    assert_eq!(&bytes[at - 8..at], &[0, 3, 0, 3, 0, 0, 0, 7]);
    assert_eq!(&bytes[at..at + 4], &[0x2a, 0x1b, 0x2c, 0xb8]);
    bytes[at - 7] = 4;
    bytes[at - 5] = 4;
    bytes[at + 1] = 0x1f;
    bytes[at + 2] = 0x2d;
    rebind_fixture_capture(&mut f, &bytes);
    let Binding::StaticKeySignaturePolymorphic { source_proof, .. } = &mut f.plan.bindings[0]
    else {
        unreachable!()
    };
    let mut proof: serde_json::Value =
        serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
    proof["invocation_descriptor"] = serde_json::json!(descriptor);
    *source_proof = write(
        f.dir.path(),
        "static-long-site.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    f
}

#[test]
fn static_full_key_long_keeps_category2_local_and_non_oop_operand_maps() {
    let f = static_key_long_fixture("I", 0xac);
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert_eq!(out.methods[0].original_pcs, vec![0, 1, 2, 3, 6]);
    for map in &out.methods[0].reference_maps {
        assert_eq!(map.local_slots, vec![0, 3]);
    }
    let call = out.methods[0]
        .reference_maps
        .iter()
        .find(|m| m.pc == 3)
        .unwrap();
    assert_eq!(call.operand_values, vec![0, 2]);
    assert!(
        out.methods[0]
            .reference_maps
            .iter()
            .find(|m| m.pc == 6)
            .unwrap()
            .operand_values
            .is_empty()
    );
    assert!(out.assembly.contains("call boom_static_sigpoly_test\n"));
    assert!(!out.assembly.contains("_external_receiver"));
}

#[test]
fn long_on_a_virtual_key_is_still_rejected() {
    let f = rebind_fp_key(static_key_long_fixture("I", 0xac), 1);
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}

#[test]
fn special_long_occupies_one_argument_and_two_local_slots() {
    for (result, opcode) in [("V", 0xb1), ("I", 0xac), ("J", 0xad), ("D", 0xaf)] {
        let f = rebind_fp_key(
            static_key_fp_result_fixture("J", &[0x2a, 0x1f, 0x2d], 4, result, opcode),
            3,
        );
        let out = emit(&f.template, &f.definition, &f.plan).unwrap();
        assert_eq!(out.methods[0].original_pcs, [0, 1, 2, 3, 6]);
        let maps = &out.methods[0].reference_maps;
        assert!(maps.iter().all(|m| m.local_slots == [0, 3]));
        assert_eq!(
            maps.iter().find(|m| m.pc == 3).unwrap().operand_values,
            [0, 2]
        );
        assert!(
            maps.iter()
                .find(|m| m.pc == 6)
                .unwrap()
                .operand_values
                .is_empty()
        );
        assert_eq!(
            out.assembly
                .matches("call boom_static_sigpoly_test\n")
                .count(),
            1
        );
    }
}

#[test]
fn mixed_special_long_and_double_keep_the_member_tail() {
    let f = rebind_fp_key(
        static_key_fp_result_fixture("JD", &[0x2a, 0x1f, 0x29, 0x19, 5], 6, "J", 0xad),
        3,
    );
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    let call = out.methods[0]
        .reference_maps
        .iter()
        .find(|m| m.pc == 5)
        .unwrap();
    assert_eq!(call.local_slots, [0, 5]);
    assert_eq!(call.operand_values, [0, 3]);
}

#[test]
fn special_long_rejects_a_double_load_or_trailing_slot() {
    for loads in [[0x2a, 0x27, 0x2d], [0x2a, 0x20, 0x2d], [0x2a, 0x1f, 0x2c]] {
        let f = rebind_fp_key(static_key_fp_fixture("J", &loads, 4), 3);
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
}

fn static_key_fp_fixture(parameters: &str, loads: &[u8], max_slots: u16) -> Fixture {
    static_key_fp_result_fixture(parameters, loads, max_slots, "I", 0xac)
}

fn static_key_fp_result_fixture(
    parameters: &str,
    loads: &[u8],
    max_slots: u16,
    result: &str,
    return_op: u8,
) -> Fixture {
    let mut f = static_key_result_fixture("I", 0xac);
    let descriptor =
        format!("(Ljava/lang/Object;{parameters}Ljava/lang/invoke/MemberName;){result}");
    let mut bytes = f.template.input.class_file.read_verified().unwrap();
    replace_fixture_utf(
        &mut bytes,
        "(Ljava/lang/Object;ILjava/lang/invoke/MemberName;)I",
        &descriptor,
    );
    let at = bytes.len() - 13;
    assert_eq!(&bytes[at - 12..at], &[0, 0, 0, 19, 0, 3, 0, 3, 0, 0, 0, 7]);
    assert_eq!(&bytes[at..at + 4], &[0x2a, 0x1b, 0x2c, 0xb8]);
    let mut code = loads.to_vec();
    code.extend_from_slice(&[0xb8, bytes[at + 4], bytes[at + 5], return_op]);
    let tail = bytes[at + 7..].to_vec();
    bytes.truncate(at);
    bytes[at - 12..at - 8].copy_from_slice(&(12 + code.len() as u32).to_be_bytes());
    bytes[at - 8..at - 6].copy_from_slice(&max_slots.to_be_bytes());
    bytes[at - 6..at - 4].copy_from_slice(&max_slots.to_be_bytes());
    bytes[at - 4..at].copy_from_slice(&(code.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&code);
    bytes.extend_from_slice(&tail);
    rebind_fixture_capture(&mut f, &bytes);
    let Binding::StaticKeySignaturePolymorphic { source_proof, .. } = &mut f.plan.bindings[0]
    else {
        unreachable!()
    };
    let mut proof: serde_json::Value =
        serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
    proof["invocation_descriptor"] = serde_json::json!(descriptor);
    *source_proof = write(
        f.dir.path(),
        "static-fp-site.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    f
}

#[test]
fn static_full_key_fp_preserves_scalar_local_and_operand_maps() {
    for (parameter, loads, max_slots, member_local) in [
        ("F", [0x2a, 0x23, 0x2c], 3, 2),
        ("D", [0x2a, 0x27, 0x2d], 4, 3),
    ] {
        let f = static_key_fp_fixture(parameter, &loads, max_slots);
        let out = emit(&f.template, &f.definition, &f.plan).unwrap();
        assert_eq!(out.methods[0].original_pcs, vec![0, 1, 2, 3, 6]);
        for map in &out.methods[0].reference_maps {
            assert_eq!(map.local_slots, vec![0, member_local], "{parameter}");
        }
        let call = out.methods[0]
            .reference_maps
            .iter()
            .find(|map| map.pc == 3)
            .unwrap();
        assert_eq!(call.operand_values, vec![0, 2], "{parameter}");
        assert!(
            out.methods[0]
                .reference_maps
                .iter()
                .find(|map| map.pc == 6)
                .unwrap()
                .operand_values
                .is_empty()
        );
        assert!(out.assembly.contains("call boom_static_sigpoly_test\n"));
        assert!(!out.assembly.contains("_external_receiver"));
    }
}

#[test]
fn static_full_key_mixed_fp_long_keeps_logical_arguments_and_category2_slots() {
    let f = static_key_fp_fixture("FJD", &[0x2a, 0x23, 0x20, 0x18, 4, 0x19, 6], 7);
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert_eq!(out.methods[0].original_pcs, vec![0, 1, 2, 3, 5, 7, 10]);
    for map in &out.methods[0].reference_maps {
        assert_eq!(map.local_slots, vec![0, 6]);
    }
    assert_eq!(
        out.methods[0]
            .reference_maps
            .iter()
            .find(|map| map.pc == 7)
            .unwrap()
            .operand_values,
        vec![0, 4]
    );
    assert!(
        out.methods[0]
            .reference_maps
            .iter()
            .find(|map| map.pc == 10)
            .unwrap()
            .operand_values
            .is_empty()
    );
}

fn rebind_fp_key(mut f: Fixture, kind: u8) -> Fixture {
    let Binding::StaticKeySignaturePolymorphic {
        constant,
        holder,
        declared_slot,
        declaration_uid,
        label,
        source_proof,
    } = f.plan.bindings.remove(0)
    else {
        unreachable!()
    };
    let name = match kind {
        1 => "linkToVirtual",
        3 => "linkToSpecial",
        4 => "linkToInterface",
        _ => panic!("Unexpected fixture kind"),
    };
    let mut caller = f.template.input.class_file.read_verified().unwrap();
    replace_fixture_utf(&mut caller, "linkToStatic", name);
    rebind_fixture_capture(&mut f, &caller);
    let target = f
        .plan
        .original_types
        .iter_mut()
        .find(|ty| ty.runtime_type_id == holder)
        .unwrap();
    let mut bytes = target.class_file.read_verified().unwrap();
    replace_fixture_utf(&mut bytes, "linkToStatic", name);
    target.class_file = write(f.dir.path(), "OtherFpKey.class", &bytes);
    let mut proof: serde_json::Value =
        serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
    proof["source_signature_kind"] = serde_json::json!(kind);
    let source_proof = write(
        f.dir.path(),
        "other-fp-key.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    f.plan.bindings.push(if kind == 1 {
        Binding::StaticVirtualSignaturePolymorphic {
            constant,
            holder,
            declared_slot,
            declaration_uid,
            label,
            source_proof,
        }
    } else if kind == 4 {
        Binding::StaticInterfaceSignaturePolymorphic {
            constant,
            holder,
            declared_slot,
            declaration_uid,
            label,
            source_proof,
        }
    } else {
        Binding::StaticSpecialSignaturePolymorphic {
            constant,
            holder,
            declared_slot,
            declaration_uid,
            label,
            source_proof,
        }
    });
    f
}

#[test]
fn interface_key_preserves_explicit_receiver_and_long_result() {
    let f = rebind_fp_key(
        static_key_fp_result_fixture("", &[0x2a, 0x2b], 2, "J", 0xad),
        4,
    );
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert_eq!(out.methods[0].original_pcs, [0, 1, 2, 5]);
    let maps = &out.methods[0].reference_maps;
    assert_eq!(
        maps.iter().find(|m| m.pc == 2).unwrap().operand_values,
        [0, 1]
    );
    assert!(
        maps.iter()
            .find(|m| m.pc == 5)
            .unwrap()
            .operand_values
            .is_empty()
    );
    assert_eq!(
        out.assembly
            .matches("call boom_static_sigpoly_test\n")
            .count(),
        1
    );
    assert!(!out.assembly.contains("_external_receiver"));
    assert!(!out.runtime_admission_complete);
}

#[test]
fn interface_key_keeps_wide_slots_and_terminal_member() {
    for (result, opcode) in [
        ("V", 0xb1),
        ("I", 0xac),
        ("F", 0xae),
        ("D", 0xaf),
        ("Ljava/lang/Object;", 0xb0),
    ] {
        let f = rebind_fp_key(
            static_key_fp_result_fixture(
                "FJD",
                &[0x2a, 0x23, 0x20, 0x18, 4, 0x19, 6],
                7,
                result,
                opcode,
            ),
            4,
        );
        let out = emit(&f.template, &f.definition, &f.plan).unwrap();
        let call = out.methods[0]
            .reference_maps
            .iter()
            .find(|m| m.pc == 7)
            .unwrap();
        assert_eq!(call.local_slots, [0, 6]);
        assert_eq!(call.operand_values, [0, 4]);
    }
}

#[test]
fn interface_key_rejects_wrong_signature_evidence() {
    for (field, value) in [
        ("source_signature_kind", serde_json::json!(1)),
        ("source_opcode", serde_json::json!(185)),
        ("source_callsite_mode", serde_json::json!(4)),
        (
            "entry_point",
            serde_json::json!("boom_mhn_intrinsic_dispatch_interface"),
        ),
        (
            "invocation_descriptor",
            serde_json::json!("(Ljava/lang/Object;Ljava/lang/invoke/MemberName;)I"),
        ),
    ] {
        let mut f = rebind_fp_key(
            static_key_fp_result_fixture("", &[0x2a, 0x2b], 2, "J", 0xad),
            4,
        );
        let Binding::StaticInterfaceSignaturePolymorphic { source_proof, .. } =
            &mut f.plan.bindings[0]
        else {
            unreachable!()
        };
        let mut proof: serde_json::Value =
            serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
        proof[field] = value;
        *source_proof = write(
            f.dir.path(),
            "interface-bad-site.json",
            &serde_json::to_vec(&proof).unwrap(),
        );
        assert!(
            emit(&f.template, &f.definition, &f.plan).is_err(),
            "{field}"
        );
    }
}

#[test]
fn interface_key_rejects_subword_parameters_and_bad_wide_loads() {
    for (params, loads, slots) in [("B", [0x2a, 0x1b, 0x2c], 3), ("J", [0x2a, 0x27, 0x2d], 4)] {
        let f = rebind_fp_key(static_key_fp_fixture(params, &loads, slots), 4);
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
}

#[test]
fn static_fp_keys_keep_virtual_and_special_type_limits() {
    for (parameter, loads, max_slots, kind) in [
        ("F", [0x2a, 0x23, 0x2c], 3, 1),
        ("D", [0x2a, 0x27, 0x2d], 4, 1),
        ("F", [0x2a, 0x23, 0x2c], 3, 3),
    ] {
        let f = rebind_fp_key(static_key_fp_fixture(parameter, &loads, max_slots), kind);
        assert!(
            format!(
                "{:#}",
                emit(&f.template, &f.definition, &f.plan).err().unwrap()
            )
            .contains("exact F arguments only for kind2")
        );
    }
}

#[test]
fn special_double_argument_is_one_value_but_two_local_slots() {
    for (result, opcode) in [("V", 0xb1), ("I", 0xac), ("D", 0xaf)] {
        let f = rebind_fp_key(
            static_key_fp_result_fixture("D", &[0x2a, 0x27, 0x2d], 4, result, opcode),
            3,
        );
        let out = emit(&f.template, &f.definition, &f.plan).unwrap();
        assert!(out.assembly.contains("call boom_static_sigpoly_test\n"));
        let maps = &out.methods[0].reference_maps;
        assert!(maps.iter().all(|m| m.local_slots == [0, 3]));
        assert_eq!(
            maps.iter().find(|m| m.pc == 3).unwrap().operand_values,
            [0, 2]
        );
        assert!(
            maps.iter()
                .find(|m| m.pc == 6)
                .unwrap()
                .operand_values
                .is_empty()
        );
    }
}

#[test]
fn special_mixed_double_arguments_keep_the_terminal_member_name() {
    let f = rebind_fp_key(
        static_key_fp_result_fixture("DID", &[0x2a, 0x27, 0x1d, 0x18, 4, 0x19, 6], 7, "V", 0xb1),
        3,
    );
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    let call = out.methods[0]
        .reference_maps
        .iter()
        .find(|m| m.pc == 7)
        .unwrap();
    assert_eq!(call.local_slots, [0, 6]);
    assert_eq!(call.operand_values, [0, 4]);
}

#[test]
fn special_double_rejects_bad_loads_and_foreign_method_names() {
    for loads in [[0x2a, 0x28, 0x2d], [0x2a, 0x1b, 0x2d], [0x2a, 0x27, 0x2c]] {
        let f = rebind_fp_key(static_key_fp_fixture("D", &loads, 4), 3);
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
    let mut f = rebind_fp_key(static_key_fp_fixture("D", &[0x2a, 0x27, 0x2d], 4), 3);
    let mut caller = f.template.input.class_file.read_verified().unwrap();
    replace_fixture_utf(&mut caller, "linkToSpecial", "linkToStatic");
    rebind_fixture_capture(&mut f, &caller);
    let target = f
        .plan
        .original_types
        .iter_mut()
        .find(|t| t.runtime_type_id == 40001)
        .unwrap();
    let mut bytes = target.class_file.read_verified().unwrap();
    replace_fixture_utf(&mut bytes, "linkToSpecial", "linkToStatic");
    target.class_file = write(f.dir.path(), "WrongSpecial.class", &bytes);
    let error = emit(&f.template, &f.definition, &f.plan).err().unwrap();
    assert!(format!("{error:#}").contains("requires linkToSpecial"));
}

fn rebind_fixture_capture(f: &mut Fixture, bytes: &[u8]) {
    let path = f.dir.path();
    let class_file = write(path, "VirtualCaller.class", bytes);
    let capture = write(
        path,
        "virtual-capture.json",
        &serde_json::to_vec(&serde_json::json!({"class_file":class_file})).unwrap(),
    );
    let mut provenance: Provenance =
        serde_json::from_slice(&f.template.input.provenance.read_verified().unwrap()).unwrap();
    provenance.class_file_sha256 = class_file.digest.sha256.clone();
    provenance.capture_sha256 = capture.digest.sha256.clone();
    let provenance = write(
        path,
        "virtual-provenance.json",
        &serde_json::to_vec(&provenance).unwrap(),
    );
    f.template = derived_source::analyze_captured(
        &CapturedInput {
            class_file,
            capture,
            provenance,
        },
        &f.template.parent,
    )
    .unwrap();
    f.definition.template = f.template.key.clone();
    f.plan.template_key = f.template.key.clone();
    let mut domain: serde_json::Value =
        serde_json::from_slice(&f.plan.domain_contract.read_verified().unwrap()).unwrap();
    domain["template_key"] = serde_json::json!(f.template.key);
    f.plan.domain_contract = write(
        path,
        "virtual-domain.json",
        &serde_json::to_vec(&domain).unwrap(),
    );
}

fn virtual_caller(typed: bool) -> (Vec<u8>, u16) {
    dispatch_caller(typed, false)
}

fn dispatch_caller(typed: bool, interface: bool) -> (Vec<u8>, u16) {
    let mut cp = Cp(vec![]);
    let name = cp.utf("p/Generated");
    let this = cp.words(7, &[name]);
    let name = cp.utf("java/lang/Object");
    let parent = cp.words(7, &[name]);
    let run = cp.utf("identity");
    let desc = cp.utf(if typed {
        "(Lp/Native;Ljava/lang/Object;ILjava/lang/invoke/MemberName;)V"
    } else {
        "(Lp/Native;)Ljava/lang/Object;"
    });
    let code_attr = cp.utf("Code");
    let field = cp.utf("value");
    let field_type = cp.utf("Ljava/lang/Object;");
    let name = cp.utf("p/Native");
    let owner = cp.words(7, &[name]);
    let name = cp.utf("dispatch");
    let call_desc = cp.utf(if typed {
        "(Ljava/lang/Object;ILjava/lang/invoke/MemberName;)V"
    } else {
        "()Ljava/lang/Object;"
    });
    let nat = cp.words(12, &[name, call_desc]);
    let reference = cp.words(if interface { 11 } else { 10 }, &[owner, nat]);
    let mut code = if typed {
        vec![0x2a, 0x2b, 0x1c, 0x2d]
    } else {
        vec![0x2a]
    };
    code.extend([
        if interface { 0xb9 } else { 0xb6 },
        (reference >> 8) as u8,
        reference as u8,
    ]);
    if interface {
        assert!(!typed);
        code.extend([1, 0]);
    }
    code.push(if typed { 0xb1 } else { 0xb0 });
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
    for n in [0, 65, cp.0.len() as u16 + 1] {
        u2(&mut bytes, n);
    }
    for entry in cp.0 {
        bytes.extend(entry);
    }
    for n in [
        0x21, this, parent, 0, 1, 0x18, field, field_type, 0, 1, 9, run, desc, 1, code_attr,
    ] {
        u2(&mut bytes, n);
    }
    u4(&mut bytes, 12 + code.len() as u32);
    u2(&mut bytes, 4);
    u2(&mut bytes, 4);
    u4(&mut bytes, code.len() as u32);
    bytes.extend(code);
    for n in [0, 0, 0] {
        u2(&mut bytes, n);
    }
    (bytes, reference)
}

fn virtual_fixture(typed: bool) -> Fixture {
    let mut f = static_sigpoly_fixture(0xb8, false, true);
    let (bytes, constant) = virtual_caller(typed);
    rebind_fixture_capture(&mut f, &bytes);
    let descriptor = if typed {
        "(Ljava/lang/Object;ILjava/lang/invoke/MemberName;)V"
    } else {
        "()Ljava/lang/Object;"
    };
    if !typed {
        let mut cp = Cp(vec![]);
        let n = cp.utf("p/Native");
        let this = cp.words(7, &[n]);
        let n = cp.utf("java/lang/Object");
        let parent = cp.words(7, &[n]);
        let name = cp.utf("dispatch");
        let desc = cp.utf(descriptor);
        let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
        for n in [0, 65, cp.0.len() as u16 + 1] {
            u2(&mut bytes, n);
        }
        for entry in cp.0 {
            bytes.extend(entry);
        }
        for n in [0x421, this, parent, 0, 0, 1, 0x401, name, desc, 0, 0] {
            u2(&mut bytes, n);
        }
        f.plan
            .original_types
            .iter_mut()
            .find(|t| t.runtime_type_id == 40001)
            .unwrap()
            .class_file = write(f.dir.path(), "AbstractNative.class", &bytes);
    }
    let proof=write(f.dir.path(),"virtual-source.json",&serde_json::to_vec(&serde_json::json!({
        "declaration_uid":77,"symbolic_owner":40001,"receiver_constraint":40001,
        "invocation_descriptor":descriptor,"source_opcode":182,"label":"boom_virtual_dispatch_test",
        "complete_ordinary_virtual_dispatch":true,"all_concrete_target_entry_and_body_sources_provided":true,
        "abstract_declaration_called_directly":false})).unwrap());
    f.plan.bindings = vec![if typed {
        Binding::SignaturePolymorphic {
            constant,
            holder: 40001,
            declared_slot: 0,
            declaration_uid: 77,
            label: "boom_virtual_dispatch_test".into(),
            source_proof: proof,
        }
    } else {
        Binding::NormalVirtual {
            constant,
            holder: 40001,
            declared_slot: 0,
            declaration_uid: 77,
            label: "boom_virtual_dispatch_test".into(),
            source_proof: proof,
        }
    }];
    f
}

#[test]
fn abstract_virtual_declaration_uses_full_dispatcher_not_a_body() {
    let f = virtual_fixture(false);
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly.contains("call boom_virtual_dispatch_test\n"));
    assert!(!out.assembly.contains("call boom_m77"));
    assert!(out.assembly.contains("_external_receiver"));
}

#[test]
fn ordinary_virtual_rejects_incomplete_dispatch_source() {
    let mut f = virtual_fixture(false);
    if let Binding::NormalVirtual { source_proof, .. } = &mut f.plan.bindings[0] {
        let mut proof: serde_json::Value =
            serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
        proof["all_concrete_target_entry_and_body_sources_provided"] = serde_json::json!(false);
        *source_proof = write(
            f.dir.path(),
            "missing-virtual-target.json",
            &serde_json::to_vec(&proof).unwrap(),
        );
    }
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}

#[test]
fn original_instance_sigpoly_already_preserves_i_void_and_receiver() {
    let f = virtual_fixture(true);
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly.contains("call boom_virtual_dispatch_test\n"));
    assert!(out.assembly.contains("_external_receiver"));
    assert_eq!(out.methods[0].reference_maps[0].local_slots, vec![0, 1, 3]);
    assert!(
        out.methods[0]
            .reference_maps
            .iter()
            .find(|m| m.pc == 7)
            .unwrap()
            .operand_values
            .is_empty()
    );
}

fn special_result_fixture(result: &str, opcode: u8) -> Fixture {
    let mut f = static_sigpoly_result_fixture(result, opcode);
    let Binding::StaticSignaturePolymorphic {
        constant,
        holder,
        declared_slot,
        declaration_uid,
        label,
        source_proof,
    } = f.plan.bindings.remove(0)
    else {
        unreachable!()
    };
    let mut proof: serde_json::Value =
        serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
    proof
        .as_object_mut()
        .unwrap()
        .remove("source_callsite_mode");
    proof["source_signature_kind"] = serde_json::json!(3);
    proof["entry_point"] = serde_json::json!("boom_mhn_intrinsic_signature_invoke");
    let source_proof = write(
        f.dir.path(),
        "special-result-site.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    f.plan
        .bindings
        .push(Binding::StaticSpecialSignaturePolymorphic {
            constant,
            holder,
            declared_slot,
            declaration_uid,
            label,
            source_proof,
        });
    f
}

#[test]
fn static_special_exact_i_uses_original_ireturn_without_oop_result() {
    let f = special_result_fixture("I", 0xac);
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly.contains("call boom_static_sigpoly_test\n"));
    assert!(!out.assembly.contains("_external_receiver"));
    assert!(out.methods[0].descriptor.ends_with(")I"));
    assert_eq!(out.methods[0].reference_maps[0].local_slots, vec![0, 2]);
    assert!(
        out.methods[0]
            .reference_maps
            .iter()
            .find(|m| m.pc == 6)
            .unwrap()
            .operand_values
            .is_empty()
    );
}

#[test]
fn special_double_returns_a_non_reference_from_the_exact_link_to_special_site() {
    let mut f = special_result_fixture("D", 0xaf);
    let mut caller = f.template.input.class_file.read_verified().unwrap();
    replace_fixture_utf(&mut caller, "p/Native", "java/lang/invoke/MethodHandle");
    replace_fixture_utf(&mut caller, "dispatch", "linkToSpecial");
    rebind_fixture_capture(&mut f, &caller);
    let target = f
        .plan
        .original_types
        .iter_mut()
        .find(|t| t.runtime_type_id == 40001)
        .unwrap();
    let mut bytes = target.class_file.read_verified().unwrap();
    replace_fixture_utf(&mut bytes, "p/Native", "java/lang/invoke/MethodHandle");
    replace_fixture_utf(&mut bytes, "dispatch", "linkToSpecial");
    target.class_file = write(f.dir.path(), "SpecialMethodHandle.class", &bytes);
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.methods[0].descriptor.ends_with(")D"));
    assert!(out.assembly.contains("call boom_static_sigpoly_test\n"));
    assert!(!out.assembly.contains("_external_receiver"));
    let end = out.methods[0]
        .reference_maps
        .iter()
        .find(|m| m.pc == 6)
        .unwrap();
    assert_eq!(end.local_slots, vec![0, 2]);
    assert!(end.operand_values.is_empty());
}

#[test]
fn virtual_key_does_not_accept_a_special_double_return() {
    let f = virtual_result_fixture("D", 0xaf);
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}

#[test]
fn special_key_does_not_widen_other_scalar_results_or_foreign_declarations() {
    for (descriptor, opcode) in [
        ("Z", 0xac),
        ("B", 0xac),
        ("C", 0xac),
        ("S", 0xac),
        ("J", 0xad),
        ("F", 0xae),
        ("D", 0xaf),
    ] {
        let f = special_result_fixture(descriptor, opcode);
        assert!(
            emit(&f.template, &f.definition, &f.plan).is_err(),
            "{descriptor}"
        );
    }
}

fn retain_object_array(f: &mut Fixture) {
    let component = &f.plan.original_types[0];
    let proof = serde_json::json!({
        "verified": true,
        "schema": "source_bound_retained_original_reference_array_v1",
        "source_epoch": f.template.parent.source_epoch,
        "retained_arrays": [{"descriptor":"[Ljava/lang/Object;",
            "runtime_type_id":58257,"component_type_id":40000,
            "kind":2,"shift":3,"dimensions":1,"reference_array":true,
            "loader":"bootstrap","module":"java.base",
            "metadata_pointer":"boom_t58257","ordinary_LOUT":null}],
        "original_component_Class":{"id":40000,"name":"java/lang/Object",
            "origin":{"loader":"bootstrap","source_id":"jdk:java.base",
                "sha256":component.class_file.digest.sha256}}
    });
    f.plan.retained_arrays.push(RetainedArray {
        descriptor: "[Ljava/lang/Object;".into(),
        runtime_type_id: 58257,
        component_type_id: 40000,
        source_proof: write(
            f.dir.path(),
            "original-array.json",
            &serde_json::to_vec(&proof).unwrap(),
        ),
        metadata_pointer: "/retained_arrays/0".into(),
        loader_resolution: None,
    });
}

#[test]
fn retained_array_load_uses_original_covariant_runtime_and_root_maps() {
    let mut f = fixture(
        "([Ljava/lang/Object;)Ljava/lang/Object;",
        &[0x2a, 3, 0x32, 0xb0],
        None,
    );
    retain_object_array(&mut f);
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly.contains("call boom_covariant_array\n"));
    assert!(out.assembly.contains("lea r8, boom_runtime_type_map\n"));
    assert!(!out.assembly.contains("call boom_reference_array_load\n"));
    assert_eq!(
        out.methods[0]
            .reference_maps
            .iter()
            .find(|m| m.pc == 2)
            .unwrap()
            .operand_values,
        vec![0]
    );
    assert!(
        out.inputs
            .iter()
            .any(|i| i.digest.sha256 == f.plan.retained_arrays[0].source_proof.digest.sha256)
    );
}

fn array_store_fixture(name: &str, descriptor: &str, code: &[u8]) -> Fixture {
    let mut f = fixture("()I", &[3, 0xac], None);
    let mut cp = Cp(vec![]);
    let n = cp.utf("p/Generated");
    let this = cp.words(7, &[n]);
    let n = cp.utf("java/lang/Object");
    let parent = cp.words(7, &[n]);
    let name = cp.utf(name);
    let descriptor = cp.utf(descriptor);
    let attr = cp.utf("Code");
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
    for n in [0, 65, cp.0.len() as u16 + 1] {
        u2(&mut bytes, n);
    }
    for row in cp.0 {
        bytes.extend(row);
    }
    for n in [0x21, this, parent, 0, 0, 1, 8, name, descriptor, 1, attr] {
        u2(&mut bytes, n);
    }
    u4(&mut bytes, 12 + code.len() as u32);
    u2(&mut bytes, 3);
    u2(&mut bytes, 2);
    u4(&mut bytes, code.len() as u32);
    bytes.extend(code);
    for n in [0, 0, 0] {
        u2(&mut bytes, n);
    }
    rebind_fixture_capture(&mut f, &bytes);
    f.definition.fields.clear();
    retain_object_array(&mut f);
    f
}

#[test]
fn source_named_static_entries_use_existing_aastore_and_precise_reference_maps() {
    for name in ["collector", "collectReferences", "sourceNamedEntry"] {
        let f = array_store_fixture(
            name,
            "([Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;",
            &[0x2a, 3, 0x2b, 0x53, 0x2a, 0xb0],
        );
        let out = emit(&f.template, &f.definition, &f.plan).unwrap();
        assert_eq!(out.methods[0].name, name);
        assert!(out.assembly.contains(&format!("method={name}(")));
        assert!(out.assembly.contains("mov r9d, 2\n"));
        assert!(out.assembly.contains("call boom_covariant_array\n"));
        assert!(!out.assembly.contains("call boom_reference_array_store\n"));
        let store = out.methods[0]
            .reference_maps
            .iter()
            .find(|m| m.pc == 3)
            .unwrap();
        assert_eq!(store.local_slots, vec![0, 1]);
        assert_eq!(store.operand_values, vec![0, 2]);
        assert!(out.assembly.contains("mov DWORD PTR [r10+4], 3\n"));
        assert!(out.assembly.contains("mov DWORD PTR [r10+8], 550001\n"));
    }
}

#[test]
fn aastore_rejects_nonarray_receiver_reference_index_and_integer_value() {
    for (descriptor, code) in [
        (
            "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;",
            vec![0x2a, 3, 0x2b, 0x53, 0x2a, 0xb0],
        ),
        (
            "([Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;",
            vec![0x2a, 0x2b, 0x2b, 0x53, 0x2a, 0xb0],
        ),
        (
            "([Ljava/lang/Object;I)Ljava/lang/Object;",
            vec![0x2a, 3, 0x1b, 0x53, 0x2a, 0xb0],
        ),
    ] {
        let f = array_store_fixture("arbitraryStaticEntry", descriptor, &code);
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
}

#[test]
fn retained_array_length_and_array_to_object_keep_stable_identity() {
    let mut f = fixture("([Ljava/lang/Object;)I", &[0x2a, 0xbe, 0xac], None);
    retain_object_array(&mut f);
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly.contains("call boom_typed_array_length\n"));
    let env = Environment::new(&f.template, &f.definition, &f.plan).unwrap();
    let array = env
        .ty(&symbolic::JavaType::field("[Ljava/lang/Object;").unwrap())
        .unwrap();
    assert_eq!(array, Type::MetadataReference(58257));
    assert!(env.assignable(array, Type::LinkedObject(40000)).unwrap());
    assert!(!env.assignable(Type::LinkedObject(40000), array).unwrap());
    let caller = ClassFile::parse(&f.template.input.class_file.read_verified().unwrap()).unwrap();
    let array_id = f.plan.retained_arrays[0].runtime_type_id as usize;
    assert_eq!(
        env.typed_array(
            &ClassFile::parse(&f.template.input.class_file.read_verified().unwrap()).unwrap(),
            "[Ljava/lang/Object;",
            1
        )
        .unwrap(),
        (array_id, Type::MetadataReference(array_id))
    );
    assert!(env.typed_array(&caller, "[Ljava/lang/Object;", 2).is_err());
    assert!(env.typed_array(&caller, "[Ljava/lang/String;", 1).is_err());
}

#[test]
fn retained_array_rejects_wrong_kind_loader_epoch_component_or_metadata() {
    for (pointer, value) in [
        ("/source_epoch", serde_json::json!("other-epoch")),
        ("/retained_arrays/0/kind", serde_json::json!(0)),
        ("/retained_arrays/0/shift", serde_json::json!(0)),
        (
            "/retained_arrays/0/loader",
            serde_json::json!("application"),
        ),
        (
            "/retained_arrays/0/metadata_pointer",
            serde_json::json!("boom_t40000"),
        ),
        (
            "/retained_arrays/0/component_type_id",
            serde_json::json!(40001),
        ),
        (
            "/original_component_Class/origin/sha256",
            serde_json::json!("0".repeat(64)),
        ),
    ] {
        let mut f = fixture("([Ljava/lang/Object;)I", &[0x2a, 0xbe, 0xac], None);
        retain_object_array(&mut f);
        let mut proof: serde_json::Value = serde_json::from_slice(
            &f.plan.retained_arrays[0]
                .source_proof
                .read_verified()
                .unwrap(),
        )
        .unwrap();
        *proof.pointer_mut(pointer).unwrap() = value;
        f.plan.retained_arrays[0].source_proof = write(
            f.dir.path(),
            "wrong-array.json",
            &serde_json::to_vec(&proof).unwrap(),
        );
        assert!(
            emit(&f.template, &f.definition, &f.plan).is_err(),
            "{pointer}"
        );
    }
}

#[test]
fn retained_array_rejects_identity_collision_and_uncovered_shapes() {
    for mode in 0..5 {
        let mut f = fixture("([Ljava/lang/Object;)I", &[0x2a, 0xbe, 0xac], None);
        retain_object_array(&mut f);
        match mode {
            0 => f.plan.retained_arrays[0].runtime_type_id = f.definition.runtime_type_id,
            1 => f.plan.retained_arrays[0].runtime_type_id = 40000,
            2 => f
                .plan
                .retained_arrays
                .push(f.plan.retained_arrays[0].clone()),
            3 => f.plan.retained_arrays[0].descriptor = "[I".into(),
            _ => f.plan.retained_arrays[0].descriptor = "[[Ljava/lang/Object;".into(),
        }
        assert!(
            emit(&f.template, &f.definition, &f.plan).is_err(),
            "mode{mode}"
        );
    }
}

#[test]
fn array_load_rejects_nonarray_receiver_and_reference_index() {
    for (descriptor, code) in [
        (
            "(Ljava/lang/Object;)Ljava/lang/Object;",
            &[0x2a, 3, 0x32, 0xb0][..],
        ),
        (
            "([Ljava/lang/Object;)Ljava/lang/Object;",
            &[0x2a, 1, 0x32, 0xb0][..],
        ),
    ] {
        let mut f = fixture(descriptor, code, None);
        retain_object_array(&mut f);
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
}

fn exact_array_fixture() -> Fixture {
    let mut f = fixture("()I", &[3, 0xac], None);
    let mut cp = Cp(vec![]);
    let name = cp.utf("java/lang/invoke/MethodHandle");
    let this = cp.words(7, &[name]);
    let name = cp.utf("java/lang/Object");
    let parent = cp.words(7, &[name]);
    let name = cp.utf("invokeExact");
    let desc = cp.utf("([Ljava/lang/Object;)Ljava/lang/Object;");
    let attr = cp.utf("RuntimeVisibleAnnotations");
    let annotation = cp.utf("Ljava/lang/invoke/MethodHandle$PolymorphicSignature;");
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
    for n in [0, 65, cp.0.len() as u16 + 1] {
        u2(&mut bytes, n);
    }
    for entry in cp.0 {
        bytes.extend(entry);
    }
    for n in [0x21, this, parent, 0, 0, 1, 0x191, name, desc, 1, attr] {
        u2(&mut bytes, n);
    }
    u4(&mut bytes, 6);
    for n in [1, annotation, 0, 0] {
        u2(&mut bytes, n);
    }
    f.plan.original_types.push(OriginalType {
        runtime_type_id: 40001,
        class_file: write(f.dir.path(), "MethodHandle.class", &bytes),
    });
    let mut cp = Cp(vec![]);
    let name = cp.utf("p/Generated");
    let this = cp.words(7, &[name]);
    let name = cp.utf("java/lang/Object");
    let parent = cp.words(7, &[name]);
    let name = cp.utf("run");
    let descriptor =
        cp.utf("(Ljava/lang/invoke/MethodHandle;[Ljava/lang/Object;)Ljava/lang/Object;");
    let attr = cp.utf("Code");
    let target = cp.utf("java/lang/invoke/MethodHandle");
    let owner = cp.words(7, &[target]);
    let target = cp.utf("invokeExact");
    let desc = cp.utf("([Ljava/lang/Object;)Ljava/lang/Object;");
    let nt = cp.words(12, &[target, desc]);
    let constant = cp.words(10, &[owner, nt]);
    let code = [
        0x2a,
        0x2b,
        0xb6,
        (constant >> 8) as u8,
        constant as u8,
        0xb0,
    ];
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
    for n in [0, 65, cp.0.len() as u16 + 1] {
        u2(&mut bytes, n);
    }
    for entry in cp.0 {
        bytes.extend(entry);
    }
    for n in [0x21, this, parent, 0, 0, 1, 8, name, descriptor, 1, attr] {
        u2(&mut bytes, n);
    }
    u4(&mut bytes, 18);
    u2(&mut bytes, 2);
    u2(&mut bytes, 2);
    u4(&mut bytes, 6);
    bytes.extend(code);
    for n in [0, 0, 0] {
        u2(&mut bytes, n);
    }
    rebind_fixture_capture(&mut f, &bytes);
    f.definition.fields.clear();
    retain_object_array(&mut f);
    let proof = write(
        f.dir.path(),
        "exact-call.json",
        &serde_json::to_vec(&serde_json::json!({
        "declaration_uid":77,"invocation_descriptor":"([Ljava/lang/Object;)Ljava/lang/Object;",
        "source_opcode":182,"source_callsite_mode":1,"label":"boom_exact_array_test",
        "entry_point":"boom_mhn_invoke_exact_external"}))
        .unwrap(),
    );
    f.plan.bindings = vec![Binding::ExactSignaturePolymorphic {
        constant,
        holder: 40001,
        declared_slot: 0,
        declaration_uid: 77,
        label: "boom_exact_array_test".into(),
        source_proof: proof,
    }];
    f
}

#[test]
fn invoke_exact_preserves_original_array_type_receiver_and_reference_maps() {
    let f = exact_array_fixture();
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly.contains("call boom_exact_array_test\n"));
    assert!(!out.assembly.contains("call boom_m77\n"));
    assert!(out.assembly.contains("_external_receiver"));
    assert_eq!(out.methods[0].reference_maps[0].local_slots, vec![0, 1]);
    assert_eq!(
        out.methods[0]
            .reference_maps
            .iter()
            .find(|m| m.pc == 2)
            .unwrap()
            .operand_values,
        vec![0, 1]
    );
}

#[test]
fn invoke_exact_rejects_basic_mode_wrong_opcode_or_provider() {
    for (key, value) in [
        ("source_callsite_mode", serde_json::json!(2)),
        ("source_opcode", serde_json::json!(184)),
        (
            "entry_point",
            serde_json::json!("boom_mhn_intrinsic_signature_invoke"),
        ),
        (
            "invocation_descriptor",
            serde_json::json!("(Ljava/lang/Object;)Ljava/lang/Object;"),
        ),
    ] {
        let mut f = exact_array_fixture();
        if let Binding::ExactSignaturePolymorphic { source_proof, .. } = &mut f.plan.bindings[0] {
            let mut proof: serde_json::Value =
                serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
            proof[key] = value;
            *source_proof = write(
                f.dir.path(),
                "wrong-exact-call.json",
                &serde_json::to_vec(&proof).unwrap(),
            );
        }
        assert!(emit(&f.template, &f.definition, &f.plan).is_err(), "{key}");
    }
}

fn nonbootstrap_array_fixture() -> Fixture {
    in_application(exact_array_fixture())
}

fn in_application(mut f: Fixture) -> Fixture {
    let mut provenance = f.template.provenance.clone();
    provenance.loader = "application".into();
    provenance.module = "named.module".into();
    f.template.input.provenance = write(
        f.dir.path(),
        "application-provenance.json",
        &serde_json::to_vec(&provenance).unwrap(),
    );
    f.template = derived_source::analyze_captured(&f.template.input, &f.template.parent).unwrap();
    f.definition.loader = provenance.loader.clone();
    f.definition.template = f.template.key.clone();
    f.plan.template_key = f.template.key.clone();
    let mut domain: serde_json::Value =
        serde_json::from_slice(&f.plan.domain_contract.read_verified().unwrap()).unwrap();
    domain["template_key"] = serde_json::json!(f.template.key);
    domain["loader"] = serde_json::json!(provenance.loader);
    domain["module"] = serde_json::json!(provenance.module);
    f.plan.domain_contract = write(
        f.dir.path(),
        "application-domain.json",
        &serde_json::to_vec(&domain).unwrap(),
    );
    f
}

fn retain_primitive(f: &mut Fixture, desc: &str, marker: u32, tag: u32, shift: u32) {
    let id = 51000 + marker;
    let component = 61000 + marker;
    let proof = serde_json::json!({
        "verified":true, "schema":"source_bound_retained_primitive_array_v1",
        "source_epoch": f.template.parent.source_epoch,
        "primitive_component":{"id":component, "kind":0, "marker_flags":marker,
            "name":&desc[1..], "defining_loader":"bootstrap", "parent_component":null},
        "row":{"descriptor":desc, "runtime_type_id":id, "component_type_id":component,
            "dimensions":1, "reference_array":false, "primitive_tag":tag,
            "kind":1, "shift":shift, "loader":"bootstrap", "module":"java.base",
            "loader_slot":0, "module_slot":0, "ordinary_LOUT":null,
            "metadata_pointer":format!("boom_t{id}")}
    });
    f.plan.retained_arrays.push(RetainedArray {
        descriptor: desc.into(),
        runtime_type_id: id,
        component_type_id: component,
        source_proof: write(
            f.dir.path(),
            &format!("primitive-{marker}.json"),
            &serde_json::to_vec(&proof).unwrap(),
        ),
        metadata_pointer: "/row".into(),
        loader_resolution: None,
    });
}

#[test]
fn primitive_array_descriptors_use_exact_stack_types_and_original_class_ids() {
    use numeric::ArrayKind as K;
    for (desc, kind, marker, tag, shift) in [
        ("[Z", K::Boolean, 0, 260, 0),
        ("[B", K::Byte, 1, 264, 0),
        ("[C", K::Char, 2, 261, 1),
        ("[S", K::Short, 3, 265, 1),
        ("[I", K::Int, 4, 266, 2),
        ("[J", K::Long, 5, 267, 3),
        ("[F", K::Float, 6, 262, 2),
        ("[D", K::Double, 7, 263, 3),
    ] {
        let mut f = fixture(&format!("({desc}){desc}"), &[0x2a, 0xb0], None);
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
        retain_primitive(&mut f, desc, marker, tag, shift);
        let env = Environment::new(&f.template, &f.definition, &f.plan).unwrap();
        let ty = Type::Array(kind);
        assert_eq!(env.array_type(desc).unwrap(), (51000 + marker as usize, ty));
        assert!(env.is_array(ty).unwrap());
        assert_eq!(env.array_component(ty).unwrap(), None);
        assert!(env.assignable(ty, Type::LinkedObject(40000)).unwrap());
        assert!(
            !env.is_array(Type::MetadataReference(51000 + marker as usize))
                .unwrap()
        );
        let out = emit(&f.template, &f.definition, &f.plan).unwrap();
        assert!(out.inputs.contains(&f.plan.retained_arrays[0].source_proof));
        assert_eq!(out.methods[0].reference_maps[0].local_slots, vec![0]);
    }
}

#[test]
fn primitive_array_access_and_covariance_do_not_confuse_bytes_chars_or_references() {
    for (opcode, pass) in [(0x33, true), (0x34, false), (0x32, false)] {
        let mut f = fixture("([B)I", &[0x2a, 3, opcode, 0xac], None);
        retain_primitive(&mut f, "[B", 1, 264, 0);
        assert_eq!(emit(&f.template, &f.definition, &f.plan).is_ok(), pass);
    }
    let mut f = fixture("([B)[C", &[0x2a, 0xb0], None);
    retain_primitive(&mut f, "[B", 1, 264, 0);
    retain_primitive(&mut f, "[C", 2, 261, 1);
    retain_object_array(&mut f);
    let env = Environment::new(&f.template, &f.definition, &f.plan).unwrap();
    let byte = env.array_type("[B").unwrap().1;
    let objects = env.array_type("[Ljava/lang/Object;").unwrap().1;
    assert!(!env.assignable(byte, objects).unwrap());
    assert!(!env.assignable(objects, byte).unwrap());
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}

#[test]
fn primitive_array_rejects_wrong_layout_component_and_loader() {
    for (path, value) in [
        ("/row/shift", serde_json::json!(0)),
        ("/row/primitive_tag", serde_json::json!(264)),
        ("/row/module_slot", serde_json::json!(44)),
        ("/row/loader", serde_json::json!("vanilla-application")),
        ("/primitive_component/name", serde_json::json!("B")),
        ("/primitive_component/marker_flags", serde_json::json!(1)),
        ("/primitive_component/id", serde_json::json!(40000)),
    ] {
        let mut f = fixture("([C)[C", &[0x2a, 0xb0], None);
        retain_primitive(&mut f, "[C", 2, 261, 1);
        let a = &mut f.plan.retained_arrays[0];
        let mut proof: serde_json::Value =
            serde_json::from_slice(&a.source_proof.read_verified().unwrap()).unwrap();
        *proof.pointer_mut(path).unwrap() = value;
        a.source_proof = write(
            f.dir.path(),
            "wrong-array.json",
            &serde_json::to_vec(&proof).unwrap(),
        );
        assert!(emit(&f.template, &f.definition, &f.plan).is_err(), "{path}");
    }
}

#[test]
fn application_array_requires_exact_original_component_and_loader_resolution() {
    let mut f = in_application(fixture(
        "([Lp/Item;)Ljava/lang/Object;",
        &[0x2a, 3, 0x32, 0xb0],
        None,
    ));
    let file = write(
        f.dir.path(),
        "Item.class",
        &class(
            "p/Item",
            "java/lang/Object",
            "run",
            "()I",
            &[3, 0xac],
            false,
        ),
    );
    f.plan.original_types.push(OriginalType {
        runtime_type_id: 40001,
        class_file: file.clone(),
    });
    let proof = serde_json::json!({
        "verified":true, "schema":"source_bound_retained_application_array_v1",
        "source_epoch":f.template.parent.source_epoch,
        "row":{"descriptor":"[Lp/Item;", "runtime_type_id":83000, "component_type_id":40001,
            "kind":2,"shift":3,"dimensions":1,"reference_array":true,"ordinary_LOUT":null,
            "metadata_pointer":"boom_t83000","loader":"vanilla-application","module":"<unnamed>",
            "loader_slot":2,"module_slot":44},
        "component_module":{"id":44,"loader":2,"name":null},
        "original_component_Class":{"id":40001,"name":"p/Item",
            "origin":{"source_id":"some.jar","loader":"vanilla-application","jar_entry":"p/Item.class",
                "binary_name":"p.Item","sha256":file.digest.sha256}}
    });
    for (path, value) in [
        ("", serde_json::Value::Null),
        ("/component_module/id", serde_json::json!(66)),
        (
            "/original_component_Class/origin/loader",
            serde_json::json!("bootstrap"),
        ),
        (
            "/original_component_Class/origin/jar_entry",
            serde_json::json!("p/Other.class"),
        ),
        (
            "/original_component_Class/origin/sha256",
            serde_json::json!("0".repeat(64)),
        ),
        ("/row/component_type_id", serde_json::json!(40000)),
    ] {
        let mut v = proof.clone();
        if !path.is_empty() {
            *v.pointer_mut(path).unwrap() = value;
        }
        let src = write(
            f.dir.path(),
            "app-array.json",
            &serde_json::to_vec(&v).unwrap(),
        );
        f.plan.retained_arrays = vec![RetainedArray {
            descriptor: "[Lp/Item;".into(),
            runtime_type_id: 83000,
            component_type_id: 40001,
            source_proof: src.clone(),
            metadata_pointer: "/row".into(),
            loader_resolution: None,
        }];
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
        let dep = serde_json::json!({"verified":true,"schema":"source_bound_application_reference_dependency_v1",
            "source_epoch":f.template.parent.source_epoch, "capture_sha256":f.template.input.capture.digest.sha256,
            "class_file_sha256":f.template.input.class_file.digest.sha256,
            "lookup_host_sha256":f.template.provenance.lookup_host.digest.sha256,
            "initiating_loader":"application","initiating_module":"named.module","descriptor":"[Lp/Item;",
            "runtime_type_id":83000,"component_type_id":40001,
            "resolved_loader":"vanilla-application","resolved_module":"<unnamed>","array_source_proof":src});
        f.plan.retained_arrays[0].loader_resolution = Some(write(
            f.dir.path(),
            "dep.json",
            &serde_json::to_vec(&dep).unwrap(),
        ));
        let compiled = emit(&f.template, &f.definition, &f.plan);
        assert_eq!(
            compiled.is_ok(),
            path.is_empty(),
            "{path} {:?}",
            compiled.err()
        );
    }
}

#[test]
fn nonbootstrap_array_resolution_is_explicit_and_capture_bound() {
    let mut f = nonbootstrap_array_fixture();
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    let array = &f.plan.retained_arrays[0];
    let proof = serde_json::json!({"verified":true,
        "schema":"source_bound_bootstrap_reference_dependency_v1","source_epoch":f.template.parent.source_epoch,
        "capture_sha256":f.template.input.capture.digest.sha256,"class_file_sha256":f.template.input.class_file.digest.sha256,
        "lookup_host_sha256":f.template.provenance.lookup_host.digest.sha256,"initiating_loader":"application","initiating_module":"named.module",
        "descriptor":array.descriptor,"runtime_type_id":array.runtime_type_id,"component_type_id":array.component_type_id,
        "resolved_loader":"bootstrap","resolved_module":"java.base","array_source_proof":array.source_proof});
    f.plan.retained_arrays[0].loader_resolution = Some(write(
        f.dir.path(),
        "array-resolution.json",
        &serde_json::to_vec(&proof).unwrap(),
    ));
    assert!(emit(&f.template, &f.definition, &f.plan).is_ok());
    for (key, value) in [
        ("capture_sha256", serde_json::json!("0".repeat(64))),
        ("initiating_loader", serde_json::json!("platform")),
        ("resolved_loader", serde_json::json!("application")),
    ] {
        let mut wrong = proof.clone();
        wrong[key] = value;
        f.plan.retained_arrays[0].loader_resolution = Some(write(
            f.dir.path(),
            "wrong-resolution.json",
            &serde_json::to_vec(&wrong).unwrap(),
        ));
        assert!(emit(&f.template, &f.definition, &f.plan).is_err(), "{key}");
    }
}

#[test]
fn emission_revalidates_explicit_definition_name_without_rewriting_raw_class() {
    let mut f = fixture("()I", &[3, 0xac], None);
    let class_file = write(
        f.dir.path(),
        "NamedCaller.class",
        &class(
            "InjectedInvoker",
            "java/lang/Object",
            "run",
            "()I",
            &[3, 0xac],
            false,
        ),
    );
    let capture = write(
        f.dir.path(),
        "named-capture.json",
        &serde_json::to_vec(&serde_json::json!({
        "class_file":class_file,"name":{"text":"p/Host$$InjectedInvoker"}}))
        .unwrap(),
    );
    let mut provenance = f.template.provenance.clone();
    provenance.definition_flags = 3;
    provenance.class_file_sha256 = class_file.digest.sha256.clone();
    provenance.capture_sha256 = capture.digest.sha256.clone();
    let proof=write(f.dir.path(),"named-source.json",&serde_json::to_vec(&serde_json::json!({
        "verified":true,"schema":"captured_hidden_definition_name_v1","source_epoch":f.template.parent.source_epoch,
        "parent_seal_sha256":f.template.parent.source_seal.digest.sha256,"class_file_sha256":class_file.digest.sha256,
        "capture_sha256":capture.digest.sha256,"lookup_host_sha256":provenance.lookup_host.digest.sha256,"definition_flags":3,
        "raw_class_name":"InjectedInvoker","requested_binary_name":"p/Host$$InjectedInvoker"})).unwrap());
    let input = CapturedInput {
        class_file,
        capture,
        provenance: write(
            f.dir.path(),
            "named-provenance.json",
            &serde_json::to_vec(&provenance).unwrap(),
        ),
    };
    f.template =
        derived_source::analyze_captured_named(&input, &f.template.parent, &proof).unwrap();
    f.definition.template = f.template.key.clone();
    f.plan.template_key = f.template.key.clone();
    let mut domain: serde_json::Value =
        serde_json::from_slice(&f.plan.domain_contract.read_verified().unwrap()).unwrap();
    domain["template_key"] = serde_json::json!(f.template.key);
    domain["definition_flags"] = serde_json::json!(3);
    f.plan.domain_contract = write(
        f.dir.path(),
        "named-domain.json",
        &serde_json::to_vec(&domain).unwrap(),
    );
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly_emitted && !out.runtime_admission_complete);
    assert!(
        out.inputs
            .iter()
            .any(|a| a.digest.sha256 == proof.digest.sha256)
    );
    assert_eq!(f.template.name, "InjectedInvoker");
    let mut changed = f.template.clone();
    changed
        .definition_name
        .as_mut()
        .unwrap()
        .requested_binary_name = "wrong/Alias".into();
    assert!(emit(&changed, &f.definition, &f.plan).is_err());
}

#[test]
fn original_instance_sigpoly_preserves_i_input_and_reference_result() {
    let mut f = static_sigpoly_fixture(0xb8, false, true);
    let mut cp = Cp(vec![]);
    let n = cp.utf("p/Generated");
    let this = cp.words(7, &[n]);
    let n = cp.utf("java/lang/Object");
    let parent = cp.words(7, &[n]);
    let name = cp.utf("run");
    let descriptor = cp.utf("(Lp/Native;Ljava/lang/Object;I)Ljava/lang/Object;");
    let attr = cp.utf("Code");
    let n = cp.utf("p/Native");
    let owner = cp.words(7, &[n]);
    let n = cp.utf("dispatch");
    let d = cp.utf("(Ljava/lang/Object;I)Ljava/lang/Object;");
    let nt = cp.words(12, &[n, d]);
    let constant = cp.words(10, &[owner, nt]);
    let code = [
        0x2a,
        0x2b,
        0x1c,
        0xb6,
        (constant >> 8) as u8,
        constant as u8,
        0xb0,
    ];
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
    for n in [0, 65, cp.0.len() as u16 + 1] {
        u2(&mut bytes, n);
    }
    for row in cp.0 {
        bytes.extend(row);
    }
    for n in [0x21, this, parent, 0, 0, 1, 8, name, descriptor, 1, attr] {
        u2(&mut bytes, n);
    }
    u4(&mut bytes, 19);
    u2(&mut bytes, 3);
    u2(&mut bytes, 3);
    u4(&mut bytes, 7);
    bytes.extend(code);
    for n in [0, 0, 0] {
        u2(&mut bytes, n);
    }
    rebind_fixture_capture(&mut f, &bytes);
    f.definition.fields.clear();
    let proof = write(
        f.dir.path(),
        "mixed-basic-site.json",
        &serde_json::to_vec(&serde_json::json!({
        "declaration_uid":77,"invocation_descriptor":"(Ljava/lang/Object;I)Ljava/lang/Object;",
        "source_opcode":182,"source_callsite_mode":2,"label":"boom_mixed_basic_test"}))
        .unwrap(),
    );
    f.plan.bindings = vec![Binding::SignaturePolymorphic {
        constant,
        holder: 40001,
        declared_slot: 0,
        declaration_uid: 77,
        label: "boom_mixed_basic_test".into(),
        source_proof: proof,
    }];
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly.contains("call boom_mixed_basic_test\n"));
    assert!(!out.assembly.contains("call boom_m77\n"));
    assert_eq!(out.methods[0].reference_maps[0].local_slots, vec![0, 1]);
    assert_eq!(
        out.methods[0]
            .reference_maps
            .iter()
            .find(|m| m.pc == 3)
            .unwrap()
            .operand_values,
        vec![0, 1]
    );
    assert_eq!(
        out.methods[0]
            .reference_maps
            .iter()
            .find(|m| m.pc == 6)
            .unwrap()
            .operand_values,
        vec![0]
    );
}

fn instance_capture_class(
    final_store_in_run: bool,
    initialize: bool,
    twice: bool,
) -> (Vec<u8>, [u16; 4]) {
    let mut cp = Cp(vec![]);
    let n = cp.utf("p/Generated");
    let this = cp.words(7, &[n]);
    let n = cp.utf("java/lang/Object");
    let parent = cp.words(7, &[n]);
    let init_name = cp.utf("<init>");
    let void = cp.utf("()V");
    let nt = cp.words(12, &[init_name, void]);
    let init_cp = cp.words(10, &[parent, nt]);
    let ctor_descriptor = cp.utf("(Ljava/lang/Object;Ljava/lang/Object;)V");
    let field_descriptor = cp.utf("Ljava/lang/Object;");
    let left = cp.utf("left");
    let nt = cp.words(12, &[left, field_descriptor]);
    let left_cp = cp.words(9, &[this, nt]);
    let right = cp.utf("right");
    let nt = cp.words(12, &[right, field_descriptor]);
    let right_cp = cp.words(9, &[this, nt]);
    let n = cp.utf("p/Factory");
    let factory = cp.words(7, &[n]);
    let n = cp.utf("load");
    let d = cp.utf("(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;");
    let nt = cp.words(12, &[n, d]);
    let factory_cp = cp.words(10, &[factory, nt]);
    let run = cp.utf("run");
    let run_descriptor = cp.utf("()Ljava/lang/Object;");
    let attr = cp.utf("Code");
    let mut ctor_code = vec![];
    for _ in 0..if twice { 2 } else { usize::from(initialize) } {
        ctor_code.extend([0x2a, 0xb7, (init_cp >> 8) as u8, init_cp as u8]);
    }
    ctor_code.extend([
        0x2a,
        0x2b,
        0xb5,
        (left_cp >> 8) as u8,
        left_cp as u8,
        0x2a,
        0x2c,
        0xb5,
        (right_cp >> 8) as u8,
        right_cp as u8,
        0xb1,
    ]);
    let run_code = if final_store_in_run {
        vec![0x2a, 1, 0xb5, (left_cp >> 8) as u8, left_cp as u8, 1, 0xb0]
    } else {
        vec![
            0x2a,
            0xb4,
            (left_cp >> 8) as u8,
            left_cp as u8,
            0x2a,
            0xb4,
            (right_cp >> 8) as u8,
            right_cp as u8,
            0xb8,
            (factory_cp >> 8) as u8,
            factory_cp as u8,
            0xb0,
        ]
    };
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
    for n in [0, 65, cp.0.len() as u16 + 1] {
        u2(&mut bytes, n);
    }
    for row in cp.0 {
        bytes.extend(row);
    }
    for n in [
        0x1030,
        this,
        parent,
        0,
        2,
        0x12,
        left,
        field_descriptor,
        0,
        0x12,
        right,
        field_descriptor,
        0,
        2,
    ] {
        u2(&mut bytes, n);
    }
    for (access, name, descriptor, locals, code) in [
        (2, init_name, ctor_descriptor, 3, ctor_code),
        (1, run, run_descriptor, 1, run_code),
    ] {
        for n in [access, name, descriptor, 1, attr] {
            u2(&mut bytes, n);
        }
        u4(&mut bytes, code.len() as u32 + 12);
        u2(&mut bytes, 2);
        u2(&mut bytes, locals);
        u4(&mut bytes, code.len() as u32);
        bytes.extend(code);
        u2(&mut bytes, 0);
        u2(&mut bytes, 0);
    }
    u2(&mut bytes, 0);
    (bytes, [init_cp, left_cp, right_cp, factory_cp])
}

fn public_object_constructor(access: u16) -> Vec<u8> {
    let mut cp = Cp(vec![]);
    let n = cp.utf("java/lang/Object");
    let this = cp.words(7, &[n]);
    let name = cp.utf("<init>");
    let descriptor = cp.utf("()V");
    let attr = cp.utf("Code");
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
    for n in [0, 65, cp.0.len() as u16 + 1] {
        u2(&mut bytes, n);
    }
    for row in cp.0 {
        bytes.extend(row);
    }
    for n in [0x21, this, 0, 0, 0, 1, access, name, descriptor, 1, attr] {
        u2(&mut bytes, n);
    }
    u4(&mut bytes, 13);
    u2(&mut bytes, 0);
    u2(&mut bytes, 1);
    u4(&mut bytes, 1);
    bytes.push(0xb1);
    for n in [0, 0, 0] {
        u2(&mut bytes, n);
    }
    bytes
}

fn instance_capture_fixture(store_in_run: bool, initialize: bool, twice: bool) -> Fixture {
    let mut f = fixture("()Ljava/lang/Object;", &[1, 0xb0], None);
    let (raw, [ctor, left, right, factory]) =
        instance_capture_class(store_in_run, initialize, twice);
    rebind_fixture_capture(&mut f, &raw);
    f.definition.methods = vec![550001, 550002];
    f.definition.fields = vec![250001, 250002];
    f.plan.original_types[0].class_file = write(
        f.dir.path(),
        "ObjectCtor.class",
        &public_object_constructor(1),
    );
    let original = f.plan.original_types[0].class_file.clone();
    f.plan.original_types.push(OriginalType {
        runtime_type_id: 40001,
        class_file: write(
            f.dir.path(),
            "Factory.class",
            &class(
                "p/Factory",
                "java/lang/Object",
                "load",
                "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;",
                &[0x2a, 0xb0],
                false,
            ),
        ),
    });
    let fields = serde_json::json!([
        {"id":250001,"class_id":4000001,"index":0,"name":"left","descriptor":"Ljava/lang/Object;","access":18,"offset":0,"width":8,"reference":true},
        {"id":250002,"class_id":4000001,"index":1,"name":"right","descriptor":"Ljava/lang/Object;","access":18,"offset":8,"width":8,"reference":true}
    ]);
    let metadata = write(f.dir.path(), "instance-slots.json", &serde_json::to_vec(&serde_json::json!({"slots":[{
        "type_id":4000001,"class_id":4000001,"source_sha256":f.template.input.class_file.digest.sha256,
        "fields":fields,"layout":{"abi":2,"payload_bytes":16,"reference_prefix":2,"fields":fields}
    }]})).unwrap());
    let ctor_sha = files::digest_bytes(&[0xb1]).sha256;
    let proof = write(
        f.dir.path(),
        "original-constructor.json",
        &serde_json::to_vec(&serde_json::json!({
            "holder":40000,"declared_slot":0,"method_uid":77,"name":"<init>","descriptor":"()V",
            "class_sha256":original.digest.sha256,"code_sha256":ctor_sha,"entry_symbol":"boom_m77",
            "normal_entry_provided":true,"normal_body_provided":true
        }))
        .unwrap(),
    );
    let static_sha = files::digest_bytes(&[0x2a, 0xb0]).sha256;
    let static_proof = write(f.dir.path(), "original-factory.json", &serde_json::to_vec(&serde_json::json!({
        "method_uid":78,"code_sha256":static_sha,"normal_entry_provided":true,"normal_body_provided":true
    })).unwrap());
    f.plan.bindings = vec![
        Binding::NormalConstructor {
            constant: ctor,
            holder: 40000,
            declared_slot: 0,
            method_uid: 77,
            code_sha256: ctor_sha,
            source_proof: proof,
        },
        Binding::OwnInstanceField {
            constant: left,
            declared_slot: 0,
            field_id: 250001,
            offset: 0,
            storage_bytes: 8,
            metadata: metadata.clone(),
            metadata_pointer: "/slots/0".into(),
        },
        Binding::OwnInstanceField {
            constant: right,
            declared_slot: 1,
            field_id: 250002,
            offset: 8,
            storage_bytes: 8,
            metadata,
            metadata_pointer: "/slots/0".into(),
        },
        Binding::NormalStatic {
            constant: factory,
            holder: 40001,
            declared_slot: 0,
            method_uid: 78,
            code_sha256: static_sha,
            source_proof: static_proof,
        },
    ];
    f
}

#[test]
fn named_field_requires_complete_compact_layout_and_final_receiver() {
    let mut f = instance_capture_fixture(false, true, false);
    f.template.provenance.hidden = false;
    f.template.access |= 0x10;
    let env = Environment::new(&f.template, &f.definition, &f.plan).unwrap();
    let mut slot = serde_json::json!({
        "type_id":4000001, "class_id":4000001, "abi":2,
        "source_sha256":f.template.input.class_file.digest.sha256,
        "layout":env.named_layout().unwrap()
    });
    let save = |name: &str, value: &serde_json::Value| {
        write(f.dir.path(), name, &serde_json::to_vec(value).unwrap())
    };
    let metadata = save("packed.json", &slot);
    env.own_field_metadata(1, 250002, 8, 8, &metadata, "").unwrap();
    assert!(env.own_field_metadata(1, 250001, 8, 8, &metadata, "").is_err());
    assert!(env.own_field_metadata(1, 250002, 0, 8, &metadata, "").is_err());
    slot["layout"]["fields"][0]["offset"] = 8.into();
    let corrupted = save("overlap.json", &slot);
    assert!(env.own_field_metadata(1, 250002, 8, 8, &corrupted, "").is_err());
    f.template.access &= !0x10;
    let env = Environment::new(&f.template, &f.definition, &f.plan).unwrap();
    assert!(env.own_field_metadata(1, 250002, 8, 8, &metadata, "").is_err());
}

#[test]
fn own_constructor_requires_exact_class_opcode_and_reserved_identity() {
    let mut f = instance_capture_fixture(false, true, false);
    f.plan.bindings.push(Binding::OwnConstructor {
        constant: 60000,
        declared_slot: 0,
        method_uid: f.definition.methods[0],
    });
    let operand = symbolic::Constant::Method {
        owner: f.template.name.clone(),
        name: "<init>".into(),
        descriptor: f.template.methods[0].descriptor.clone(),
        interface: false,
    };
    let env = Environment::new(&f.template, &f.definition, &f.plan).unwrap();
    assert!(matches!(
        env.symbolic_reference(&operand, 60000, 0xb7).unwrap(),
        SymbolicReference::DirectCall {
            method: 550001,
            constructor: true,
            is_static: false,
            ..
        }
    ));
    assert!(env.symbolic_reference(&operand, 60000, 0xb6).is_err());
    let mut changed = operand.clone();
    if let symbolic::Constant::Method { owner, .. } = &mut changed {
        *owner = "java/lang/Object".into();
    }
    assert!(env.symbolic_reference(&changed, 60000, 0xb7).is_err());
    f.definition.methods.swap(0, 1);
    let env = Environment::new(&f.template, &f.definition, &f.plan).unwrap();
    assert!(env.symbolic_reference(&operand, 60000, 0xb7).is_err());
}

#[test]
fn captured_instance_constructor_and_fields_use_original_generic_emitter() {
    let f = instance_capture_fixture(false, true, false);
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly_emitted && !out.runtime_admission_complete);
    assert!(out.methods[0].assembly.contains("call boom_m77\n"));
    assert!(out.methods[1].assembly.contains("call boom_m78\n"));
    assert_eq!(out.methods[0].access, 2);
    assert_eq!(out.methods[1].access, 1);
    assert!(!out.methods.iter().any(|m| m.clinit_uses_body_entry));
    assert_eq!(out.methods[0].reference_maps[0].local_slots, vec![0, 1, 2]);
    assert_eq!(out.methods[1].reference_maps[0].local_slots, vec![0]);
    assert!(!out.assembly.contains("boom_s4000001"));
    assert!(out.assembly.contains("lea rdx, boom_layout4000001\n"));
}

#[test]
fn captured_instance_final_store_outside_ctor_and_uninitialized_returns_are_rejected() {
    for f in [
        instance_capture_fixture(true, true, false),
        instance_capture_fixture(false, false, false),
        instance_capture_fixture(false, true, true),
    ] {
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
}

#[test]
fn captured_instance_field_reservation_source_and_width_are_strict() {
    for case in 0..4 {
        let mut f = instance_capture_fixture(false, true, false);
        if let Binding::OwnInstanceField {
            field_id,
            offset,
            storage_bytes,
            metadata_pointer,
            ..
        } = &mut f.plan.bindings[1]
        {
            match case {
                0 => *field_id += 1,
                1 => *offset = 8,
                2 => *storage_bytes = 4,
                _ => *metadata_pointer = "/missing".into(),
            }
        }
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
}

#[test]
fn captured_instance_layout_rejects_overlaps_lost_roots_and_another_definition() {
    for case in 0..4 {
        let mut f = instance_capture_fixture(false, true, false);
        let Binding::OwnInstanceField { metadata, .. } = &f.plan.bindings[1] else {
            unreachable!()
        };
        let mut value: serde_json::Value =
            serde_json::from_slice(&metadata.read_verified().unwrap()).unwrap();
        let slot = &mut value["slots"][0];
        match case {
            0 => {
                slot["fields"][1]["offset"] = serde_json::json!(0);
                slot["layout"]["fields"] = slot["fields"].clone();
            }
            1 => slot["layout"]["reference_prefix"] = serde_json::json!(1),
            2 => slot["type_id"] = serde_json::json!(4000002),
            _ => slot["source_sha256"] = serde_json::json!("0".repeat(64)),
        }
        let artifact = write(
            f.dir.path(),
            "bad-slot.json",
            &serde_json::to_vec(&value).unwrap(),
        );
        for binding in &mut f.plan.bindings {
            if let Binding::OwnInstanceField { metadata, .. } = binding {
                *metadata = artifact.clone();
            }
        }
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
}

#[test]
fn captured_constructor_requires_real_public_original_code_and_entry_body_proof() {
    for case in 0..4 {
        let mut f = instance_capture_fixture(false, true, false);
        let Binding::NormalConstructor { source_proof, .. } = &f.plan.bindings[0] else {
            unreachable!()
        };
        let mut proof: serde_json::Value =
            serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
        match case {
            0 => proof["normal_body_provided"] = serde_json::json!(false),
            1 => proof["method_uid"] = serde_json::json!(79),
            2 => proof["class_sha256"] = serde_json::json!("0".repeat(64)),
            _ => {
                f.plan.original_types[0].class_file = write(
                    f.dir.path(),
                    "private-object.class",
                    &public_object_constructor(2),
                );
                proof["class_sha256"] =
                    serde_json::json!(f.plan.original_types[0].class_file.digest.sha256);
            }
        }
        let artifact = write(
            f.dir.path(),
            "bad-ctor-proof.json",
            &serde_json::to_vec(&proof).unwrap(),
        );
        if let Binding::NormalConstructor { source_proof, .. } = &mut f.plan.bindings[0] {
            *source_proof = artifact;
        }
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
}

#[test]
fn protected_direct_super_constructor_requires_exact_source_contract() {
    let mut f = instance_capture_fixture(false, true, false);
    f.plan.original_types[0].class_file = write(
        f.dir.path(),
        "ProtectedObjectCtor.class",
        &public_object_constructor(4),
    );
    let Binding::NormalConstructor { source_proof, .. } = &f.plan.bindings[0] else {
        unreachable!()
    };
    let mut proof: serde_json::Value =
        serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
    proof["class_sha256"] = serde_json::json!(f.plan.original_types[0].class_file.digest.sha256);
    let missing = write(
        f.dir.path(),
        "protected-missing-contract.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    if let Binding::NormalConstructor { source_proof, .. } = &mut f.plan.bindings[0] {
        *source_proof = missing;
    }
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    proof["direct_super_constructor"] = serde_json::json!(true);
    proof["generated_superclass"] = serde_json::json!("java/lang/Object");
    let valid = write(
        f.dir.path(),
        "protected-contract.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    if let Binding::NormalConstructor { source_proof, .. } = &mut f.plan.bindings[0] {
        *source_proof = valid;
    }
    let result = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(result.assembly_emitted);
}

fn string_literal_fixture() -> Fixture {
    let mut f = fixture("()Ljava/lang/String;", &[1, 0xb0], None);
    let mut cp = Cp(vec![]);
    let n = cp.utf("p/Generated");
    let this = cp.words(7, &[n]);
    let n = cp.utf("java/lang/Object");
    let parent = cp.words(7, &[n]);
    let run = cp.utf("run");
    let desc = cp.utf("()Ljava/lang/String;");
    let attr = cp.utf("Code");
    let text = cp.utf("literal");
    let constant = cp.words(8, &[text]);
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
    for n in [0, 65, cp.0.len() as u16 + 1] {
        u2(&mut bytes, n);
    }
    for e in cp.0 {
        bytes.extend(e);
    }
    for n in [0x21, this, parent, 0, 0, 1, 9, run, desc, 1, attr] {
        u2(&mut bytes, n);
    }
    let code = [0x12, constant as u8, 0xb0];
    u4(&mut bytes, 12 + code.len() as u32);
    u2(&mut bytes, 1);
    u2(&mut bytes, 0);
    u4(&mut bytes, code.len() as u32);
    bytes.extend(code);
    for n in [0, 0, 0] {
        u2(&mut bytes, n);
    }
    rebind_fixture_capture(&mut f, &bytes);
    f.definition.fields.clear();
    f.plan.original_types.push(OriginalType {
        runtime_type_id: 40001,
        class_file: write(
            f.dir.path(),
            "String.class",
            &class(
                "java/lang/String",
                "java/lang/Object",
                "unused",
                "()V",
                &[0xb1],
                false,
            ),
        ),
    });
    let proof=write(f.dir.path(),"string-literal.json",&serde_json::to_vec(&serde_json::json!({"verified":true,"schema":"source_bound_generated_String_literal_v1","template_key":f.template.key,"class_file_sha256":f.template.input.class_file.digest.sha256,"constant":constant,"utf16_units":"literal".encode_utf16().collect::<Vec<_>>(),"string_type":40001,"label":"boom_test_string_literal"})).unwrap());
    f.plan.bindings = vec![Binding::StringLiteral {
        constant,
        string_type: 40001,
        label: "boom_test_string_literal".into(),
        source_proof: proof,
    }];
    f
}

#[test]
fn exact_string_literal_uses_normal_typed_getter_and_rejects_changed_units() {
    let mut f = string_literal_fixture();
    let result = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(result.assembly.contains("call boom_test_string_literal"));
    let Binding::StringLiteral { source_proof, .. } = &f.plan.bindings[0] else {
        unreachable!()
    };
    let mut proof: serde_json::Value =
        serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
    proof["utf16_units"] = serde_json::json!([1, 2, 3]);
    let changed = write(
        f.dir.path(),
        "wrong-string.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    if let Binding::StringLiteral { source_proof, .. } = &mut f.plan.bindings[0] {
        *source_proof = changed;
    }
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}

#[test]
fn interface_invocation_keeps_interface_constant_and_complete_dispatch_contract() {
    let mut f = virtual_fixture(false);
    let (bytes, _) = dispatch_caller(false, true);
    rebind_fixture_capture(&mut f, &bytes);
    let mut cp = Cp(vec![]);
    let n = cp.utf("p/Native");
    let this = cp.words(7, &[n]);
    let n = cp.utf("java/lang/Object");
    let parent = cp.words(7, &[n]);
    let name = cp.utf("dispatch");
    let desc = cp.utf("()Ljava/lang/Object;");
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
    for n in [0, 65, cp.0.len() as u16 + 1] {
        u2(&mut bytes, n);
    }
    for e in cp.0 {
        bytes.extend(e);
    }
    for n in [0x601, this, parent, 0, 0, 1, 0x401, name, desc, 0, 0] {
        u2(&mut bytes, n);
    }
    f.plan
        .original_types
        .iter_mut()
        .find(|t| t.runtime_type_id == 40001)
        .unwrap()
        .class_file = write(f.dir.path(), "Interface.class", &bytes);
    let Binding::NormalVirtual { source_proof, .. } = &f.plan.bindings[0] else {
        unreachable!()
    };
    let mut proof: serde_json::Value =
        serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
    proof["source_opcode"] = serde_json::json!(185);
    let changed = write(
        f.dir.path(),
        "interface-proof.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    if let Binding::NormalVirtual { source_proof, .. } = &mut f.plan.bindings[0] {
        *source_proof = changed;
    }
    let result = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(result.assembly.contains("call boom_virtual_dispatch_test"));
    proof["source_opcode"] = serde_json::json!(182);
    let wrong = write(
        f.dir.path(),
        "wrong-interface-opcode.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    if let Binding::NormalVirtual { source_proof, .. } = &mut f.plan.bindings[0] {
        *source_proof = wrong;
    }
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}

#[test]
fn caller_sensitive_contract_requires_the_generated_type_and_frame_abi() {
    let f = fixture("()I", &[3, 0xac], None);
    let env = Environment::new(&f.template, &f.definition, &f.plan).unwrap();
    let mut raw = ClassFile::parse(&f.template.input.class_file.read_verified().unwrap()).unwrap();
    let method = &mut raw.methods[0];
    method
        .runtime_visible_annotations
        .push("Ljdk/internal/reflect/CallerSensitive;".into());
    assert!(
        env.caller_frame_contract(method, &serde_json::json!({}))
            .is_err()
    );
    let mut proof = serde_json::json!({"preserve_original_caller_sensitive_Code":true,"caller_frame_abi":3,"caller_type_id":f.definition.runtime_type_id});
    assert!(env.caller_frame_contract(method, &proof).is_ok());
    proof["caller_type_id"] = serde_json::json!(f.definition.runtime_type_id + 1);
    assert!(env.caller_frame_contract(method, &proof).is_err());
}

fn ordinary_named_fixture(mut f: Fixture) -> Fixture {
    let capture=write(f.dir.path(),"normal-capture.json",&serde_json::to_vec(&serde_json::json!({"verified":true,"class_file":f.template.input.class_file,"class_name":{"text":f.template.name.replace('/',".")},"ClassLoader_NULL":true,"bootstrap_loader_key":0,"Context_kind":0,"pending_clear":true,"Context_or_Java_or_code_writes":false})).unwrap());
    let mut provenance = f.template.provenance.clone();
    provenance.hidden = false;
    provenance.definition_flags = 0;
    provenance.capture_sha256 = capture.digest.sha256.clone();
    let pref = write(
        f.dir.path(),
        "normal-provenance.json",
        &serde_json::to_vec(&provenance).unwrap(),
    );
    let proof=write(f.dir.path(),"normal-definition.json",&serde_json::to_vec(&serde_json::json!({"verified":true,"schema":"captured_named_generated_class_source_v1","source_epoch":f.template.parent.source_epoch,"namespace":f.template.parent.namespace,"parent_seal_sha256":f.template.parent.source_seal.digest.sha256,"class_file_sha256":f.template.input.class_file.digest.sha256,"capture_sha256":capture.digest.sha256,"lookup_host_sha256":provenance.lookup_host.digest.sha256,"loader":provenance.loader,"module":provenance.module,"raw_class_name":f.template.name,"requested_binary_name":f.template.name.replace('/',"."),"hidden":false,"definition_flags":0})).unwrap());
    f.template = derived_source::analyze_named_generated(
        &CapturedInput {
            class_file: f.template.input.class_file.clone(),
            capture,
            provenance: pref,
        },
        &f.template.parent,
        &proof,
    )
    .unwrap();
    f.definition.template = f.template.key.clone();
    f.plan.template_key = f.template.key.clone();
    let domain=write(f.dir.path(),"normal-domain.json",&serde_json::to_vec(&serde_json::json!({"template_key":f.template.key,"loader":f.template.provenance.loader,"module":f.template.provenance.module,"lookup_host_sha256":f.template.provenance.lookup_host.digest.sha256,"definition_flags":0})).unwrap());
    f.plan.domain_contract = domain;
    f
}

fn named_inherited_field_fixture() -> Fixture {
    fn raw_class(name: &str, parent: &str, declares_field: bool) -> (Vec<u8>, u16) {
        let mut cp = Cp(vec![]);
        let name = cp.utf(name);
        let this = cp.words(7, &[name]);
        let parent = cp.utf(parent);
        let parent = cp.words(7, &[parent]);
        let owner = cp.utf("q/Base");
        let owner = cp.words(7, &[owner]);
        let field = cp.utf("h");
        let field_type = cp.utf("Ljava/lang/Object;");
        let nt = cp.words(12, &[field, field_type]);
        let reference = cp.words(9, &[owner, nt]);
        let method = cp.utf("load");
        let descriptor = cp.utf("(Lp/Generated;)Ljava/lang/Object;");
        let code_name = cp.utf("Code");
        let code = [0x2a, 0xb4, (reference >> 8) as u8, reference as u8, 0xb0];
        let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
        for value in [0, 65, cp.0.len() as u16 + 1] {
            u2(&mut bytes, value);
        }
        for entry in cp.0 {
            bytes.extend(entry);
        }
        for value in [0x21, this, parent, 0, u16::from(declares_field)] {
            u2(&mut bytes, value);
        }
        if declares_field {
            for value in [4, field, field_type, 0] {
                u2(&mut bytes, value);
            }
        }
        for value in [1, 9, method, descriptor, 1, code_name] {
            u2(&mut bytes, value);
        }
        u4(&mut bytes, 12 + code.len() as u32);
        u2(&mut bytes, 1);
        u2(&mut bytes, 1);
        u4(&mut bytes, code.len() as u32);
        bytes.extend(code);
        for value in [0, 0, 0] {
            u2(&mut bytes, value);
        }
        (bytes, reference)
    }
    let mut f = fixture(
        "(Ljava/lang/Object;)Ljava/lang/Object;",
        &[0x2a, 0xb0],
        None,
    );
    let (raw, constant) = raw_class("p/Generated", "q/Base", false);
    let class_file = write(f.dir.path(), "InheritedGenerated.class", &raw);
    let capture = write(
        f.dir.path(),
        "inherited-capture.json",
        &serde_json::to_vec(&serde_json::json!({"class_file":class_file})).unwrap(),
    );
    let mut provenance = f.template.provenance.clone();
    provenance.class_file_sha256 = class_file.digest.sha256.clone();
    provenance.capture_sha256 = capture.digest.sha256.clone();
    let source = write(
        f.dir.path(),
        "inherited-provenance.json",
        &serde_json::to_vec(&provenance).unwrap(),
    );
    f.template = derived_source::analyze_captured(
        &CapturedInput {
            class_file,
            capture,
            provenance: source,
        },
        &f.template.parent,
    )
    .unwrap();
    f.definition.fields.clear();
    let (base, _) = raw_class("q/Base", "java/lang/Object", true);
    f.plan.original_types.push(OriginalType {
        runtime_type_id: 40001,
        class_file: write(f.dir.path(), "Base.class", &base),
    });
    f = ordinary_named_fixture(f);
    let metadata = write(
        f.dir.path(),
        "inherited-field.json",
        &serde_json::to_vec(&serde_json::json!({"field":{
            "field_id":81,"holder":40001,"declared_slot":0,"offset":0,"storage_bytes":8,
            "protected_receiver":4000001,"address_map_id":81
        }}))
        .unwrap(),
    );
    f.plan.bindings = vec![Binding::InstanceField(InstanceField {
        constant,
        holder: 40001,
        declared_slot: 0,
        field_id: 81,
        offset: 0,
        storage_bytes: 8,
        metadata,
        metadata_pointer: "/field".into(),
    })];
    f
}

#[test]
fn named_inherited_field_uses_subclass_address_map_instead_of_exact_parent_layout() {
    let f = named_inherited_field_fixture();
    let out = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert!(out.assembly.contains("call boom_field_map81\n"));
    assert!(!out.assembly.contains("call boom_object_check\n"));
    assert_eq!(out.methods[0].original_pcs, vec![0, 1, 4]);
}

#[test]
fn named_inherited_field_requires_exact_map_and_protected_subclass_constraint() {
    for (key, value) in [
        ("address_map_id", serde_json::Value::Null),
        ("address_map_id", serde_json::json!(82)),
        ("protected_receiver", serde_json::json!(40001)),
    ] {
        let mut f = named_inherited_field_fixture();
        let Binding::InstanceField(binding) = &mut f.plan.bindings[0] else {
            unreachable!()
        };
        let mut metadata: serde_json::Value =
            serde_json::from_slice(&binding.metadata.read_verified().unwrap()).unwrap();
        metadata["field"][key] = value;
        binding.metadata = write(
            f.dir.path(),
            "changed-inherited-field.json",
            &serde_json::to_vec(&metadata).unwrap(),
        );
        assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    }
}

#[test]
fn named_build_can_report_pending_bodies_without_link_or_runtime_admission() {
    let mut f = ordinary_named_fixture(virtual_fixture(false));
    let Binding::NormalVirtual { source_proof, .. } = &f.plan.bindings[0] else {
        unreachable!()
    };
    let mut proof: serde_json::Value =
        serde_json::from_slice(&source_proof.read_verified().unwrap()).unwrap();
    proof["all_concrete_target_entry_and_body_sources_provided"] = serde_json::json!(false);
    proof["missing_target_methods"] = serde_json::json!([88]);
    proof["projection"] = serde_json::json!({"rows":[{"receiver":40001,"target":88}],"target_declarations":[{"method":88}]});
    let changed = write(
        f.dir.path(),
        "pending-dispatch.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    if let Binding::NormalVirtual { source_proof, .. } = &mut f.plan.bindings[0] {
        *source_proof = changed;
    }
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
    f.plan.allow_pending_provider_dependencies = true;
    let result = emit(&f.template, &f.definition, &f.plan).unwrap();
    assert_eq!(result.pending_provider_methods, vec![88]);
    assert!(
        result.assembly_emitted
            && !result.native_providers_linked
            && !result.runtime_admission_complete
    );
    proof["missing_target_methods"] = serde_json::json!([99]);
    let wrong = write(
        f.dir.path(),
        "wrong-pending-dispatch.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    if let Binding::NormalVirtual { source_proof, .. } = &mut f.plan.bindings[0] {
        *source_proof = wrong;
    }
    assert!(emit(&f.template, &f.definition, &f.plan).is_err());
}

#[test]
fn sibling_exception_handlers_join_at_their_real_common_superclass() {
    let mut f = fixture("()V", &[0xb1], None);
    for (id, name, parent) in [
        (40001, "java/lang/Throwable", "java/lang/Object"),
        (40002, "java/lang/RuntimeException", "java/lang/Throwable"),
        (40003, "java/lang/Error", "java/lang/Throwable"),
    ] {
        f.plan.original_types.push(OriginalType {
            runtime_type_id: id,
            class_file: write(
                f.dir.path(),
                &format!("Join{id}.class"),
                &class(name, parent, "unused", "()V", &[0xb1], false),
            ),
        });
    }
    let env = Environment::new(&f.template, &f.definition, &f.plan).unwrap();
    assert_eq!(
        env.reference_join(Type::LinkedObject(40002), Type::LinkedObject(40003))
            .unwrap(),
        Some(Type::LinkedObject(40001))
    );
    assert_eq!(
        env.reference_join(Type::LinkedObject(40003), Type::LinkedObject(40002))
            .unwrap(),
        Some(Type::LinkedObject(40001))
    );
}
