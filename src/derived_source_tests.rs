use super::*;

#[test]
fn large_parent_receipt_keeps_full_hash_and_small_class_input_limit() {
    use std::io::{Seek, SeekFrom, Write};
    let mut f = fixture(false, None);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(&f.parent.source_seal.path)
        .unwrap();
    file.set_len(MAX_ARTIFACT + 123).unwrap();
    let digest = files::digest(&f.parent.source_seal.path).unwrap();
    f.parent.source_seal.digest = Digest {
        size: digest.size,
        sha256: digest.sha256,
    };
    f.provenance.parent_seal_sha256 = f.parent.source_seal.digest.sha256.clone();
    f.request.provenance = write(
        f._dir.path(),
        "large-seal-provenance.json",
        &serde_json::to_vec(&f.provenance).unwrap(),
    );
    assert!(f.parent.source_seal.read_verified().is_err());
    let template = analyze_captured(&f.request, &f.parent).unwrap();
    reserve_definition(&ledger(&f.parent), &template).unwrap();
    file.seek(SeekFrom::End(-1)).unwrap();
    file.write_all(&[1]).unwrap();
    file.flush().unwrap();
    assert!(f.parent.verify_source_seal().is_err());
    assert!(analyze_captured(&f.request, &f.parent).is_err());
}

#[test]
fn parent_receipt_rejects_over_limit_size_mismatch_and_forged_hash() {
    let f = fixture(false, None);
    let mut parent = f.parent.clone();
    parent.source_seal.digest.size = MAX_PARENT_SEAL + 1;
    assert!(
        parent
            .verify_source_seal()
            .unwrap_err()
            .to_string()
            .contains("exceeds limit")
    );
    parent = f.parent.clone();
    parent.source_seal.digest.size += 1;
    assert!(parent.verify_source_seal().is_err());
    parent = f.parent.clone();
    parent.source_seal.digest.sha256 = "0".repeat(64);
    assert!(parent.verify_source_seal().is_err());
}

fn u2(out: &mut Vec<u8>, value: u16) {
    out.extend(value.to_be_bytes());
}
fn u4(out: &mut Vec<u8>, value: u32) {
    out.extend(value.to_be_bytes());
}
fn utf(text: &str) -> Vec<u8> {
    let mut out = vec![1];
    u2(&mut out, text.len() as u16);
    out.extend(text.as_bytes());
    out
}
fn constant(tag: u8, words: &[u16]) -> Vec<u8> {
    let mut out = vec![tag];
    for word in words {
        u2(&mut out, *word);
    }
    out
}
fn class_bytes(name: &str, code: &[u8], condy: bool) -> Vec<u8> {
    let mut cp = vec![
        utf(name),
        constant(7, &[1]),
        utf("java/lang/Object"),
        constant(7, &[3]),
        utf("run"),
        utf(if condy { "()Ljava/lang/Object;" } else { "()I" }),
        utf("Code"),
    ];
    if condy {
        cp.extend([utf("java/lang/invoke/MethodHandles"),constant(7,&[8]),utf("classData"),
            utf("(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;"),
            constant(12,&[10,11]),constant(10,&[9,12]),vec![15,6,0,13],utf("BootstrapMethods"),utf("_"),utf("Ljava/lang/Object;"),
            constant(12,&[16,17]),constant(17,&[0,18])]);
    } else {
        cp.extend([utf("value"), utf("I")]);
    }
    let mut out = vec![0xca, 0xfe, 0xba, 0xbe];
    u2(&mut out, 0);
    u2(&mut out, 65);
    u2(&mut out, cp.len() as u16 + 1);
    for entry in cp {
        out.extend(entry);
    }
    for word in [0x21, 2, 4, 0] {
        u2(&mut out, word);
    }
    u2(&mut out, u16::from(!condy));
    if !condy {
        for word in [0xa, 8, 9, 0] {
            u2(&mut out, word);
        }
    }
    for word in [1, 9, 5, 6, 1, 7] {
        u2(&mut out, word);
    }
    u4(&mut out, 12 + code.len() as u32);
    u2(&mut out, 1);
    u2(&mut out, 0);
    u4(&mut out, code.len() as u32);
    out.extend(code);
    u2(&mut out, 0);
    u2(&mut out, 0);
    u2(&mut out, u16::from(condy));
    if condy {
        u2(&mut out, 15);
        u4(&mut out, 6);
        for word in [1, 14, 0] {
            u2(&mut out, word);
        }
    }
    out
}
fn write(dir: &Path, name: &str, bytes: &[u8]) -> Artifact {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    Artifact::lock(&path).unwrap()
}
struct Input {
    _dir: tempfile::TempDir,
    request: CapturedInput,
    parent: ParentScope,
    provenance: Provenance,
}
fn fixture(condy: bool, code: Option<&[u8]>) -> Input {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".boom/derived-source-tests");
    fs::create_dir_all(&root).unwrap();
    let dir = tempfile::tempdir_in(root).unwrap();
    let host = write(
        dir.path(),
        "Host.class",
        &class_bytes("p/Host", &[3, 0xac], false),
    );
    let generator = write(
        dir.path(),
        "Generator.class",
        &class_bytes("p/Generator", &[3, 0xac], false),
    );
    let bytes = class_bytes(
        "p/Generated",
        code.unwrap_or(if condy { &[0x12, 19, 0xb0] } else { &[3, 0xac] }),
        condy,
    );
    let class_file = write(dir.path(), "Captured.class", &bytes);
    let capture = write(
        dir.path(),
        "capture.json",
        &serde_json::to_vec(&serde_json::json!({"class_file":class_file})).unwrap(),
    );
    let seal = write(dir.path(), "parent.json", br#"{"source":"fixture-only"}"#);
    let parent = ParentScope {
        source_epoch: "epoch-a".into(),
        namespace: "namespace-a".into(),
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
        loader_generation: 7,
        module: "java.base".into(),
        lookup_host_name: "p/Host".into(),
        lookup_host: host,
        generator_name: "p/Generator".into(),
        generator,
        generator_method: "run".into(),
        generator_descriptor: "()I".into(),
        generator_code_sha256: files::digest_bytes(&[3, 0xac]).sha256,
        transform_chain_sha256: files::digest_bytes(b"identity transform").sha256,
        hidden: true,
        definition_flags: 2,
        class_data_present: false,
    };
    let proof = write(
        dir.path(),
        "provenance.json",
        &serde_json::to_vec(&provenance).unwrap(),
    );
    Input {
        _dir: dir,
        request: CapturedInput {
            class_file,
            capture,
            provenance: proof,
        },
        parent,
        provenance,
    }
}
fn update_provenance(f: &mut Input) {
    fs::write(
        &f.request.provenance.path,
        serde_json::to_vec(&f.provenance).unwrap(),
    )
    .unwrap();
    f.request.provenance = Artifact::lock(&f.request.provenance.path).unwrap();
}

fn generated_named_fixture() -> (Input, Artifact) {
    let mut f = fixture(false, None);
    f.request.class_file = write(
        f._dir.path(),
        "NamedGenerated.class",
        &class_bytes("generated/Normal", &[3, 0xac], false),
    );
    f.request.capture = write(f._dir.path(), "generated-capture.json", &serde_json::to_vec(&serde_json::json!({
        "verified":true,"class_file":f.request.class_file,"class_name":{"text":"generated.Normal"},
        "ClassLoader_NULL":true,"bootstrap_loader_key":0,"Context_kind":0,"pending_clear":true,
        "Context_or_Java_or_code_writes":false
    })).unwrap());
    f.provenance.class_file_sha256 = f.request.class_file.digest.sha256.clone();
    f.provenance.capture_sha256 = f.request.capture.digest.sha256.clone();
    f.provenance.hidden = false;
    f.provenance.definition_flags = 0;
    f.provenance.module = "dynamic.fixture".into();
    update_provenance(&mut f);
    let proof = serde_json::json!({"verified":true,"schema":"captured_named_generated_class_source_v1",
        "source_epoch":f.parent.source_epoch,"namespace":f.parent.namespace,
        "parent_seal_sha256":f.parent.source_seal.digest.sha256,
        "class_file_sha256":f.request.class_file.digest.sha256,"capture_sha256":f.request.capture.digest.sha256,
        "lookup_host_sha256":f.provenance.lookup_host.digest.sha256,"loader":f.provenance.loader,
        "module":f.provenance.module,"raw_class_name":"generated/Normal","requested_binary_name":"generated.Normal",
        "hidden":false,"definition_flags":0});
    let source = write(
        f._dir.path(),
        "generated-definition.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    (f, source)
}

#[test]
fn named_reservation_replays_the_source_and_rejects_duplicate_binary_names() {
    let (f, proof) = generated_named_fixture();
    let t = analyze_named_generated(&f.request, &f.parent, &proof).unwrap();
    let old = ledger(&f.parent);
    let (new, d) = reserve_definition(&old, &t).unwrap();
    assert_eq!(d.runtime_type_id, old.next.runtime_type);
    assert!(reserve_definition(&new, &t).is_err());
    fs::write(proof.path, b"{}").unwrap();
    assert!(reserve_definition(&old, &t).is_err());
}

#[test]
fn ordinary_generated_intake_keeps_normal_name_and_every_method_without_hidden_alias() {
    let (f, proof) = generated_named_fixture();
    assert!(analyze_captured(&f.request, &f.parent).is_err());
    assert!(analyze_captured_named(&f.request, &f.parent, &proof).is_err());
    let t = analyze_named_generated(&f.request, &f.parent, &proof).unwrap();
    assert_eq!(t.name, "generated/Normal");
    assert_eq!(
        t.definition_name.as_ref().unwrap().requested_binary_name,
        "generated.Normal"
    );
    assert_eq!(t.methods.len(), 1);
    assert_eq!(
        t.methods[0].code_sha256,
        Some(files::digest_bytes(&[3, 0xac]).sha256)
    );
    assert!(!t.provenance.hidden && t.symbolic_decode_complete && !t.runtime_admission_complete);
}

#[test]
fn ordinary_generated_intake_rejects_changed_parent_name_domain_and_hidden_profile() {
    for (key, value) in [
        ("class_file_sha256", serde_json::json!("0".repeat(64))),
        ("capture_sha256", serde_json::json!("0".repeat(64))),
        ("parent_seal_sha256", serde_json::json!("0".repeat(64))),
        ("namespace", serde_json::json!("other")),
        ("requested_binary_name", serde_json::json!("other.Normal")),
        ("module", serde_json::json!("other.module")),
        ("loader", serde_json::json!("vanilla-application")),
        ("hidden", serde_json::json!(true)),
        ("definition_flags", serde_json::json!(2)),
    ] {
        let (f, proof) = generated_named_fixture();
        let mut p: serde_json::Value =
            serde_json::from_slice(&proof.read_verified().unwrap()).unwrap();
        p[key] = value;
        let changed = write(
            f._dir.path(),
            "changed-generated.json",
            &serde_json::to_vec(&p).unwrap(),
        );
        assert!(
            analyze_named_generated(&f.request, &f.parent, &changed).is_err(),
            "{key}"
        );
    }
}

#[test]
fn ordinary_generated_intake_rejects_unverified_loader_observation_and_classdata() {
    for key in ["verified", "pending_clear", "ClassLoader_NULL"] {
        let (mut f, proof) = generated_named_fixture();
        let mut capture: serde_json::Value =
            serde_json::from_slice(&f.request.capture.read_verified().unwrap()).unwrap();
        capture[key] = serde_json::json!(false);
        f.request.capture = write(
            f._dir.path(),
            "wrong-observation.json",
            &serde_json::to_vec(&capture).unwrap(),
        );
        f.provenance.capture_sha256 = f.request.capture.digest.sha256.clone();
        update_provenance(&mut f);
        let mut p: serde_json::Value =
            serde_json::from_slice(&proof.read_verified().unwrap()).unwrap();
        p["capture_sha256"] = serde_json::json!(f.request.capture.digest.sha256);
        let changed = write(
            f._dir.path(),
            "wrong-observation-proof.json",
            &serde_json::to_vec(&p).unwrap(),
        );
        assert!(
            analyze_named_generated(&f.request, &f.parent, &changed).is_err(),
            "{key}"
        );
    }
    let (mut f, proof) = generated_named_fixture();
    f.provenance.class_data_present = true;
    update_provenance(&mut f);
    assert!(analyze_named_generated(&f.request, &f.parent, &proof).is_err());
}

fn named_fixture() -> (Input, Artifact) {
    let mut f = fixture(false, None);
    f.request.class_file = write(
        f._dir.path(),
        "Named.class",
        &class_bytes("InjectedInvoker", &[3, 0xac], false),
    );
    f.request.capture = write(
        f._dir.path(),
        "named-capture.json",
        &serde_json::to_vec(&serde_json::json!({
        "class_file":f.request.class_file,"name":{"text":"p/Host$$InjectedInvoker"}}))
        .unwrap(),
    );
    f.provenance.class_file_sha256 = f.request.class_file.digest.sha256.clone();
    f.provenance.capture_sha256 = f.request.capture.digest.sha256.clone();
    f.provenance.definition_flags = 3;
    update_provenance(&mut f);
    let proof = serde_json::json!({"verified":true,"schema":"captured_hidden_definition_name_v1",
        "source_epoch":f.parent.source_epoch,"parent_seal_sha256":f.parent.source_seal.digest.sha256,
        "class_file_sha256":f.request.class_file.digest.sha256,"capture_sha256":f.request.capture.digest.sha256,
        "lookup_host_sha256":f.provenance.lookup_host.digest.sha256,"definition_flags":3,
        "raw_class_name":"InjectedInvoker","requested_binary_name":"p/Host$$InjectedInvoker"});
    let source = write(
        f._dir.path(),
        "definition-name.json",
        &serde_json::to_vec(&proof).unwrap(),
    );
    (f, source)
}

#[test]
fn captured_definition_name_keeps_raw_bytes_and_explicit_host_alias() {
    let (f, proof) = named_fixture();
    assert!(analyze_captured(&f.request, &f.parent).is_err());
    let t = analyze_captured_named(&f.request, &f.parent, &proof).unwrap();
    assert_eq!(t.name, "InjectedInvoker");
    assert_eq!(
        t.definition_name.as_ref().unwrap().requested_binary_name,
        "p/Host$$InjectedInvoker"
    );
    assert!(t.symbolic_decode_complete && !t.assembly_emitted && !t.runtime_admission_complete);
    assert_eq!(t.input.class_file, f.request.class_file);
}

#[test]
fn captured_definition_name_rejects_wrong_parent_bytes_flags_or_host() {
    for (key, value) in [
        ("class_file_sha256", serde_json::json!("0".repeat(64))),
        ("parent_seal_sha256", serde_json::json!("0".repeat(64))),
        ("lookup_host_sha256", serde_json::json!("0".repeat(64))),
        ("definition_flags", serde_json::json!(10)),
        (
            "requested_binary_name",
            serde_json::json!("other/Host$$InjectedInvoker"),
        ),
    ] {
        let (f, proof) = named_fixture();
        let mut source: serde_json::Value =
            serde_json::from_slice(&proof.read_verified().unwrap()).unwrap();
        source[key] = value;
        let wrong = write(
            f._dir.path(),
            "wrong-name.json",
            &serde_json::to_vec(&source).unwrap(),
        );
        assert!(
            analyze_captured_named(&f.request, &f.parent, &wrong).is_err(),
            "{key}"
        );
    }
}

#[test]
fn default_template_serialization_has_no_name_alias_and_old_key_is_stable() {
    let f = fixture(false, None);
    let a = analyze_captured(&f.request, &f.parent).unwrap();
    assert!(a.definition_name.is_none());
    assert!(
        serde_json::to_value(&a)
            .unwrap()
            .get("definition_name")
            .is_none()
    );
    assert_eq!(a.key, analyze_captured(&f.request, &f.parent).unwrap().key);
}
fn ledger(parent: &ParentScope) -> Ledger {
    Ledger {
        schema: 1,
        parent: parent.clone(),
        next: Cursors {
            class: 2,
            runtime_type: 6,
            method: 11,
            field: 7,
            symbol: 13,
            definition: 0,
        },
        classes: BTreeMap::from([("Object".into(), 0), ("Host".into(), 1)]),
        types: BTreeMap::from([("Object".into(), 0), ("Host".into(), 1)]),
        arrays: BTreeMap::from([
            ("bootstrap:[I".into(), 2),
            ("bootstrap:[LObject;".into(), 5),
        ]),
        methods: BTreeMap::from([("old:run".into(), 10)]),
        fields: BTreeMap::from([("old:field".into(), 6)]),
        symbols: BTreeMap::from([("old:symbol".into(), 12)]),
        definitions: vec![],
    }
}

#[test]
fn original_frontend_reads_real_fields_code_and_inventory_without_execution_claims() {
    let f = fixture(false, None);
    let template = analyze_captured(&f.request, &f.parent).unwrap();
    assert_eq!(template.name, "p/Generated");
    assert_eq!(template.fields[0].descriptor, "I");
    assert_eq!(
        template.methods[0]
            .body
            .as_ref()
            .unwrap()
            .instructions
            .len(),
        2
    );
    assert_eq!(
        template.methods[0].code_sha256,
        Some(files::digest_bytes(&[3, 0xac]).sha256)
    );
    assert!(template.symbolic_decode_complete);
    assert!(
        !template.bytecode_type_verified
            && !template.assembly_emitted
            && !template.runtime_admission_complete
    );
}
#[test]
fn condy_is_preserved_as_original_bootstrap_obligation_not_evaluated() {
    let f = fixture(true, None);
    let template = analyze_captured(&f.request, &f.parent).unwrap();
    let dynamic = template.constants.iter().find(|c| c.tag == 17).unwrap();
    assert_eq!(
        dynamic.source_bootstrap.as_ref().unwrap().bootstrap.name,
        "classData"
    );
    assert!(matches!(
        dynamic.used_symbol,
        Some(symbolic::Constant::Dynamic(_))
    ));
    assert_eq!(
        dynamic.required_binding.as_deref(),
        Some("source_bound_bootstrap_lowering")
    );
    assert!(!template.assembly_emitted);
}
#[test]
fn append_preserves_all_old_namespaces_and_array_ids() {
    let f = fixture(false, None);
    let template = analyze_captured(&f.request, &f.parent).unwrap();
    let old = ledger(&f.parent);
    let (new, d) = reserve_definition(&old, &template).unwrap();
    assert_eq!((d.logical_class_id, d.runtime_type_id), (2, 6));
    assert_eq!(d.methods, vec![11]);
    assert_eq!(d.fields, vec![7]);
    assert_eq!(old.arrays, new.arrays);
    for (a, b) in [
        (&old.classes, &new.classes),
        (&old.types, &new.types),
        (&old.methods, &new.methods),
        (&old.fields, &new.fields),
        (&old.symbols, &new.symbols),
    ] {
        assert!(a.iter().all(|(k, v)| b.get(k) == Some(v)));
    }
    assert!(new.type_mappings().contains(&(2, 6)));
    assert_eq!(old.next.class, 2);
}
#[test]
fn identical_template_never_reuses_definition_identity_or_static_namespace() {
    let mut f = fixture(false, None);
    let first = analyze_captured(&f.request, &f.parent).unwrap();
    let (one, a) = reserve_definition(&ledger(&f.parent), &first).unwrap();
    f.provenance.class_data_present = true;
    update_provenance(&mut f);
    let second = analyze_captured(&f.request, &f.parent).unwrap();
    assert_eq!(first.key, second.key);
    let (_, b) = reserve_definition(&one, &second).unwrap();
    assert_ne!(a.key, b.key);
    assert_ne!(a.runtime_type_id, b.runtime_type_id);
    assert_ne!(a.methods, b.methods);
    assert_ne!(a.fields, b.fields);
    assert!(!a.class_data_present && b.class_data_present);
}
#[test]
fn old_array_and_class_type_collision_is_rejected() {
    let f = fixture(false, None);
    let mut old = ledger(&f.parent);
    old.arrays.insert("collision".into(), 0);
    assert!(old.validate().is_err());
}
#[test]
fn duplicate_method_id_and_missing_class_mapping_are_rejected() {
    let f = fixture(false, None);
    let mut old = ledger(&f.parent);
    old.methods.insert("duplicate".into(), 10);
    assert!(old.validate().is_err());
    let mut old = ledger(&f.parent);
    old.types.remove("Host");
    assert!(old.validate().is_err());
}
#[test]
fn source_mutation_capture_mismatch_and_generator_code_mismatch_are_rejected() {
    let f = fixture(false, None);
    fs::write(&f.request.class_file.path, b"tampered").unwrap();
    assert!(analyze_captured(&f.request, &f.parent).is_err());
    let mut f = fixture(false, None);
    fs::write(&f.request.capture.path, b"{}").unwrap();
    f.request.capture = Artifact::lock(&f.request.capture.path).unwrap();
    assert!(analyze_captured(&f.request, &f.parent).is_err());
    let mut f = fixture(false, None);
    f.provenance.generator_code_sha256 = "0".repeat(64);
    update_provenance(&mut f);
    assert!(analyze_captured(&f.request, &f.parent).is_err());
}
#[test]
fn parent_loader_module_and_hidden_package_boundaries_are_explicit() {
    let mut f = fixture(false, None);
    f.provenance.parent_epoch = "different".into();
    update_provenance(&mut f);
    assert!(analyze_captured(&f.request, &f.parent).is_err());
    let mut f = fixture(false, None);
    f.provenance.module.clear();
    update_provenance(&mut f);
    assert!(analyze_captured(&f.request, &f.parent).is_err());
    let mut f = fixture(false, None);
    f.provenance.loader.clear();
    update_provenance(&mut f);
    assert!(analyze_captured(&f.request, &f.parent).is_err());
    let mut f = fixture(false, None);
    f.provenance.hidden = false;
    update_provenance(&mut f);
    assert!(analyze_captured(&f.request, &f.parent).is_err());
    let mut f = fixture(false, None);
    f.provenance.lookup_host_name = "wrong/Host".into();
    update_provenance(&mut f);
    assert!(analyze_captured(&f.request, &f.parent).is_err());
}
#[test]
fn unsupported_bytecode_cannot_reserve_as_decoded_class() {
    let f = fixture(false, Some(&[0xca]));
    let template = analyze_captured(&f.request, &f.parent).unwrap();
    assert!(!template.symbolic_decode_complete);
    assert!(template.methods[0].diagnostic.is_some());
    assert!(reserve_definition(&ledger(&f.parent), &template).is_err());
}
#[test]
fn forged_template_and_exhausted_ids_leave_original_ledger_unchanged() {
    let f = fixture(false, None);
    let mut template = analyze_captured(&f.request, &f.parent).unwrap();
    let old = ledger(&f.parent);
    let copy = old.clone();
    template.methods[0].name = "forged".into();
    assert!(reserve_definition(&old, &template).is_err());
    assert_eq!(old, copy);
    let template = analyze_captured(&f.request, &f.parent).unwrap();
    let mut full = old.clone();
    full.next.runtime_type = u32::MAX;
    let copy = full.clone();
    assert!(reserve_definition(&full, &template).is_err());
    assert_eq!(full, copy);
    let mut full = old;
    full.next.definition = u64::MAX;
    let copy = full.clone();
    assert!(reserve_definition(&full, &template).is_err());
    assert_eq!(full, copy);
}
#[test]
fn duplicate_definition_and_parent_change_cannot_be_relabelled() {
    let f = fixture(false, None);
    let template = analyze_captured(&f.request, &f.parent).unwrap();
    let (mut new, d) = reserve_definition(&ledger(&f.parent), &template).unwrap();
    new.definitions.push(d);
    assert!(new.validate().is_err());
    let mut old = ledger(&f.parent);
    old.parent.namespace = "another".into();
    assert!(reserve_definition(&old, &template).is_err());
}
#[test]
fn definition_cannot_claim_an_old_method_or_symbol() {
    let f = fixture(false, None);
    let template = analyze_captured(&f.request, &f.parent).unwrap();
    let (new, _) = reserve_definition(&ledger(&f.parent), &template).unwrap();
    let mut forged = new.clone();
    forged.definitions[0].methods[0] = 10;
    assert!(forged.validate().is_err());
    let mut forged = new;
    forged.definitions[0].symbols[0] = 12;
    assert!(forged.validate().is_err());
}
#[test]
fn concrete_without_code_is_not_accepted_as_symbolically_complete() {
    let mut f = fixture(false, None);
    let mut bytes = f.request.class_file.read_verified().unwrap();
    let marker = [0, 1, 0, 9, 0, 5, 0, 6, 0, 1, 0, 7];
    let at = bytes
        .windows(marker.len())
        .position(|x| x == marker)
        .unwrap();
    bytes.splice(at + 8..bytes.len() - 2, [0, 0]);
    fs::write(&f.request.class_file.path, &bytes).unwrap();
    f.request.class_file = Artifact::lock(&f.request.class_file.path).unwrap();
    fs::write(
        &f.request.capture.path,
        serde_json::to_vec(&serde_json::json!({"class_file":f.request.class_file})).unwrap(),
    )
    .unwrap();
    f.request.capture = Artifact::lock(&f.request.capture.path).unwrap();
    f.provenance.class_file_sha256 = f.request.class_file.digest.sha256.clone();
    f.provenance.capture_sha256 = f.request.capture.digest.sha256.clone();
    update_provenance(&mut f);
    assert!(analyze_captured(&f.request, &f.parent).is_err());
}

#[test]
fn template_key_keeps_generator_member_identity_even_for_identical_code() {
    let mut f = fixture(false, None);
    let cp = vec![
        utf("p/Generator"),
        constant(7, &[1]),
        utf("java/lang/Object"),
        constant(7, &[3]),
        utf("run"),
        utf("()I"),
        utf("Code"),
        utf("value"),
        utf("I"),
        utf("other"),
    ];
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
    u2(&mut bytes, 0);
    u2(&mut bytes, 65);
    u2(&mut bytes, cp.len() as u16 + 1);
    for entry in cp {
        bytes.extend(entry);
    }
    for word in [0x21, 2, 4, 0, 0, 2] {
        u2(&mut bytes, word);
    }
    for name in [5, 10] {
        for word in [9, name, 6, 1, 7] {
            u2(&mut bytes, word);
        }
        u4(&mut bytes, 14);
        u2(&mut bytes, 1);
        u2(&mut bytes, 0);
        u4(&mut bytes, 2);
        bytes.extend([3, 0xac]);
        u2(&mut bytes, 0);
        u2(&mut bytes, 0);
    }
    u2(&mut bytes, 0);
    fs::write(&f.provenance.generator.path, bytes).unwrap();
    f.provenance.generator = Artifact::lock(&f.provenance.generator.path).unwrap();
    update_provenance(&mut f);
    let first = analyze_captured(&f.request, &f.parent).unwrap();
    f.provenance.generator_method = "other".into();
    update_provenance(&mut f);
    let second = analyze_captured(&f.request, &f.parent).unwrap();
    assert_ne!(first.key, second.key);
}
