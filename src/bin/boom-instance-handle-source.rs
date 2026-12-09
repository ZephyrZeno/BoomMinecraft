//! Offline selection tables for original REF5/9 handles, including derived receivers.
//! The produced tables and envelopes execute in assembly; this is never a VM host.
use anyhow::{Context, Result, ensure};
use boom_minecraft::{
    compiler::{
        batch_catalog::{Catalog, Header},
        classfile::{ClassFile, Field, Method},
        hierarchy::{self, Member, Metadata, Selection},
        translation_ir::Store,
        translation_plan::Artifact,
        types::ClassKey,
    },
    files,
};
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

#[derive(Parser)]
struct Arguments {
    #[arg(long)]
    request: PathBuf,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Digest {
    size: u64,
    sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha1: Option<String>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    path: PathBuf,
    digest: Digest,
}
impl Pin {
    fn check(&self) -> Result<()> {
        let actual = files::digest(&self.path)?;
        ensure!(
            actual.size == self.digest.size
                && actual.sha256 == self.digest.sha256
                && self.digest.sha1.as_ref().is_none_or(|h| *h == actual.sha1),
            "Source input changed: {}",
            self.path.display()
        );
        Ok(())
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RequestedMember {
    uid: usize,
    class_id: usize,
    name: String,
    descriptor: String,
    access: u16,
    class_sha256: String,
    code_sha256: Option<String>,
    interface: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Derived {
    type_id: usize,
    class_file: Pin,
    loader: String,
    parent: usize,
    interfaces: Vec<usize>,
    method_ids: Vec<usize>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    ir_root: PathBuf,
    input_fingerprint: String,
    ir_identity: String,
    /// Python's Source verifier binds these declarations to actual original handles.
    handle_contracts: Pin,
    namespace: Pin,
    original_type_capacity: usize,
    members: Vec<RequestedMember>,
    derived: Vec<Derived>,
    output: PathBuf,
}
struct Extra {
    key: ClassKey,
    access: u16,
    parent: usize,
    interfaces: Vec<usize>,
    methods: Vec<Method>,
    fields: Vec<Field>,
    method_ids: Vec<usize>,
}
struct Image<'a> {
    original: &'a Catalog,
    extra: BTreeMap<usize, Extra>,
    ancestry: BTreeMap<usize, BTreeSet<usize>>,
}
impl Metadata for Image<'_> {
    fn class_view(&self, id: usize) -> Result<(&ClassKey, u16, Option<usize>, &[usize])> {
        if let Some(c) = self.extra.get(&id) {
            return Ok((&c.key, c.access, Some(c.parent), &c.interfaces));
        }
        self.original.class_view(id)
    }
    fn methods(&self, id: usize) -> Result<&[Method]> {
        if let Some(c) = self.extra.get(&id) {
            Ok(&c.methods)
        } else {
            self.original.methods(id)
        }
    }
    fn fields(&self, id: usize) -> Result<&[Field]> {
        if let Some(c) = self.extra.get(&id) {
            Ok(&c.fields)
        } else {
            self.original.fields(id)
        }
    }
    fn assignable(&self, from: usize, to: usize) -> bool {
        self.ancestry
            .get(&from)
            .map_or_else(|| self.original.assignable(from, to), |a| a.contains(&to))
    }
    fn root_object(&self) -> Result<usize> {
        self.original.root_object()
    }
}
impl Image<'_> {
    fn method_id(&self, member: &Member) -> Result<usize> {
        if let Some(c) = self.extra.get(&member.owner) {
            return c
                .method_ids
                .get(member.index)
                .copied()
                .context("Derived method ordinal differs");
        }
        self.original.declared_method_id(member)
    }
    fn ancestors(&self, id: usize, active: &mut BTreeSet<usize>) -> Result<BTreeSet<usize>> {
        ensure!(
            active.len() < 256 && active.insert(id),
            "Derived hierarchy is cyclic or exceeds depth budget"
        );
        let (_, _, parent, interfaces) = self.class_view(id)?;
        let mut result = BTreeSet::from([id]);
        for p in parent.into_iter().chain(interfaces.iter().copied()) {
            result.extend(self.ancestors(p, active)?);
        }
        active.remove(&id);
        Ok(result)
    }
}
#[derive(Debug, PartialEq, Eq, Serialize)]
struct Row {
    receiver: usize,
    target: Option<usize>,
    error: u32,
}
fn selected_row(
    receiver: usize,
    selection: Selection,
    mut id: impl FnMut(&Member) -> Result<usize>,
) -> Result<Row> {
    let (target, error) = match selection {
        Selection::Method { member } => (Some(id(&member)?), 0),
        Selection::IncompatibleClassChange => (None, 13),
        Selection::AbstractMethod => (None, 14),
        Selection::IllegalAccess => (None, 15),
    };
    Ok(Row {
        receiver,
        target,
        error,
    })
}
#[derive(Serialize)]
struct Table {
    member: RequestedMember,
    label: String,
    rows: Vec<Row>,
    array_target: Option<usize>,
    array_error: u32,
    invocation: String,
}
fn label(member: &RequestedMember) -> String {
    format!(
        "boom_handle_vtable_{}_{}",
        member.uid,
        u8::from(member.interface)
    )
}
fn envelope(member: &RequestedMember) -> String {
    format!(
        "boom_handle_invoke_{}_{}",
        member.uid,
        u8::from(member.interface)
    )
}
fn assembly(tables: &[Table]) -> String {
    let mut imports = BTreeSet::from(["boom_batch_virtual_invoke".to_owned()]);
    for t in tables {
        imports.insert(format!("boom_t{}", t.member.class_id));
        for row in &t.rows {
            if let Some(uid) = row.target {
                imports.insert(format!("boom_m{uid}"));
            }
        }
        if let Some(uid) = t.array_target {
            imports.insert(format!("boom_m{uid}"));
        }
    }
    let mut text = "option casemap:none\n".to_owned();
    for name in imports {
        let kind = if name == "boom_batch_virtual_invoke" {
            "PROC"
        } else {
            "BYTE"
        };
        writeln!(text, "EXTERN {name}:{kind}").unwrap();
    }
    for t in tables {
        let rows = format!("{}_rows", t.label);
        let constraints = format!("{}_constraints", t.label);
        let array = t
            .array_target
            .map_or_else(|| "0".into(), |id| format!("OFFSET boom_m{id}"));
        write!(text,".const\nALIGN 8\nPUBLIC {}\n{} DWORD 056445350h,1,{},0\n QWORD OFFSET {rows},{array}\n DWORD {},0\n{rows} LABEL BYTE\n",t.label,t.label,t.rows.len(),t.array_error).unwrap();
        for row in &t.rows {
            let ptr = row
                .target
                .map_or_else(|| "0".into(), |id| format!("OFFSET boom_m{id}"));
            write!(
                text,
                " DWORD {},{}\n QWORD {ptr}\n",
                row.receiver, row.error
            )
            .unwrap();
        }
        write!(text,"{constraints} QWORD OFFSET boom_t{},OFFSET boom_t{}\n.code\nPUBLIC {}\n{} PROC\n lea r8,{}\n lea r9,{constraints}\n jmp boom_batch_virtual_invoke\n{} ENDP\n",t.member.class_id,t.member.class_id,t.invocation,t.invocation,t.label,t.invocation).unwrap();
    }
    text.push_str("END\n");
    text
}
fn artifact(path: &Path) -> Result<Artifact> {
    Ok(Artifact {
        path: path.display().to_string(),
        digest: files::digest(path)?,
    })
}
fn check_derived_ledger(request: &Request) -> Result<(usize, usize)> {
    request.namespace.check()?;
    let ns: serde_json::Value = serde_json::from_slice(&fs::read(&request.namespace.path)?)?;
    let prefix: Pin = serde_json::from_value(ns["base_prefix"].clone())?;
    prefix.check()?;
    let base: serde_json::Value = serde_json::from_slice(&fs::read(&prefix.path)?)?;
    let summary_pin: Pin = serde_json::from_value(base["base"]["batch_summary"].clone())?;
    summary_pin.check()?;
    let summary: serde_json::Value = serde_json::from_slice(&fs::read(&summary_pin.path)?)?;
    let loaders = summary["class_literals"]["loader_keys"]
        .as_array()
        .context("Original mirror loader keys")?;
    ensure!(
        base["original_ranges"]["types"].as_u64() == Some(request.original_type_capacity as u64),
        "Original dynamic type boundary differs"
    );
    let type_capacity = ns["type_capacity"]
        .as_u64()
        .context("Namespace type capacity")? as usize;
    let method_capacity = ns["method_capacity"]
        .as_u64()
        .context("Namespace method capacity")? as usize;
    let mut expected = derived_ledger(&base, &ns)?;
    ensure!(
        expected.len() == request.derived.len(),
        "Complete derived receiver ledger required"
    );
    for d in &request.derived {
        let g = expected
            .remove(&d.type_id)
            .context("Unexpected or repeated derived receiver")?;
        let expected_file: Pin = serde_json::from_value(g["class_file"].clone())?;
        ensure!(
            serde_json::to_value(&d.class_file)? == serde_json::to_value(expected_file)?,
            "Derived original Class authority differs"
        );
        let methods = g["methods"]
            .as_array()
            .context("Derived method ledger")?
            .iter()
            .map(|m| m["id"].as_u64().context("Derived UID").map(|v| v as usize))
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            d.method_ids == methods,
            "Derived declared method identities differ"
        );
        let loader = if let Some(s) = g["origin"]["loader"].as_str() {
            s
        } else {
            let id = g["class_mirror"]["loader"]
                .as_u64()
                .context("Generated mirror loader ID")? as usize;
            loaders
                .get(id)
                .and_then(|v| v.as_str())
                .context("Canonical generated defining loader")?
        };
        ensure!(d.loader == loader, "Actual derived defining loader differs");
        let parent = g["type"]["parent_component"]
            .as_u64()
            .or_else(|| g["class_mirror"]["superclass"].as_u64())
            .context("Derived parent authority")? as usize;
        ensure!(
            d.parent == parent,
            "Actual derived superclass identity differs"
        );
    }
    ensure!(expected.is_empty(), "Derived receiver ledger truncated");
    Ok((type_capacity, method_capacity))
}

fn derived_ledger<'a>(
    base: &'a serde_json::Value,
    ns: &'a serde_json::Value,
) -> Result<BTreeMap<usize, &'a serde_json::Value>> {
    let mut expected = BTreeMap::new();
    let named = match ns.get("all_named_additions") {
        Some(value) => value
            .as_array()
            .context("Named derived ledger array required")?
            .as_slice(),
        None => &[],
    };
    let mut arrays = Vec::new();
    for records in [
        &base["generated"],
        &ns["all_slots"],
        &ns["all_normal_additions"],
    ] {
        arrays.push(
            records
                .as_array()
                .context("Complete derived ledger array required")?
                .as_slice(),
        );
    }
    arrays.push(named);
    for records in arrays {
        for g in records {
            let id = g["type_id"].as_u64().context("Derived type ID")? as usize;
            ensure!(
                expected.insert(id, g).is_none(),
                "Duplicate derived ledger identity"
            );
        }
    }
    let first = base["original_ranges"]["types"]
        .as_u64()
        .context("Original type boundary")? as usize;
    let end = ns["type_capacity"]
        .as_u64()
        .context("Complete namespace type capacity")? as usize;
    ensure!(
        first < end && expected.keys().copied().eq(first..end),
        "Complete generated type identity coverage required"
    );
    Ok(expected)
}
fn prepare(request_path: &Path) -> Result<Artifact> {
    let request_path = files::absolute(request_path)?;
    let request: Request = serde_json::from_slice(&fs::read(&request_path)?)?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = files::absolute(request.output.parent().context("Source output parent")?)?.join(
        request
            .output
            .file_name()
            .context("Source output directory name")?,
    );
    ensure!(
        output.starts_with(root.join(".boom")) && !output.exists(),
        "Fresh ignored Source directory required"
    );
    ensure!(
        !request.members.is_empty()
            && request.members.len() <= 4096
            && request.derived.len() <= 16384,
        "Finite nonempty declaration cohort and receiver budget required"
    );
    request.handle_contracts.check()?;
    let (type_capacity, method_capacity) = check_derived_ledger(&request)?;
    let store = Store::open(&request.ir_root, &request.input_fingerprint)?;
    ensure!(
        store.identity == request.ir_identity,
        "Exact original IR identity required"
    );
    let mut inputs = BTreeMap::from([
        ("request".to_owned(), artifact(&request_path)?),
        (
            "IR_summary".into(),
            artifact(&store.root.join("summary.json"))?,
        ),
        (
            "IR_index".into(),
            artifact(&store.root.join("shards.jsonl"))?,
        ),
    ]);
    let mut headers = vec![];
    for shard in &store.shards {
        let path = store.root.join("shards").join(
            Path::new(&shard.zip.path)
                .file_name()
                .context("IR shard filename")?,
        );
        inputs.insert(format!("IR_shard_{}", shard.id), artifact(&path)?);
        headers.extend(store.read_shard::<Header>(shard.id)?);
    }
    let requested = request
        .members
        .iter()
        .map(|m| m.uid)
        .collect::<BTreeSet<_>>();
    let mut declarations = BTreeMap::new();
    for h in &headers {
        for m in &h.methods {
            if requested.contains(&m.id) {
                declarations.insert(m.id, (h.class_id, m.code_sha256.clone()));
            }
        }
    }
    let catalog = Catalog::new(headers)?;
    let layouts = catalog.layouts();
    let mut image = Image {
        original: &catalog,
        extra: BTreeMap::new(),
        ancestry: BTreeMap::new(),
    };
    let mut method_ids = BTreeSet::new();
    for d in &request.derived {
        ensure!(
            (request.original_type_capacity..type_capacity).contains(&d.type_id)
                && d.parent < catalog.nodes.len()
                && d.interfaces.iter().all(|id| *id < catalog.nodes.len()),
            "Source-owned original superclass/interface identities required"
        );
        d.class_file.check()?;
        let raw = ClassFile::parse(&fs::read(&d.class_file.path)?)?;
        ensure!(
            raw.access & 0x200 == 0 && raw.methods.len() == d.method_ids.len(),
            "Exact concrete derived Class/method inventory required"
        );
        ensure!(
            catalog.lookup(&d.loader, &raw.super_name)? == d.parent
                && raw.interface_names.len() == d.interfaces.len(),
            "Derived superclass/interface shape differs"
        );
        for (name, id) in raw.interface_names.iter().zip(&d.interfaces) {
            ensure!(
                catalog.lookup(&d.loader, name)? == *id && catalog.class_view(*id)?.1 & 0x200 != 0,
                "Exact derived interface loader resolution required"
            );
        }
        ensure!(
            d.method_ids.iter().all(|id| *id >= catalog.methods
                && *id < method_capacity
                && method_ids.insert(*id)),
            "Derived UID collision or range error"
        );
        ensure!(
            image
                .extra
                .insert(
                    d.type_id,
                    Extra {
                        key: ClassKey {
                            loader: d.loader.clone(),
                            name: raw.name
                        },
                        access: raw.access,
                        parent: d.parent,
                        interfaces: d.interfaces.clone(),
                        methods: raw.methods,
                        fields: raw.field_info,
                        method_ids: d.method_ids.clone()
                    }
                )
                .is_none(),
            "Duplicate derived type"
        );
    }
    for id in image.extra.keys() {
        let ancestors = image.ancestors(*id, &mut BTreeSet::new())?;
        image.ancestry.insert(*id, ancestors);
    }
    let receivers = layouts
        .iter()
        .filter(|l| l.candidate.is_some())
        .map(|l| l.class_id)
        .chain(image.extra.keys().copied())
        .collect::<Vec<_>>();
    ensure!(
        receivers.windows(2).all(|w| w[0] < w[1]),
        "Full receiver IDs must be ascending and unique"
    );
    let mut tables = vec![];
    let mut unique = BTreeSet::new();
    let mut target_ids = BTreeSet::new();
    for expected in &request.members {
        ensure!(
            unique.insert((expected.uid, expected.interface)),
            "Duplicate requested declaration"
        );
        let node = catalog
            .nodes
            .get(expected.class_id)
            .context("Original declaration Class")?;
        let ordinal = node
            .method_ids
            .iter()
            .position(|id| *id == expected.uid)
            .context("Original declaration UID")?;
        let m = &node.methods[ordinal];
        ensure!(
            node.origin.sha256 == expected.class_sha256
                && m.name == expected.name
                && m.descriptor == expected.descriptor
                && m.access == expected.access
                && m.access & 9 == 1
                && node.access & 1 != 0
                && (node.access & 0x200 != 0) == expected.interface
                && declarations.get(&expected.uid)
                    == Some(&(expected.class_id, expected.code_sha256.clone())),
            "Exact public original handle declaration required"
        );
        let resolved = Member {
            owner: node.id,
            index: ordinal,
            name: m.name.clone(),
            descriptor: m.descriptor.clone(),
            access: m.access,
        };
        let mut rows = vec![];
        for receiver in &receivers {
            if !image.assignable(*receiver, node.id) {
                continue;
            }
            let selection = hierarchy::select_method(
                &image,
                *receiver,
                node.id,
                &resolved,
                expected.interface,
            )?;
            let row = selected_row(*receiver, selection, |member| image.method_id(member))?;
            if let Some(id) = row.target {
                target_ids.insert(id);
            }
            rows.push(row);
        }
        let array_target = (node.id == catalog.root_object()?
            && m.access & (8 | 0x400) == 0
            && (!expected.interface || m.access & 1 != 0))
            .then_some(expected.uid);
        if let Some(id) = array_target {
            target_ids.insert(id);
        }
        tables.push(Table {
            member: expected.clone(),
            label: label(expected),
            rows,
            array_target,
            array_error: if array_target.is_some() { 0 } else { 13 },
            invocation: envelope(expected),
        });
    }
    tables.sort_by_key(|t| (t.member.uid, t.member.interface));
    fs::create_dir_all(&output)?;
    let text = assembly(&tables);
    let asm = output.join("instance-handle-dispatch.asm");
    files::write_atomic(&asm, text.as_bytes())?;
    for name in [
        "src/bin/boom-instance-handle-source.rs",
        "src/compiler/hierarchy.rs",
        "src/compiler/batch_catalog.rs",
        "src/compiler/classfile.rs",
        "src/compiler/translation_ir.rs",
        "native/kernels/batch_virtual_dispatch.inc",
    ] {
        inputs.insert(name.into(), artifact(&root.join(name))?);
    }
    inputs.insert(
        "Source_tool_binary".into(),
        artifact(&std::env::current_exe()?)?,
    );
    request.handle_contracts.check()?;
    check_derived_ledger(&request)?;
    for d in &request.derived {
        d.class_file.check()?;
    }
    for pin in inputs.values() {
        ensure!(
            files::digest(Path::new(&pin.path))? == pin.digest,
            "Source input changed during table selection"
        );
    }
    let result = serde_json::json!({"verified":true,"schema":"original_instance_handle_dispatch_source_v1","Source_only":true,"namespace":request.namespace,"handle_contracts":request.handle_contracts,"original_IR_identity":store.identity,"tables":tables,"assembly":artifact(&asm)?,"selected_target_UIDs":target_ids,"original_receiver_candidates":receivers.len()-image.extra.len(),"derived_receiver_candidates":image.extra.len(),"complete_receiver_inventory":true,"receiver_pruning":false,"owner_initialization_requested":false,"original_Java_body_modified":false,"provided_methods_added":0,"ML_LINK_Native_JVM_executed":false,"original_target_execution_proven":false,"inputs":inputs.values().collect::<Vec<_>>(),"inputs_before_after_equal":true,"full_game_ready":false});
    let receipt = output.join("verification.json");
    files::write_atomic(&receipt, &serde_json::to_vec_pretty(&result)?)?;
    artifact(&receipt)
}
fn main() -> Result<()> {
    println!(
        "{}",
        serde_json::to_string(&prepare(&Arguments::parse().request)?)?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mixed_ledger_includes_named_classes_without_relabelling() {
        let base = serde_json::json!({"original_ranges":{"types":10},"generated":[{"type_id":10}]});
        let mut ns = serde_json::json!({"all_slots":[{"type_id":11}],"all_normal_additions":[{"type_id":12}],
            "all_named_additions":[{"type_id":13,"raw_class_name":"p/Named"}],"type_capacity":14});
        let rows = derived_ledger(&base, &ns).unwrap();
        assert_eq!(
            rows.keys().copied().collect::<Vec<_>>(),
            vec![10, 11, 12, 13]
        );
        assert_eq!(rows[&13]["raw_class_name"], "p/Named");
        ns.as_object_mut().unwrap().remove("all_named_additions");
        assert!(derived_ledger(&base, &ns).is_err());
        ns["type_capacity"] = 13.into();
        assert_eq!(derived_ledger(&base, &ns).unwrap().len(), 3);
    }
    #[test]
    fn mixed_ledger_rejects_named_duplicates_gaps_and_wrong_shape() {
        let base = serde_json::json!({"original_ranges":{"types":10},"generated":[{"type_id":10}]});
        for named in [
            serde_json::json!([{"type_id":10}]),
            serde_json::json!([{"type_id":12}]),
            serde_json::json!(null),
        ] {
            let ns = serde_json::json!({"all_slots":[],"all_normal_additions":[],"all_named_additions":named,"type_capacity":12});
            assert!(derived_ledger(&base, &ns).is_err());
        }
    }
    #[test]
    fn errors_keep_the_original_runtime_codes_and_no_callee() {
        for (selection, code) in [
            (Selection::IncompatibleClassChange, 13),
            (Selection::AbstractMethod, 14),
            (Selection::IllegalAccess, 15),
        ] {
            assert_eq!(
                selected_row(7, selection, |_| panic!(
                    "Error row must not allocate a method"
                ))
                .unwrap(),
                Row {
                    receiver: 7,
                    target: None,
                    error: code
                }
            );
        }
    }
    #[test]
    fn envelope_preserves_the_full_table_and_normal_entry_addresses() {
        let member = RequestedMember {
            uid: 42,
            class_id: 3,
            name: "f".into(),
            descriptor: "()Ljava/lang/Object;".into(),
            access: 1,
            class_sha256: "a".repeat(64),
            code_sha256: Some("b".repeat(64)),
            interface: true,
        };
        let table = Table {
            label: label(&member),
            invocation: envelope(&member),
            member,
            rows: vec![
                Row {
                    receiver: 7,
                    target: Some(88),
                    error: 0,
                },
                Row {
                    receiver: 9,
                    target: None,
                    error: 14,
                },
            ],
            array_target: None,
            array_error: 13,
        };
        let code = assembly(&[table]);
        assert!(code.contains(" DWORD 7,0\n QWORD OFFSET boom_m88\n DWORD 9,14\n QWORD 0\n"));
        assert!(code.contains("DWORD 056445350h,1,2,0"));
        assert!(code.contains("QWORD OFFSET boom_t3,OFFSET boom_t3"));
        assert!(code.contains("jmp boom_batch_virtual_invoke"));
        assert!(code.contains("EXTERN boom_batch_virtual_invoke:PROC"));
        assert!(!code.contains("boom_m88_body") && !code.contains("class_ensure"));
    }
}
