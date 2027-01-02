//! Recompile finite original methods against the complete locked nominal world.
//! This build tool emits unlinked assembly and unresolved contracts, never a VM.
use super::{
    batch_catalog::{Catalog, Header, Layout},
    batch_compile::{MethodResult, Symbols, context32_initialization_calls},
    batch_types::{Environment, Universe},
    classfile::ClassFile,
    numeric, symbolic,
    translation_ir::{Class, Store},
    translation_plan::Artifact,
};
use crate::{bytecode::ClassArchives, files, jdk_classes, lock::InputLock, parallel};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs, path::Path};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub class_id: usize,
    pub method_id: usize,
    pub class_sha256: String,
    pub code_sha256: String,
    pub name: String,
    pub descriptor: String,
}

#[derive(Serialize)]
pub struct ReplayedMethod {
    pub class_id: usize,
    pub class_sha256: String,
    pub original_method_index: usize,
    pub original_code_bytes: usize,
    pub method: MethodResult,
    pub assembly: Option<Artifact>,
}

#[derive(Serialize)]
pub struct Report {
    pub schema: u32,
    pub mode: &'static str,
    pub input_fingerprint: String,
    pub ir_identity: String,
    pub nominal_classes: usize,
    pub nominal_methods: usize,
    pub requests: usize,
    pub assembly_emitted: usize,
    pub failed_methods: usize,
    pub methods: Vec<ReplayedMethod>,
    pub locked_original_inputs_rechecked: bool,
    pub nominal_ids_preserved: bool,
    pub runtime_admission_complete: bool,
    pub full_game_ready: bool,
}

fn check_original(class: &Class, bytes: &[u8]) -> Result<ClassFile> {
    ensure!(
        files::digest_bytes(bytes).sha256 == class.origin.sha256
            && bytes.len() >= 8
            && u16::from_be_bytes([bytes[6], bytes[7]]) == class.origin.java_class_major,
        "Original Class bytes or version differ from the locked IR"
    );
    let source = ClassFile::parse(bytes)?;
    ensure!(
        source.name == class.name
            && source.access == class.access
            && source.super_name == class.superclass
            && source.interface_names == class.interfaces
            && source.nest_host == class.nest_host
            && source.nest_members == class.nest_members
            && source.field_info.len() == class.fields.len()
            && source.field_info.iter().zip(&class.fields).all(|(a, b)| {
                a.name == b.name
                    && a.descriptor == b.descriptor
                    && a.access == b.access
                    && a.constant_value == b.constant_value
            })
            && source.methods.len() == class.methods.len()
            && source.methods.iter().zip(&class.methods).all(|(a, b)| {
                a.name == b.name
                    && a.descriptor == b.descriptor
                    && a.access == b.access
                    && a.code
                        .as_ref()
                        .map(|c| files::digest_bytes(&c.bytes).sha256)
                        == b.code_sha256
            }),
        "Complete original Class declarations differ from the locked IR"
    );
    for (index, value) in &class.constants {
        ensure!(
            symbolic::constant(&source, *index)? == *value,
            "Original symbolic constant differs from the locked IR"
        );
    }
    Ok(source)
}

fn request_index(
    request: &Request,
    class: &Class,
    node: &super::batch_catalog::Node,
) -> Result<usize> {
    ensure!(
        class.class_id == request.class_id
            && node.origin == class.origin
            && request.class_sha256 == class.origin.sha256,
        "Requested original Class identity differs"
    );
    let index = node
        .method_ids
        .iter()
        .position(|id| *id == request.method_id)
        .context("Requested original method belongs to another class")?;
    let method = class
        .methods
        .get(index)
        .context("Missing original IR method")?;
    ensure!(
        method.id == request.method_id
            && method.name == request.name
            && method.descriptor == request.descriptor
            && method.code_sha256.as_deref() == Some(request.code_sha256.as_str())
            && method.access & 0x500 == 0,
        "Requested original declaration or Code differs; native/abstract needs another provider"
    );
    Ok(index)
}

fn validate_requests(requests: &[Request]) -> Result<()> {
    ensure!(
        (1..=4096).contains(&requests.len()),
        "Replay request budget is 1..=4096"
    );
    let ids: BTreeSet<_> = requests.iter().map(|r| r.method_id).collect();
    ensure!(
        ids.len() == requests.len(),
        "Duplicate original method replay request"
    );
    for request in requests {
        for digest in [&request.class_sha256, &request.code_sha256] {
            ensure!(
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "Exact lowercase source SHA256 required"
            );
        }
    }
    Ok(())
}

pub fn replay(
    inputs: &InputLock,
    jdk_path: &Path,
    ir_path: &Path,
    requests: &[Request],
    output: &Path,
    workers: usize,
) -> Result<Report> {
    validate_requests(requests)?;
    ensure!(!output.exists(), "Replay output must be fresh");
    ReplaySession::open(inputs, jdk_path, ir_path, workers)?.compile(requests, output)
}

// Keep the nominal world only for one launch. The directory layout, JDK
// manifest and IR index must remain identical across all dependency rounds.
#[derive(PartialEq, Eq)]
struct ReplayPins {
    jdk: files::FileDigest,
    summary: files::FileDigest,
    index: files::FileDigest,
}

impl ReplayPins {
    fn read(jdk_path: &Path, ir_path: &Path) -> Result<Self> {
        Ok(Self {
            jdk: files::digest(jdk_path)?,
            summary: files::digest(&ir_path.join("summary.json"))?,
            index: files::digest(&ir_path.join("shards.jsonl"))?,
        })
    }

    fn verify(&self, jdk_path: &Path, ir_path: &Path) -> Result<()> {
        ensure!(
            *self == Self::read(jdk_path, ir_path)?,
            "JDK manifest or IR catalog changed during original replay"
        );
        Ok(())
    }
}

pub struct ReplaySession<'a> {
    inputs: &'a InputLock,
    jdk_path: &'a Path,
    pins: ReplayPins,
    store: Store,
    catalog: Catalog,
    universe: Universe,
    layouts: Vec<Layout>,
    symbols: Symbols,
    base: jdk_classes::ClassInputs,
    started: bool,
    client: bool,
    pub(super) lambdas: super::client_lambdas::Pool,
    forms: std::collections::BTreeMap<usize, (Class, ClassFile)>,
}

// Original dependency classes are decoded on demand. Generated classes
// already live in the session and can be borrowed by a translation window.
pub(super) enum DependencyClass<'a> {
    Original(Box<(Class, ClassFile)>),
    Generated(&'a Class, &'a ClassFile),
}

impl DependencyClass<'_> {
    pub(super) fn pair(&self) -> (&Class, &ClassFile) {
        match self {
            Self::Original(pair) => (&pair.0, &pair.1),
            Self::Generated(ir, source) => (ir, source),
        }
    }
}

impl<'a> ReplaySession<'a> {
    pub fn open(
        inputs: &'a InputLock,
        jdk_path: &'a Path,
        ir_path: &Path,
        workers: usize,
    ) -> Result<Self> {
        Self::open_for(inputs, jdk_path, ir_path, workers, false)
    }

    pub(super) fn open_client(
        inputs: &'a InputLock,
        jdk_path: &'a Path,
        ir_path: &Path,
        workers: usize,
    ) -> Result<Self> {
        Self::open_for(inputs, jdk_path, ir_path, workers, true)
    }

    fn open_for(
        inputs: &'a InputLock,
        jdk_path: &'a Path,
        ir_path: &Path,
        workers: usize,
        client: bool,
    ) -> Result<Self> {
        ensure!(
            (1..=64).contains(&workers),
            "Replay worker budget is 1..=64"
        );
        inputs.verify()?;
        let pins = ReplayPins::read(jdk_path, ir_path)?;
        let base = jdk_classes::ClassInputs::read(jdk_path, inputs)?;
        let store = Store::open(ir_path, &inputs.fingerprint)?;
        ensure!(
            store.jdk_fingerprint == base.fingerprint(),
            "Locked IR JDK identity differs"
        );
        let headers: Vec<Header> = parallel::ordered_map(&store.shards, workers, |index, _| {
            store.read_shard::<Header>(index)
        })?
        .results
        .into_iter()
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect();
        let candidates = headers
            .iter()
            .filter(|h| client && h.constants.1)
            .map(|h| h.class_id)
            .collect::<BTreeSet<_>>();
        let catalog = Catalog::with_packages(headers, base.packages()?)?;
        ensure!(
            catalog.nodes.len() == store.classes && catalog.methods == store.methods,
            "Whole nominal identity coverage differs"
        );
        let universe = Universe::new(&catalog)?;
        let layouts = catalog.layouts();
        let symbols = Symbols::new()?;
        pins.verify(jdk_path, &store.root)?;
        let mut session = Self {
            inputs,
            jdk_path,
            pins,
            store,
            catalog,
            universe,
            layouts,
            symbols,
            base,
            started: false,
            client,
            lambdas: super::client_lambdas::Pool::default(),
            forms: Default::default(),
        };
        if client && !candidates.is_empty() {
            let pool = super::client_lambdas::Pool::discover(&session, &candidates)?;
            pool.extend(&mut session.catalog)?;
            session.universe = Universe::new(&session.catalog)?;
            session.layouts = session.catalog.layouts();
            session.lambdas = pool;
            session.verify_graph_inputs()?;
        }
        Ok(session)
    }

    pub(super) fn append_forms(&mut self, forms: Vec<(Class, ClassFile)>) -> Result<()> {
        ensure!(
            !self.started && self.forms.is_empty(),
            "Late hidden class extension"
        );
        let base = self.catalog.nodes.len();
        if !forms.is_empty() {
            for (ir, source) in forms {
                self.catalog.append_form(&ir)?;
                self.forms.insert(ir.class_id, (ir, source));
            }
            self.layouts = self.catalog.layouts();
        }
        // Reserve the same type range on the first, empty client launch.
        self.universe = Universe::with_form_slots(&self.catalog, base)?;
        Ok(())
    }

    pub(super) fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    pub(super) fn layouts(&self) -> &[Layout] {
        &self.layouts
    }

    /// Reuse the exact module snapshot pinned by this replay. Its descriptor
    /// set includes JDK modules that contribute no ordinary class files.
    pub(super) fn system_modules(&self) -> Result<crate::boot_modules::Snapshot> {
        let jdk_classes::ClassInputs::System(system) = &self.base else {
            anyhow::bail!("Module registration needs resolved system classes")
        };
        let pinned = &system.module_snapshot;
        let snapshot = crate::boot_modules::Snapshot::read(&pinned.path, self.inputs)?;
        ensure!(
            snapshot.fingerprint == system.module_snapshot_fingerprint
                && files::digest(&pinned.path)? == pinned.digest,
            "System module snapshot changed during client compilation"
        );
        Ok(snapshot)
    }

    pub(super) fn universe(&self) -> &Universe {
        &self.universe
    }

    pub(super) fn verify_graph_inputs(&self) -> Result<()> {
        self.inputs.verify()?;
        self.pins.verify(self.jdk_path, &self.store.root)?;
        self.store.verify_shards()
    }

    fn original(&self, class: &Class, archives: &ClassArchives) -> Result<ClassFile> {
        let node = self
            .catalog
            .nodes
            .get(class.class_id)
            .context("IR class is outside the nominal world")?;
        ensure!(
            node.origin == class.origin
                && node
                    .method_ids
                    .iter()
                    .copied()
                    .eq(class.methods.iter().map(|m| m.id)),
            "Original class or method identities changed"
        );
        check_original(class, &self.original_bytes(&class.origin, archives)?)
    }

    // A same-launch translation hit must recheck the current class bytes too.
    // Both providers check the class digest against the locked origin.
    pub(super) fn original_bytes(
        &self,
        origin: &crate::bytecode::ClassOrigin,
        archives: &ClassArchives,
    ) -> Result<Vec<u8>> {
        if jdk_classes::is_system(origin) {
            let (bytes, actual) = self.base.read_class(self.jdk_path, &origin.binary_name)?;
            ensure!(&actual == origin, "Original JDK source changed");
            Ok(bytes)
        } else {
            archives.read(&self.inputs.file(&origin.source_id)?.path, origin)
        }
    }

    /// Read only the classes reached by this wave, retaining the original nominal IDs.
    pub(super) fn visit_classes(
        &self,
        ids: &BTreeSet<usize>,
        archives: &ClassArchives,
        mut visit: impl FnMut(&Class, &ClassFile) -> Result<()>,
    ) -> Result<()> {
        self.visit_inputs(ids, archives, |input| {
            let (class, source) = input.pair();
            visit(class, source)
        })
    }

    pub(super) fn visit_inputs<'s>(
        &'s self,
        ids: &BTreeSet<usize>,
        archives: &ClassArchives,
        mut visit: impl FnMut(DependencyClass<'s>) -> Result<()>,
    ) -> Result<()> {
        let mut pending = ids.clone();
        for shard in &self.store.shards {
            if !shard.entries.iter().any(|e| pending.contains(&e.class_id)) {
                continue;
            }
            for class in self
                .store
                .read_matching::<Class>(shard.id, |id| pending.contains(&id))?
            {
                ensure!(
                    pending.remove(&class.class_id),
                    "Duplicate or unrequested dependency class"
                );
                let source = self.original(&class, archives)?;
                visit(DependencyClass::Original(Box::new((class, source))))?;
            }
        }
        for id in pending {
            if let Some((ir, source)) = self.forms.get(&id) {
                ensure!(
                    ir.class_id == id && self.catalog.nodes[id].origin == ir.origin,
                    "Changed hidden class input"
                );
                visit(DependencyClass::Generated(ir, source))?;
                continue;
            }
            let g = self
                .lambdas
                .generated(id)
                .context("Missing dependency class")?;
            ensure!(
                g.ir.class_id == id && self.catalog.nodes[id].origin == g.ir.origin,
                "Invalid generated dependency"
            );
            visit(DependencyClass::Generated(&g.ir, &g.raw))?;
        }
        Ok(())
    }

    pub(super) fn translate<T>(
        &self,
        class: &Class,
        source: &ClassFile,
        index: usize,
        publish: impl FnOnce(String) -> Result<T>,
    ) -> (MethodResult, Option<T>) {
        let mut env = Environment::new(
            &self.catalog,
            &self.universe,
            &self.layouts,
            class.class_id,
            index,
        )
        .with_hierarchy_replay();
        env.client_stack_budget = self.client;
        if let Some(g) = self.lambdas.generated(class.class_id)
            && class.methods[index].id == g.entry.sam
        {
            env = env.with_lambda_target(g.entry.caller, &g.plan.implementation);
        }
        let mut method = MethodResult {
            id: class.methods[index].id,
            name: class.methods[index].name.clone(),
            descriptor: class.methods[index].descriptor.clone(),
            code_sha256: class.methods[index].code_sha256.clone(),
            stage: "operand_verification".into(),
            operand_verified: false,
            assembly_emitted: false,
            assembly_unit: None,
            diagnostic: None,
            references: vec![],
            bindings: vec![],
            deferred_types: vec![],
        };
        let attempt = (|| -> Result<T> {
            let prepared = numeric::prepare_symbolic_method(source, index, class, &env)?;
            method.operand_verified = true;
            method.references = prepared.reference_maps();
            method.stage = "assembly_generation".into();
            let (body, _) = numeric::emit_prepared_linked_function(
                source,
                index,
                class.methods[index].id,
                &env,
                &prepared,
            )?;
            let body = context32_initialization_calls(&body);
            let artifact = publish(body)?;
            method.assembly_emitted = true;
            method.stage = "assembly_emitted_unlinked".into();
            Ok(artifact)
        })();
        let assembly = match attempt {
            Ok(artifact) => Some(artifact),
            Err(error) => {
                method.diagnostic = Some(format!("{error:#}"));
                None
            }
        };
        method.bindings = env.bindings.into_inner();
        method.deferred_types = env.deferred_types.into_inner();
        (method, assembly)
    }

    pub fn compile(&mut self, requests: &[Request], output: &Path) -> Result<Report> {
        validate_requests(requests)?;
        ensure!(!output.exists(), "Replay output must be fresh");
        let inputs = self.inputs;
        let jdk_path = self.jdk_path;
        let store = &self.store;
        self.pins.verify(jdk_path, &store.root)?;
        if self.started {
            inputs.verify()?;
            self.base = jdk_classes::ClassInputs::read(jdk_path, inputs)?;
            ensure!(
                store.jdk_fingerprint == self.base.fingerprint(),
                "Changed replay JDK identity"
            );
            store.verify_shards()?;
        }
        self.started = true;
        let catalog = &self.catalog;
        let archives = ClassArchives::default();
        let wanted: BTreeSet<_> = requests.iter().map(|r| r.class_id).collect();
        ensure!(
            wanted.iter().all(|id| *id < catalog.nodes.len()),
            "Requested class is outside the nominal world"
        );
        fs::create_dir_all(output)?;
        let output = files::absolute(output)?;
        let mut results = vec![];
        for shard in &store.shards {
            if !shard
                .entries
                .iter()
                .any(|entry| wanted.contains(&entry.class_id))
            {
                continue;
            }
            for class in store.read_matching::<Class>(shard.id, |id| wanted.contains(&id))? {
                ensure!(
                    wanted.contains(&class.class_id),
                    "Unexpected original IR class"
                );
                let node = &catalog.nodes[class.class_id];
                let source = self.original(&class, &archives)?;
                for request in requests.iter().filter(|r| r.class_id == class.class_id) {
                    let index = request_index(request, &class, node)?;
                    let code_bytes = source.methods[index]
                        .code
                        .as_ref()
                        .context("Original Java Code required")?
                        .bytes
                        .len();
                    let (method, assembly) = self.translate(&class, &source, index, |body| {
                        let (text, _, _) = self.symbols.module(&body);
                        let path = output.join(format!("method-{}.asm", request.method_id));
                        files::write_atomic(&path, text.as_bytes())?;
                        Ok(Artifact {
                            path: path.display().to_string(),
                            digest: files::digest(&path)?,
                        })
                    });
                    results.push(ReplayedMethod {
                        class_id: class.class_id,
                        class_sha256: class.origin.sha256.clone(),
                        original_method_index: index,
                        original_code_bytes: code_bytes,
                        method,
                        assembly,
                    });
                }
            }
        }
        ensure!(
            results.len() == requests.len(),
            "Missing original method replay result"
        );
        results.sort_by_key(|r| r.method.id);
        inputs.verify()?;
        self.pins.verify(jdk_path, &store.root)?;
        let report = Report {
            schema: 1,
            mode: "original_method_replay_unlinked",
            input_fingerprint: inputs.fingerprint.clone(),
            ir_identity: store.identity.clone(),
            nominal_classes: store.classes,
            nominal_methods: store.methods,
            requests: requests.len(),
            assembly_emitted: results.iter().filter(|r| r.method.assembly_emitted).count(),
            failed_methods: results
                .iter()
                .filter(|r| !r.method.assembly_emitted)
                .count(),
            methods: results,
            locked_original_inputs_rechecked: true,
            nominal_ids_preserved: true,
            runtime_admission_complete: false,
            full_game_ready: false,
        };
        files::write_atomic(
            &output.join("report.json"),
            &serde_json::to_vec_pretty(&report)?,
        )?;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_pins_reject_each_changed_input_and_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let jdk = root.join("jdk");
        let files = [
            jdk.clone(),
            root.join("summary.json"),
            root.join("shards.jsonl"),
        ];
        for f in &files {
            fs::write(f, b"old").unwrap();
        }
        let pins = ReplayPins::read(&jdk, root).unwrap();
        for f in &files {
            fs::write(f, b"new").unwrap();
            assert!(pins.verify(&jdk, root).is_err());
            fs::remove_file(f).unwrap();
            assert!(pins.verify(&jdk, root).is_err());
            fs::write(f, b"old").unwrap();
            pins.verify(&jdk, root).unwrap();
        }
    }

    fn original_fixture() -> (Vec<u8>, Class, Catalog) {
        // Complete Class bytes go through the ordinary parser/decoder. The
        // nominal ID stays 0 rather than being renumbered by the request list.
        let bytes = symbolic::fixture(&[(5, 6, &[0x1a, 0xac])]);
        let source = ClassFile::parse(&bytes).unwrap();
        let method = &source.methods[0];
        let mut decoder = symbolic::Decoder::new(&source);
        let body = decoder.method(method).unwrap();
        let class: Class = serde_json::from_value(serde_json::json!({
            "schema": 1, "class_id": 0,
            "origin": {"loader": "vanilla-application", "binary_name": "p.IR",
                "source_id": "fixture", "jar_entry": "p/IR.class",
                "java_class_major": 65, "sha256": files::digest_bytes(&bytes).sha256,
                "generated": null},
            "name": source.name, "access": source.access, "superclass": source.super_name,
            "interfaces": source.interface_names, "fields": [], "nest_host": null,
            "nest_members": null, "record_components": null, "source_file": null,
            "constants": decoder.constants,
            "methods": [{"id": 0, "name": method.name, "descriptor": method.descriptor,
                "access": method.access, "signature": symbolic::MethodType::parse(&method.descriptor).unwrap(),
                "code_sha256": files::digest_bytes(&method.code.as_ref().unwrap().bytes).sha256,
                "body_kind": "java", "body": body, "line_numbers": [], "diagnostic": null}],
            "diagnostic": null, "type_layout_and_link_verified": false, "assembly_emitted": false
        })).unwrap();
        let catalog = Catalog::new(vec![
            serde_json::from_value(serde_json::to_value(&class).unwrap()).unwrap(),
        ])
        .unwrap();
        (bytes, class, catalog)
    }
    fn exact_request(class: &Class) -> Request {
        Request {
            class_id: class.class_id,
            method_id: class.methods[0].id,
            class_sha256: class.origin.sha256.clone(),
            code_sha256: class.methods[0].code_sha256.clone().unwrap(),
            name: class.methods[0].name.clone(),
            descriptor: class.methods[0].descriptor.clone(),
        }
    }
    fn request(id: usize) -> Request {
        Request {
            class_id: 1,
            method_id: id,
            class_sha256: "1".repeat(64),
            code_sha256: "2".repeat(64),
            name: "m".into(),
            descriptor: "()V".into(),
        }
    }
    #[test]
    fn rejects_duplicate_requests_before_any_input_or_output_work() {
        assert!(validate_requests(&[request(7), request(7)]).is_err());
        assert!(validate_requests(&[]).is_err());
        assert!(validate_requests(&[request(7), request(8)]).is_ok());
    }
    #[test]
    fn source_digest_must_be_exact_and_canonical() {
        let mut r = request(1);
        r.class_sha256 = "ABC".repeat(22);
        assert!(validate_requests(&[r]).is_err());
        let mut r = request(1);
        r.code_sha256 = "z".repeat(64);
        assert!(validate_requests(&[r]).is_err());
    }
    #[test]
    fn original_bytes_and_complete_declarations_are_rechecked() {
        let (bytes, mut class, _) = original_fixture();
        assert!(check_original(&class, &bytes).is_ok());
        let mut changed = bytes.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(check_original(&class, &changed).is_err());
        class.methods[0].access ^= 0x0008;
        assert!(check_original(&class, &bytes).is_err());
        class.methods[0].access ^= 0x0008;
        class.nest_host = Some("forged/Host".into());
        assert!(check_original(&class, &bytes).is_err());
    }
    #[test]
    fn full_code_digest_not_only_declaration_must_match() {
        let (bytes, mut class, _) = original_fixture();
        class.methods[0].code_sha256 = Some("0".repeat(64));
        assert!(check_original(&class, &bytes).is_err());
    }
    #[test]
    fn global_owner_and_method_ids_cannot_be_rebased() {
        let (_, class, catalog) = original_fixture();
        let mut request = exact_request(&class);
        assert_eq!(
            request_index(&request, &class, &catalog.nodes[0]).unwrap(),
            0
        );
        request.method_id = 1;
        assert!(request_index(&request, &class, &catalog.nodes[0]).is_err());
        request = exact_request(&class);
        request.class_id = 1;
        assert!(request_index(&request, &class, &catalog.nodes[0]).is_err());
        request = exact_request(&class);
        request.descriptor = "()V".into();
        assert!(request_index(&request, &class, &catalog.nodes[0]).is_err());
    }
    #[test]
    fn native_and_abstract_declarations_are_not_java_code() {
        let (_, mut class, catalog) = original_fixture();
        let request = exact_request(&class);
        for access in [0x0100, 0x0400] {
            let before = class.methods[0].access;
            class.methods[0].access |= access;
            assert!(request_index(&request, &class, &catalog.nodes[0]).is_err());
            class.methods[0].access = before;
        }
    }
    #[test]
    fn unknown_request_fields_cannot_silently_change_the_protocol() {
        assert!(
            serde_json::from_str::<Request>(
                r#"{"class_id":0,"method_id":0,
            "class_sha256":"a","code_sha256":"b","name":"m","descriptor":"()V",
            "implemented":true}"#
            )
            .is_err()
        );
    }
}
