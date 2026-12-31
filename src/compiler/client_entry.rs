//! Prepare vanilla client entry objects during play. These objects still need
//! the application linker, dynamic dispatch and the assembly runtime.
use super::{
    client_bootstrap, client_calls, client_graph, client_metadata, client_natives,
    original_replay::{ReplaySession, Request},
    translation_ir::{Class, Store},
};
use crate::{
    assembly_cache,
    files::{self, FileDigest},
    jdk,
    jdk_classes::ClassInputs,
    lock::InputLock,
    startup::ClientJarEntry,
    tools,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Unit {
    method_id: usize,
    code_sha256: String,
    assembly: FileDigest,
    object: FileDigest,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    key: String,
    generation: String,
    class_sha256: String,
    system: usize,
    ir_identity: String,
    report: FileDigest,
    dependencies: FileDigest,
    natives: FileDigest,
    metadata: FileDigest,
    calls: FileDigest,
    units: Vec<Unit>,
    forms: super::client_hidden::Plan,
    linked: bool,
    game_executed: bool,
}

// Do not follow a pointer into another checkout. Older pointers may still
// contain the previous drive letter. Keep only the local generation name.
fn generation(root: &Path, pointer: &str, collection: &str) -> Result<PathBuf> {
    let location = Path::new(pointer.trim());
    let name = location
        .file_name()
        .context("Missing client generation name")?;
    ensure!(
        location
            .parent()
            .is_some_and(|p| p.ends_with(Path::new(".boom").join(collection)))
            && !location
                .components()
                .any(|p| matches!(p, std::path::Component::ParentDir)),
        "Unexpected client input location"
    );
    let dir = root.join(".boom").join(collection).join(name);
    jdk::plain_chain(&dir)?;
    Ok(dir)
}

fn requests(store: &Store, entry: &ClientJarEntry) -> Result<Vec<Request>> {
    let mut matches = store
        .shards
        .iter()
        .flat_map(|s| s.entries.iter().map(move |e| (s.id, e)))
        .filter(|(_, e)| e.class_sha256 == entry.class_sha256);
    let (shard, index) = matches
        .next()
        .context("Client Main missing from the locked IR")?;
    ensure!(
        matches.next().is_none() && index.class_diagnostic.is_none(),
        "Ambiguous or unsupported client Main"
    );
    let mut classes = store.read_matching::<Class>(shard, |id| id == index.class_id)?;
    let class = classes.pop().context("Client Main IR is missing")?;
    ensure!(
        classes.is_empty()
            && class.name == entry.class.replace('.', "/")
            && class.class_id == index.class_id
            && class.origin.source_id == "client-game"
            && class.origin.sha256 == entry.class_sha256
            && class.diagnostic.is_none(),
        "Different client class in symbolic IR"
    );
    let mut list = Vec::new();
    for m in class.methods {
        if m.access & 0x500 != 0 {
            continue;
        }
        ensure!(
            m.diagnostic.is_none() && m.body.is_some(),
            "Incomplete client method IR"
        );
        list.push(Request {
            class_id: class.class_id,
            method_id: m.id,
            class_sha256: entry.class_sha256.clone(),
            code_sha256: m.code_sha256.context("Client method lacks original Code")?,
            name: m.name,
            descriptor: m.descriptor,
        });
    }
    list.sort_by_key(|m| m.method_id);
    ensure!(
        !list.is_empty()
            && list.windows(2).all(|w| w[0].method_id != w[1].method_id)
            && list
                .iter()
                .filter(|m| m.name == entry.method
                    && m.descriptor == entry.descriptor
                    && m.code_sha256 == entry.bytecode_sha256)
                .count()
                == 1,
        "Client main Code differs from its JAR"
    );
    Ok(list)
}

fn verify(cache: &Path, receipt: &Receipt, key: &str, requested: &[Request]) -> Result<()> {
    ensure!(
        !requested.is_empty()
            && receipt.key == key
            && !receipt.linked
            && !receipt.game_executed
            && receipt.class_sha256 == requested[0].class_sha256
            && receipt.units.len() == requested.len(),
        "Wrong cached client entry"
    );
    let directory = files::safe_join(cache, &receipt.generation)?;
    ensure!(
        directory.parent() == Some(cache) && receipt.generation.starts_with("entry-"),
        "Invalid client generation"
    );
    let code = directory.join("code");
    jdk::plain_chain(&code)?;
    let check = |name: &str, expected: &FileDigest| -> Result<()> {
        let path = code.join(name);
        jdk::plain_chain(&path)?;
        ensure!(
            expected.size > 0 && files::digest(&path)? == *expected,
            "Changed client entry artifact {name}"
        );
        Ok(())
    };
    check("report.json", &receipt.report)?;
    for (u, r) in receipt.units.iter().zip(requested) {
        ensure!(
            u.method_id == r.method_id && u.code_sha256 == r.code_sha256,
            "Wrong client entry method"
        );
        check(&format!("method-{}.asm", u.method_id), &u.assembly)?;
        check(&format!("method-{}.obj", u.method_id), &u.object)?;
    }
    Ok(())
}

pub(crate) struct Prepared {
    pub roots: usize,
    pub hit: bool,
    pub methods: usize,
    pub natives: usize,
    pub vulkan: usize,
    pub remaining: usize,
    pub calls: usize,
    pub launch: LaunchInputs,
}

/// Only the objects read and checked during graph replay are eligible to link.
pub(crate) struct LaunchInputs {
    pub key: String,
    pub objects: std::collections::BTreeMap<PathBuf, FileDigest>,
    pub imports: std::collections::BTreeSet<String>,
    pub withheld: std::collections::BTreeMap<usize, String>,
    pub main: usize,
    pub phases: [usize; 3],
    pub early: [usize; super::client_lookup::EARLY.len()],
    pub string_array: usize,
    pub(super) forms: Option<(super::client_hidden::Plan, super::client_hidden::Sources)>,
    pub classes: std::collections::BTreeMap<usize, String>,
    pub(super) initializers: Option<[Initializer; 2]>,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub(super) struct Initializer {
    pub class: usize,
    pub method: usize,
}

pub(super) const LOGGING: &str = "com/mojang/logging/LogUtils";
pub(super) const SWITCH: &str = "java/lang/runtime/SwitchBootstraps";

// Resolve the two original bootstrap paths against this image. Never accept
// a class name, nominal number or entry address from the command line.
fn initializer(
    store: &Store,
    lookup: &super::client_lookup::Roots,
    link: &client_graph::LinkInputs,
    name: &str,
    loader: &str,
    source: &str,
) -> Result<Initializer> {
    let slot = super::client_services::slot(loader).context("Unknown loader")?;
    let binary_name = name.replace('/', ".");
    let mut ids = lookup
        .builtin_names
        .iter()
        .filter(|(_, (s, n, _))| *s == slot && n == &binary_name);
    let (&class, (_, _, sha)) = ids.next().context("Missing initializer owner")?;
    ensure!(ids.next().is_none(), "Ambiguous initializer owner");
    let shard = store
        .shards
        .iter()
        .find(|s| s.entries.iter().any(|e| e.class_id == class))
        .context("Missing initializer shard")?;
    let owners = store.read_matching::<super::batch_catalog::Header>(shard.id, |id| id == class)?;
    let [header] = owners.as_slice() else {
        anyhow::bail!("Missing or ambiguous initializer source")
    };
    ensure!(
        header.class_id == class
            && header.name == name
            && header.origin.loader == loader
            && header.origin.source_id == source
            && header.origin.sha256 == *sha
            && header.origin.generated.is_none()
            && header.diagnostic.is_none()
            && link.defines(&format!("boom_class{class}")),
        "Different initializer source for {name}"
    );
    let mut methods = header.methods.iter().filter(|m| m.name == "<clinit>");
    let m = methods.next().context("Missing class initializer")?;
    ensure!(
        methods.next().is_none()
            && m.descriptor == "()V"
            && m.access & 0x508 == 8
            && m.code_sha256.is_some()
            && link.defines(&format!("boom_m{}_body", m.id)),
        "Uncompiled class initializer for {name}"
    );
    Ok(Initializer {
        class,
        method: m.id,
    })
}

fn inspect(
    cache: &Path,
    receipt: &Receipt,
    key: &str,
    requested: &[Request],
    store: &Store,
    lookup: &super::client_lookup::Roots,
    hit: bool,
    sources: &super::client_hidden::Sources,
    diagnose_initializers: bool,
) -> Result<Prepared> {
    verify(cache, receipt, key, requested)?;
    let code = cache.join(&receipt.generation).join("code");
    let phases = client_bootstrap::phases(store, receipt.system)?;
    let mut summary = client_graph::verify(
        &code,
        key,
        &store.identity,
        requested,
        &receipt.dependencies,
        &phases,
        lookup,
    )?;
    let natives = client_natives::verify(store, &code, key, &receipt.natives, &mut summary.link)?;
    let (metadata_natives, string_array, classes) = client_metadata::verify(
        store,
        &code,
        key,
        &receipt.metadata,
        &mut summary.link,
        lookup,
    )?;
    let (remaining, calls) = client_calls::verify(
        &code,
        key,
        &receipt.calls,
        &mut summary.link,
        requested[0].class_id,
        &summary.entry_dispatch,
        &summary.expansions,
    )?;
    let main = requested
        .iter()
        .find(|r| r.name == "main" && r.descriptor == "([Ljava/lang/String;)V")
        .context("Missing client main")?
        .method_id;
    receipt
        .forms
        .check(store, sources, &classes, &summary.link)?;
    let kernel = code.join("forms.inc");
    jdk::plain_chain(&kernel)?;
    ensure!(
        fs::read_to_string(kernel)? == receipt.forms.kernel(sources)?,
        "Different hidden class specialization"
    );
    let initializers = if diagnose_initializers {
        let log = initializer(
            store,
            lookup,
            &summary.link,
            LOGGING,
            "vanilla-application",
            "libraries/com/mojang/logging/1.2.7/logging-1.2.7.jar",
        )?;
        let switch = initializer(
            store,
            lookup,
            &summary.link,
            SWITCH,
            "bootstrap",
            "jdk:java.base",
        )?;
        ensure!(
            classes.get(&log.class).is_some_and(|s| s == LOGGING)
                && classes.get(&switch.class).is_some_and(|s| s == SWITCH),
            "Different initializer runtime identities"
        );
        Some([log, switch])
    } else {
        None
    };
    let imports = summary.link.unresolved();
    let launch = LaunchInputs {
        key: key.to_string(),
        objects: summary.link.objects,
        withheld: summary.withheld,
        imports,
        main,
        phases,
        early: lookup.early,
        string_array,
        forms: Some((receipt.forms.clone(), sources.clone())),
        initializers,
        classes,
    };
    Ok(Prepared {
        launch,
        roots: requested.len(),
        hit,
        methods: summary.methods,
        natives: natives + metadata_natives,
        vulkan: summary.vulkan,
        remaining,
        calls,
    })
}

pub(crate) fn prepare(
    root: &Path,
    input: &InputLock,
    entry: &ClientJarEntry,
    diagnose_initializers: bool,
    retry: &mut Option<client_graph::RetryPacks>,
) -> Result<Option<Prepared>> {
    let root = files::absolute(root)?;
    let ir_hint = root.join(".boom/latest-client-translation-ir.txt");
    let jdk_hint = root.join(".boom/latest-client-jdk-classes.txt");
    if !ir_hint.try_exists()? || !jdk_hint.try_exists()? {
        return Ok(None);
    }
    let ir = generation(&root, &fs::read_to_string(ir_hint)?, "translation-ir")?;
    let catalog =
        generation(&root, &fs::read_to_string(jdk_hint)?, "jdk-classes")?.join("jdk-classes.json");
    ensure!(
        input.fingerprint == entry.input_fingerprint
            && input.main_class == entry.class
            && input.file("client-game")?.digest.sha256 == entry.jar_sha256,
        "Different client input lock"
    );
    input.verify()?;
    let store = Store::open(&ir, &input.fingerprint)?;
    ensure!(
        ClassInputs::read(&catalog, input)?.fingerprint() == store.jdk_fingerprint,
        "Different client JDK"
    );
    let requested = requests(&store, entry)?;
    let assembler = tools::msvc_command("ml64.exe")?;
    let identity = |sources: &super::client_hidden::Sources| -> Result<(String, String)> {
        // The retry may extend only the hidden-class suffix. Pin everything
        // else separately, including the compiler, assembler and IR index.
        let base = files::digest_bytes(&serde_json::to_vec(&(
            "client-entry-graph-v43",
            super::client_jimage::modules(&input.java)?,
            &root,
            entry,
            &store.identity,
            files::digest(&std::env::current_exe()?)?,
            files::digest(Path::new(assembler.get_program()))?,
            files::digest(&catalog)?,
            files::digest(&ir.join("summary.json"))?,
            files::digest(&ir.join("shards.jsonl"))?,
        ))?)
        .sha256;
        let key =
            files::digest_bytes(&serde_json::to_vec(&(&base, sources.fingerprints()))?).sha256;
        Ok((base, key))
    };
    let sources = super::client_hidden::Sources::read(&root, &store.identity)?;
    let (base_key, key) = identity(&sources)?;
    let cache = root.join(".boom/cache/client-entry");
    fs::create_dir_all(&cache)?;
    jdk::plain_chain(&cache)?;
    let path = cache.join(format!("{key}.json"));
    let mut lookup = super::client_lookup::Roots::read(&store, input)?;
    if path.try_exists()? {
        jdk::plain_chain(&path)?;
        let receipt: Receipt = serde_json::from_slice(&fs::read(&path)?)?;
        ensure!(
            receipt.ir_identity == store.identity,
            "Client entry cache belongs to a different IR"
        );
        receipt.forms.roots(&mut lookup)?;
        let summary = inspect(
            &cache,
            &receipt,
            &key,
            &requested,
            &store,
            &lookup,
            true,
            &sources,
            diagnose_initializers,
        )?;
        ensure!(
            key == identity(&super::client_hidden::Sources::read(
                &root,
                &store.identity
            )?)?
            .1,
            "Client inputs changed during cache verification"
        );
        // A disk cache hit cannot seed the in-process assembler shortcut.
        *retry = None;
        return Ok(Some(summary));
    }
    let work = tempfile::Builder::new()
        .prefix("entry-")
        .tempdir_in(&cache)?;
    let code = work.path().join("code");
    let mut session = ReplaySession::open_client(input, &catalog, &ir, 2)?;
    let forms = sources.install(&mut session)?;
    forms.roots(&mut lookup)?;
    let result = session.compile(&requested, &code)?;
    ensure!(
        result.locked_original_inputs_rechecked
            && result.nominal_ids_preserved
            && result.ir_identity == store.identity
            && result.methods.len() == requested.len()
            && result.failed_methods == 0
            && result.assembly_emitted == requested.len(),
        "Client Main compilation incomplete: {:?}",
        result
            .methods
            .iter()
            .filter_map(|r| r.method.diagnostic.as_ref())
            .collect::<Vec<_>>()
    );
    let mut units = Vec::new();
    let mut sites = client_metadata::Sites::default();
    for (item, r) in result.methods.iter().zip(&requested) {
        let asm = item.assembly.as_ref().context("Client assembly missing")?;
        let src = code.join(format!("method-{}.asm", r.method_id));
        let obj = src.with_extension("obj");
        ensure!(
            item.class_id == r.class_id
                && item.class_sha256 == r.class_sha256
                && item.method.id == r.method_id
                && item.method.operand_verified
                && item.method.assembly_emitted
                && Path::new(&asm.path) == src
                && files::digest(&src)? == asm.digest,
            "Client method identity changed"
        );
        let run = assembly_cache::assemble(&src, &obj, &src.with_extension("log"), None)?;
        ensure!(
            run.success && run.cache.assembly_sha256 == asm.digest.sha256,
            "Client MASM failed for {}",
            r.method_id
        );
        sites.add(item.method.id, &item.class_sha256, &item.method.bindings)?;
        units.push(Unit {
            method_id: r.method_id,
            code_sha256: r.code_sha256.clone(),
            assembly: asm.digest.clone(),
            object: files::digest(&obj)?,
        });
    }
    let system = session.catalog().lookup("bootstrap", "java/lang/System")?;
    let phases = client_bootstrap::phases(&store, system)?;
    let (dependencies, mut link) = client_graph::build(
        &session,
        &code,
        &key,
        &store.identity,
        &requested,
        &phases,
        &lookup,
        &mut sites,
        &base_key,
        &forms,
        retry,
    )?;
    let natives = client_natives::build(&session, &code, &key)?;
    client_natives::verify(&store, &code, &key, &natives, &mut link)?;
    let (metadata, calls) = client_metadata::build(
        &session, &store, input, &code, &key, &mut link, sites, &lookup,
    )?;
    fs::write(code.join("forms.inc"), forms.kernel(&sources)?)?;
    drop(link);
    drop(session);
    let receipt = Receipt {
        system,
        forms,
        dependencies,
        metadata,
        calls,
        natives,
        key: key.clone(),
        generation: work
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned(),
        class_sha256: entry.class_sha256.clone(),
        ir_identity: store.identity.clone(),
        report: files::digest(&code.join("report.json"))?,
        units,
        linked: false,
        game_executed: false,
    };
    let summary = inspect(
        &cache,
        &receipt,
        &key,
        &requested,
        &store,
        &lookup,
        false,
        &sources,
        diagnose_initializers,
    )?;
    ensure!(
        key == identity(&super::client_hidden::Sources::read(
            &root,
            &store.identity
        )?)?
        .1,
        "Client inputs changed during translation"
    );
    files::write_atomic(&path, &serde_json::to_vec_pretty(&receipt)?)?;
    let _ = work.keep();
    Ok(Some(summary))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_generation_only_uses_the_named_local_collection() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let ir = root.join(".boom/translation-ir/client-data");
        fs::create_dir_all(&ir)?;
        assert_eq!(
            generation(
                root,
                "moved/.boom/translation-ir/client-data\n",
                "translation-ir"
            )?,
            ir
        );
        for value in [
            "",
            "other/client-data",
            ".boom/jdk-classes/client-data",
            "../.boom/translation-ir/client-data",
        ] {
            assert!(generation(root, value, "translation-ir").is_err());
        }
        Ok(())
    }

    #[test]
    fn entry_reuse_binds_request_artifacts_and_unlinked_status() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let code = temp.path().join("entry-first/code");
        fs::create_dir_all(&code)?;
        let artifact = |name: &str| -> Result<FileDigest> {
            let file = code.join(name);
            fs::write(&file, name.as_bytes())?;
            files::digest(&file)
        };
        let method = Request {
            class_id: 7,
            method_id: 9,
            class_sha256: "class".into(),
            code_sha256: "code".into(),
            name: "main".into(),
            descriptor: "([Ljava/lang/String;)V".into(),
        };
        let mut receipt = Receipt {
            system: 2,
            forms: Default::default(),
            key: "key".into(),
            generation: "entry-first".into(),
            ir_identity: "ir".into(),
            class_sha256: "class".into(),
            report: artifact("report.json")?,
            dependencies: artifact("dependencies.zip")?,
            natives: artifact("natives.json")?,
            metadata: artifact("metadata.json")?,
            calls: artifact("calls.json")?,
            units: vec![Unit {
                method_id: 9,
                code_sha256: "code".into(),
                assembly: artifact("method-9.asm")?,
                object: artifact("method-9.obj")?,
            }],
            linked: false,
            game_executed: false,
        };
        let check = |r: &Receipt| verify(temp.path(), r, "key", std::slice::from_ref(&method));
        check(&receipt)?;
        receipt.linked = true;
        assert!(check(&receipt).is_err());
        receipt.linked = false;
        receipt.game_executed = true;
        assert!(check(&receipt).is_err());
        receipt.game_executed = false;
        receipt.units[0].method_id = 10;
        assert!(check(&receipt).is_err());
        receipt.units[0].method_id = 9;
        receipt.generation = "entry-first/../entry-first".into();
        assert!(check(&receipt).is_err());
        receipt.generation = "entry-first".into();
        for name in ["method-9.obj", "method-9.asm", "report.json"] {
            fs::write(code.join(name), b"stale")?;
            assert!(check(&receipt).is_err());
            artifact(name)?;
            check(&receipt)?;
        }
        Ok(())
    }
}
