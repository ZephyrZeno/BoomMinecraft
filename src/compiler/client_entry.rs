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
    lock::InputLock,
    startup::ClientJarEntry,
    tools,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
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

// A retry reads objects from the preceding pass while building and checking
// its successor. Keep ownership of that temporary directory for exactly that
// interval. Published cache hits never transfer directory ownership here.
#[derive(Default)]
pub(crate) struct Retry {
    packs: Option<client_graph::RetryPacks>,
    staged: Option<Staged>,
}

struct Staged {
    work: tempfile::TempDir,
    compiled: client_metadata::Compiled,
    pointer: PathBuf,
    receipt: Vec<u8>,
}

impl Retry {
    fn replace(&mut self, next: Option<Staged>) -> Result<()> {
        if let Some(old) = self.staged.take() {
            old.work
                .close()
                .context("Cannot release temporary client retry")?;
        }
        self.staged = next;
        Ok(())
    }

    // Only a terminal pass publishes a reusable receipt. A concurrent play
    // may already have published the same key, so never replace its pointer.
    pub(crate) fn finish(self) -> Result<()> {
        let Some(stage) = self.staged else {
            return Ok(());
        };
        let parent = stage.work.path().parent().context("Missing client cache")?;
        ensure!(
            stage.pointer.parent() == Some(parent),
            "Different client cache"
        );
        jdk::plain_chain(parent)?;
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        temp.write_all(&stage.receipt)?;
        temp.as_file().sync_all()?;
        temp.persist_noclobber(&stage.pointer)
            .map_err(|e| e.error)
            .context("Cannot publish client entry receipt without replacing another launch")?;
        let _ = stage.work.keep();
        Ok(())
    }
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
    pub(super) initializers: Option<Initializers>,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub(super) struct Initializer {
    pub class: usize,
    pub method: usize,
}

// Ordered wire stages beginning at 19. Only these pinned owners can be
// selected, and their class records are resolved against each launch image.
pub(super) struct Check {
    pub selector: &'static str,
    pub name: &'static str,
    loader: &'static str,
    source: &'static str,
}

impl Check {
    const fn game(selector: &'static str, name: &'static str) -> Self {
        Self {
            selector,
            name,
            loader: "vanilla-application",
            source: super::client_signers::GAME,
        }
    }
}

pub(super) const CHECKS: [Check; 5] = [
    Check {
        selector: "L",
        name: "com/mojang/logging/LogUtils",
        loader: "vanilla-application",
        source: "libraries/com/mojang/logging/1.2.7/logging-1.2.7.jar",
    },
    Check {
        selector: "S",
        name: "java/lang/runtime/SwitchBootstraps",
        loader: "bootstrap",
        source: "jdk:java.base",
    },
    // Locked Main.main uses getstatic at 587, 590 and 601, then
    // invokestatic at 609. Each check runs just the owner's initializer.
    Check::game("T", "gvu"),
    Check::game("G", "gvq"),
    Check::game("A", "ab"),
];
pub(super) type Initializers = [Initializer; CHECKS.len()];

// Resolve the original initialization paths against this image. Never accept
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
    let metadata = client_metadata::Manifest::read(&code, key, &receipt.metadata)?;
    let mut summary = client_graph::verify(
        &code,
        key,
        &store.identity,
        requested,
        &receipt.dependencies,
        &phases,
        lookup,
        &metadata.literal_targets(&code)?,
    )?;
    let natives = client_natives::verify(store, &code, key, &receipt.natives, &mut summary.link)?;
    let (metadata_natives, string_array, classes) =
        client_metadata::verify(store, &code, &metadata, &mut summary.link, lookup)?;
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
        let mut targets = [Initializer {
            class: 0,
            method: 0,
        }; CHECKS.len()];
        for (spec, target) in CHECKS.iter().zip(&mut targets) {
            *target = initializer(
                store,
                lookup,
                &summary.link,
                spec.name,
                spec.loader,
                spec.source,
            )?;
            ensure!(
                classes.get(&target.class).is_some_and(|s| s == spec.name)
                    && (spec.source != super::client_signers::GAME
                        || lookup.domains.signed_client(target.class)),
                "Different initializer runtime identity for {}",
                spec.name
            );
        }
        Some(targets)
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
    retry: &mut Retry,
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
    let module_services =
        super::client_module_services::Scan::read(&catalog, input, &store.jdk_fingerprint)?;
    let requested = requests(&store, entry)?;
    let assembler = tools::msvc_command("ml64.exe")?;
    let identity = |sources: &super::client_hidden::Sources| -> Result<(String, String)> {
        // The retry may extend only the hidden-class suffix. Pin everything
        // else separately, including the compiler, assembler and IR index.
        let base = files::digest_bytes(&serde_json::to_vec(&(
            "client-entry-graph-v57",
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
    let mut lookup = super::client_lookup::Roots::read(&store, input, module_services)?;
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
        retry.packs = None;
        retry.replace(None)?;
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
        &mut retry.packs,
    )?;
    let natives = client_natives::build(&session, &code, &key)?;
    client_natives::verify(&store, &code, &key, &natives, &mut link)?;
    let mut assembly = client_metadata::AssemblyPass::new(
        &code,
        &base_key,
        retry.staged.as_ref().map(|s| &s.compiled),
    );
    let (metadata, calls) = client_metadata::build(
        &session,
        &store,
        input,
        &mut assembly,
        &key,
        &mut link,
        sites,
        &lookup,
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
    let compiled = assembly.finish();
    retry.replace(Some(Staged {
        work,
        compiled,
        pointer: path,
        receipt: serde_json::to_vec_pretty(&receipt)?,
    }))?;
    Ok(Some(summary))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stage(cache: &Path, key: &str) -> Result<Staged> {
        let work = tempfile::Builder::new()
            .prefix("entry-")
            .tempdir_in(cache)?;
        let receipt = work
            .path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .as_bytes()
            .to_vec();
        Ok(Staged {
            work,
            compiled: Default::default(),
            pointer: cache.join(format!("{key}.json")),
            receipt,
        })
    }

    #[test]
    fn only_terminal_pass_keeps_objects_and_publishes_a_pointer() -> Result<()> {
        let cache = tempfile::tempdir()?;
        let root = cache.path();
        let mut retry = Retry::default();
        let first = stage(root, "one")?;
        let old = first.work.path().to_owned();
        fs::write(old.join("pack.obj"), b"reused")?;
        retry.replace(Some(first))?;
        assert!(!root.join("one.json").exists());
        for key in ["two", "last"] {
            let prior = retry.staged.as_ref().unwrap().work.path().to_owned();
            let next = stage(root, key)?;
            let obj = next.work.path().join("pack.obj");
            fs::hard_link(prior.join("pack.obj"), &obj)?;
            assert!(prior.exists());
            retry.replace(Some(next))?;
            assert!(!prior.exists());
            assert_eq!(fs::read(&obj)?, b"reused");
            assert!(!root.join(format!("{key}.json")).exists());
        }
        retry.finish()?;
        let last = root.join(fs::read_to_string(root.join("last.json"))?);
        assert_eq!(fs::read(last.join("pack.obj"))?, b"reused");
        assert!(!root.join("one.json").exists() && !root.join("two.json").exists());
        assert_eq!(fs::read_dir(root)?.count(), 2);
        Ok(())
    }

    #[test]
    fn cache_hit_or_aborted_launch_releases_only_owned_temporaries() -> Result<()> {
        let cache = tempfile::tempdir()?;
        let root = cache.path();
        let mut initial = Retry::default();
        initial.replace(Some(stage(root, "published")?))?;
        initial.finish()?;
        let pointer = root.join("published.json");
        let entry = root.join(fs::read_to_string(&pointer)?);
        fs::write(entry.join("object"), b"preserved")?;
        for outcome in ["cache-hit", "error", "racing-publisher"] {
            let mut retry = Retry::default();
            retry.replace(Some(stage(root, "published")?))?;
            match outcome {
                "cache-hit" => {
                    retry.replace(None)?;
                    retry.finish()?;
                }
                "error" => drop(retry),
                _ => assert!(retry.finish().is_err()),
            }
            assert_eq!(root.join(fs::read_to_string(&pointer)?), entry);
            assert_eq!(fs::read(entry.join("object"))?, b"preserved");
            assert_eq!(fs::read_dir(root)?.count(), 2);
        }
        Ok(())
    }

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
