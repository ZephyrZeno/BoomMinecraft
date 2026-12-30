//! Build a client dependency graph from actual MASM objects. A named method
//! import is a direct edge. A virtual call keeps its adapter and its bindings.
use super::{
    batch_catalog::Catalog,
    batch_compile::Symbols,
    batch_types::Binding,
    client_calls::Expansion,
    original_replay::{ReplaySession, Request},
};
use crate::{
    assembly_cache,
    bytecode::ClassArchives,
    files::{self, FileDigest},
    jdk,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

const VULKAN: &str = "Vulkan adapter required";

// Preserve the original owner and descriptor for the assembly renderer.
// Never use a translated GL entry point as a provider for the client.
fn needs_vulkan(owner: &str, name: &str) -> bool {
    owner.starts_with("org/lwjgl/opengl/")
        || owner.starts_with("org/lwjgl/opengles/")
        || owner.starts_with("org/lwjgl/egl/")
        || matches!(
            owner,
            "org/lwjgl/glfw/GLFWNativeWGL" | "org/lwjgl/glfw/GLFWNativeEGL"
        )
        || (owner == "org/lwjgl/glfw/GLFW"
            && matches!(
                name.strip_prefix('n').unwrap_or(name),
                "glfwCreateWindow"
                    | "glfwWindowHint"
                    | "glfwDefaultWindowHints"
                    | "glfwMakeContextCurrent"
                    | "glfwGetCurrentContext"
                    | "glfwSwapBuffers"
                    | "glfwSwapInterval"
                    | "glfwGetProcAddress"
                    | "glfwExtensionSupported"
            ))
}

const PACK_BYTES: usize = 4 << 20;
type Names = BTreeSet<String>;
type Ids = BTreeSet<usize>;
pub(super) type EntryTargets = BTreeMap<String, Ids>;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Method {
    id: usize,
    class_id: usize,
    owner: String,
    source_id: String,
    class_sha256: String,
    name: String,
    descriptor: String,
    code_sha256: Option<String>,
    bindings: Vec<Binding>,
    diagnostic: Option<String>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pack {
    members: Ids,
    assembly: FileDigest,
    object: FileDigest,
}
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wave {
    methods: Vec<Method>,
    objects: Vec<Pack>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Graph {
    key: String,
    ir_identity: String,
    roots: Ids,
    entry_dispatch: EntryTargets,
    expansion: Expansion,
    initializers: BTreeMap<usize, Ids>,
    waves: Vec<Wave>,
    unresolved: Names,
    linked: bool,
    game_executed: bool,
}

pub(crate) struct Summary {
    pub methods: usize,
    pub link: LinkInputs,
    pub entry_dispatch: EntryTargets,
    pub expansion: Expansion,
    pub vulkan: usize,
}

pub(super) fn number(s: &str, prefix: &str) -> Result<Option<usize>> {
    let Some(n) = s.strip_prefix(prefix) else {
        return Ok(None);
    };
    if n.is_empty() || !n.bytes().all(|x| x.is_ascii_digit()) {
        return Ok(None);
    }
    let id: usize = n.parse()?;
    ensure!(id.to_string() == n, "Noncanonical nominal symbol {s}");
    Ok(Some(id))
}
pub(super) fn pair(name: &str, prefix: &str) -> Result<Option<(usize, usize)>> {
    let Some(rest) = name.strip_prefix(prefix) else {
        return Ok(None);
    };
    let Some((owner, index)) = rest.split_once('_') else {
        return Ok(None);
    };
    let Some(id) = number(owner, "")? else {
        return Ok(None);
    };
    Ok(number(index, "")?.map(|slot| (id, slot)))
}

pub(super) fn state_owner(name: &str) -> Result<Option<usize>> {
    if let Some(owner) = number(name, "boom_class")? {
        return Ok(Some(owner));
    }
    // A static cell can be imported without a separate class state import
    // (for example, a field read during an initialization method).
    Ok(pair(name, "boom_s")?.map(|(owner, _)| owner))
}

pub(super) fn method(name: &str) -> Result<Option<usize>> {
    number(name.strip_suffix("_body").unwrap_or(name), "boom_m")
}
fn definitions(ids: &Ids) -> Names {
    ids.iter()
        .flat_map(|i| [format!("boom_m{i}"), format!("boom_m{i}_body")])
        .collect()
}

#[derive(Default)]
pub(super) struct LinkInputs {
    defined: Names,
    imports: Names,
}
impl LinkInputs {
    fn add(&mut self, object: &[u8], ids: &Ids) -> Result<Names> {
        let (defs, refs) = assembly_cache::coff_symbols(object)?;
        ensure!(
            !ids.is_empty() && defs == definitions(ids) && self.defined.is_disjoint(&defs),
            "Wrong or repeated method providers in client object"
        );
        self.defined.extend(defs);
        self.imports.extend(refs.iter().cloned());
        Ok(refs)
    }
    fn roots(dir: &Path, ids: &Ids) -> Result<Self> {
        let mut state = Self::default();
        for id in ids {
            state.add(
                &fs::read(dir.join(format!("method-{id}.obj")))?,
                &Ids::from([*id]),
            )?;
        }
        Ok(state)
    }
    pub(super) fn extend(&mut self, defs: Names, refs: Names) -> Result<()> {
        ensure!(
            self.defined.is_disjoint(&defs),
            "Conflicting client object definitions"
        );
        self.defined.extend(defs);
        self.imports.extend(refs);
        Ok(())
    }
    pub(super) fn native_methods(&self) -> Result<Ids> {
        let mut methods = Ids::new();
        for name in &self.defined {
            if let Some(base) = name.strip_suffix("_native")
                && let Some(id) = number(base, "boom_m")?
                && self.defines(base)
            {
                methods.insert(id);
            }
        }
        Ok(methods)
    }
    pub(super) fn defines(&self, name: &str) -> bool {
        self.defined.contains(name)
    }
    pub(super) fn unresolved(&self) -> Names {
        self.imports.difference(&self.defined).cloned().collect()
    }
}

// Include the initialization methods of named classes and their ancestors as
// candidates. Only the assembly runtime may trigger actual class initialization.
fn initializers(catalog: &Catalog, id: usize) -> Result<Ids> {
    let mut pending = vec![id];
    let mut seen = Ids::new();
    let mut found = Ids::new();
    while let Some(cid) = pending.pop() {
        if !seen.insert(cid) {
            continue;
        }
        let node = catalog
            .nodes
            .get(cid)
            .context("Unknown class state in client object")?;
        pending.extend(node.superclass);
        pending.extend(node.interfaces.iter().copied());
        for (index, m) in node.methods.iter().enumerate() {
            if m.name == "<clinit>" && m.descriptor == "()V" && m.access & 8 != 0 {
                found.insert(node.method_ids[index]);
            }
        }
    }
    Ok(found)
}

fn frontier(
    refs: &Names,
    dispatch: &EntryTargets,
    seen: &mut Ids,
    classes: &mut Ids,
    mut init: impl FnMut(usize) -> Result<Ids>,
) -> Result<Ids> {
    let mut needed = Ids::new();
    for name in refs {
        if let Some(targets) = dispatch.get(name) {
            needed.extend(targets);
        }
        if let Some(id) = method(name)? {
            needed.insert(id);
        }
        if let Some(cid) = state_owner(name)?
            && classes.insert(cid)
        {
            needed.extend(init(cid)?);
        }
    }
    needed.retain(|id| seen.insert(*id));
    Ok(needed)
}

// Only the first exhausted direct walk feeds the next dispatch pass.
// Targets from later tables remain explicit imports until a subsequent pass.
fn expand_methods(
    plan: &Expansion,
    seen: &mut Ids,
    classes: &mut Ids,
    mut init: impl FnMut(usize) -> Result<Ids>,
) -> Result<Ids> {
    let mut needed = plan.targets.clone();
    if let Some(owner) = plan.concat_owner
        && classes.insert(owner)
    {
        needed.extend(init(owner)?);
    }
    needed.retain(|id| seen.insert(*id));
    Ok(needed)
}

fn publish(
    dir: &Path,
    index: usize,
    symbols: &Symbols,
    text: &mut String,
    ids: &mut Ids,
    state: &mut LinkInputs,
    refs: &mut Names,
) -> Result<Pack> {
    let path = dir.join(format!("deps-{index}.asm"));
    let obj = path.with_extension("obj");
    let (module, _, _) = symbols.module(text);
    files::write_atomic(&path, module.as_bytes())?;
    let result = assembly_cache::assemble(&path, &obj, &path.with_extension("log"), None)?;
    let assembly = files::digest_bytes(module.as_bytes());
    ensure!(
        result.success && result.cache.assembly_sha256 == assembly.sha256,
        "Client dependency assembly failed for pack {index}"
    );
    let bytes = fs::read(obj)?;
    refs.extend(state.add(&bytes, ids)?);
    text.clear();
    Ok(Pack {
        members: std::mem::take(ids),
        assembly,
        object: files::digest_bytes(&bytes),
    })
}

pub(super) fn build(
    session: &ReplaySession<'_>,
    dir: &Path,
    key: &str,
    identity: &str,
    requests: &[Request],
    sites: &mut super::client_metadata::Sites,
) -> Result<(FileDigest, LinkInputs)> {
    let catalog = session.catalog();
    let owners = catalog
        .nodes
        .iter()
        .flat_map(|n| n.method_ids.iter().map(move |_| n.id))
        .collect::<Vec<_>>();
    ensure!(
        owners.len() == catalog.methods,
        "Incomplete client nominal catalog"
    );
    let roots: Ids = requests.iter().map(|r| r.method_id).collect();
    let mut state = LinkInputs::roots(dir, &roots)?;
    let mut seen = roots.clone();
    let mut classes = Ids::new();
    let mut refs = state.unresolved();
    let mut graph = Graph {
        key: key.into(),
        ir_identity: identity.into(),
        roots,
        entry_dispatch: sites.calls.entry_targets(session, &refs)?,
        expansion: Expansion::default(),
        initializers: BTreeMap::new(),
        waves: vec![],
        unresolved: Names::new(),
        linked: false,
        game_executed: false,
    };
    let archives = ClassArchives::default();
    let symbols = Symbols::new()?;
    let mut index = 0;
    let mut expanded = false;
    loop {
        let mut init = |cid| {
            let ids = initializers(catalog, cid)?;
            graph.initializers.insert(cid, ids.clone());
            Ok(ids)
        };
        let mut needed = frontier(
            &refs,
            &graph.entry_dispatch,
            &mut seen,
            &mut classes,
            &mut init,
        )?;
        if needed.is_empty() && !expanded {
            graph.expansion = sites.calls.expand(session, &state, graph.waves.len())?;
            expanded = true;
            needed = expand_methods(&graph.expansion, &mut seen, &mut classes, init)?;
        }
        if needed.is_empty() {
            break;
        }
        refs.clear();
        let wanted = needed
            .iter()
            .map(|id| {
                owners
                    .get(*id)
                    .copied()
                    .context("Unknown direct method in client object")
            })
            .collect::<Result<Ids>>()?;
        let mut wave = Wave::default();
        let mut text = String::new();
        let mut ids = Ids::new();
        session.visit_classes(&wanted, &archives, |class, source| {
            for (i, m) in class
                .methods
                .iter()
                .enumerate()
                .filter(|(_, m)| needed.contains(&m.id))
            {
                let mut item = Method {
                    id: m.id,
                    class_id: class.class_id,
                    owner: class.name.clone(),
                    source_id: class.origin.source_id.clone(),
                    class_sha256: class.origin.sha256.clone(),
                    name: m.name.clone(),
                    descriptor: m.descriptor.clone(),
                    code_sha256: m.code_sha256.clone(),
                    bindings: vec![],
                    diagnostic: None,
                };
                if needs_vulkan(&class.name, &m.name) {
                    item.diagnostic = Some(VULKAN.into());
                } else if m.access & 0x500 != 0 {
                    ensure!(m.code_sha256.is_none(), "Unexpected Code in declaration");
                    item.diagnostic = Some(
                        if m.access & 0x100 != 0 {
                            "native provider required"
                        } else {
                            "abstract declaration"
                        }
                        .into(),
                    );
                } else {
                    ensure!(
                        m.code_sha256.is_some(),
                        "Missing concrete client dependency Code"
                    );
                    let (info, body) = session.translate(class, source, i, Ok);
                    item.bindings = info.bindings;
                    item.diagnostic = info.diagnostic;
                    if let Some(body) = body {
                        ensure!(
                            info.operand_verified
                                && info.assembly_emitted
                                && item.diagnostic.is_none(),
                            "Unverified dependency"
                        );
                        sites.add(m.id, &item.class_sha256, &item.bindings)?;
                        text.push_str(&body);
                        text.push('\n');
                        ids.insert(m.id);
                        if text.len() >= PACK_BYTES {
                            wave.objects.push(publish(
                                dir, index, &symbols, &mut text, &mut ids, &mut state, &mut refs,
                            )?);
                            index += 1;
                        }
                    }
                }
                wave.methods.push(item);
            }
            Ok(())
        })?;
        if !ids.is_empty() {
            wave.objects.push(publish(
                dir, index, &symbols, &mut text, &mut ids, &mut state, &mut refs,
            )?);
            index += 1;
        }
        ensure!(
            wave.methods.iter().map(|m| m.id).eq(needed.iter().copied()),
            "Incomplete client dependency wave"
        );
        graph.waves.push(wave);
    }
    graph.unresolved = state.unresolved();
    session.verify_graph_inputs()?;
    let path = dir.join("dependencies.json");
    files::write_atomic(&path, &serde_json::to_vec(&graph)?)?;
    Ok((files::digest(&path)?, state))
}

pub(super) fn checked(path: &Path, expected: &FileDigest) -> Result<Vec<u8>> {
    jdk::plain_chain(path)?;
    ensure!(
        expected.size > 0 && fs::metadata(path)?.len() == expected.size,
        "Client dependency size changed"
    );
    let bytes = fs::read(path)?;
    ensure!(
        files::digest_bytes(&bytes) == *expected,
        "Client dependency digest changed"
    );
    Ok(bytes)
}

pub(super) fn verify(
    dir: &Path,
    key: &str,
    identity: &str,
    requests: &[Request],
    expected: &FileDigest,
) -> Result<Summary> {
    let graph: Graph = serde_json::from_slice(&checked(&dir.join("dependencies.json"), expected)?)?;
    let roots: Ids = requests.iter().map(|r| r.method_id).collect();
    ensure!(
        graph.key == key
            && graph.ir_identity == identity
            && !graph.linked
            && !graph.game_executed
            && !roots.is_empty()
            && graph.roots == roots,
        "Wrong client dependency graph"
    );
    let mut state = LinkInputs::roots(dir, &roots)?;
    let mut refs = state.unresolved();
    ensure!(
        graph
            .entry_dispatch
            .keys()
            .all(|label| label.starts_with("boom_batch_call_") && refs.contains(label)),
        "Foreign client entry dispatch request"
    );
    let mut seen = roots;
    let mut classes = Ids::new();
    let mut index = 0;
    let mut methods = 0;
    let mut vulkan = 0;
    let lookup = |cid| {
        graph
            .initializers
            .get(&cid)
            .cloned()
            .context("Missing class dependency")
    };
    ensure!(
        graph.expansion.after_waves <= graph.waves.len(),
        "Missing client dispatch expansion"
    );
    // Replay the terminal frontier too, including expansions with no new code.
    for (wave_index, wave) in graph
        .waves
        .iter()
        .map(Some)
        .chain(std::iter::once(None))
        .enumerate()
    {
        let mut needed = frontier(
            &refs,
            &graph.entry_dispatch,
            &mut seen,
            &mut classes,
            lookup,
        )?;
        if wave_index == graph.expansion.after_waves {
            ensure!(needed.is_empty(), "Premature client dispatch expansion");
            graph.expansion.check(&state)?;
            needed = expand_methods(&graph.expansion, &mut seen, &mut classes, lookup)?;
        }
        let Some(wave) = wave else {
            ensure!(needed.is_empty(), "Unfinished client dependency wave");
            break;
        };
        ensure!(
            !needed.is_empty() && wave.methods.iter().map(|m| m.id).eq(needed.iter().copied()),
            "Unexpected client dependency requests"
        );
        refs.clear();
        let mut emitted = Ids::new();
        for item in &wave.methods {
            ensure!(
                item.bindings
                    .iter()
                    .all(|b| b.caller_class == item.class_id && b.caller_method == item.id),
                "Changed client dependency binding"
            );
            let requires_adapter = needs_vulkan(&item.owner, &item.name);
            ensure!(
                requires_adapter == (item.diagnostic.as_deref() == Some(VULKAN)),
                "Unverified client graphics provider"
            );
            if requires_adapter {
                vulkan += 1;
            }
            if item.diagnostic.is_none() {
                ensure!(item.code_sha256.is_some(), "Client method without Code");
                emitted.insert(item.id);
            }
        }
        for pack in &wave.objects {
            let src = dir.join(format!("deps-{index}.asm"));
            checked(&src, &pack.assembly)?;
            let obj = checked(&src.with_extension("obj"), &pack.object)?;
            ensure!(
                pack.members.iter().all(|id| emitted.remove(id)),
                "Unexpected packaged client method"
            );
            refs.extend(state.add(&obj, &pack.members)?);
            methods += pack.members.len();
            index += 1;
        }
        ensure!(emitted.is_empty(), "Client dependency missing from objects");
    }
    ensure!(
        classes.len() == graph.initializers.len() && graph.unresolved == state.unresolved(),
        "Incomplete client dependency graph"
    );
    Ok(Summary {
        methods,
        link: state,
        entry_dispatch: graph.entry_dispatch,
        expansion: graph.expansion,
        vulkan,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(ids: &[usize], refs: &[&str]) -> Vec<u8> {
        let mut data = vec![0u8; 60];
        data[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        data[2] = 1;
        data[8] = 60;
        let names = definitions(&ids.iter().copied().collect());
        let count = (names.len() + refs.len()) as u32;
        data[12..16].copy_from_slice(&count.to_le_bytes());
        let mut strings = vec![0u8; 4];
        for (name, section) in names
            .iter()
            .map(|n| (n.as_str(), 1))
            .chain(refs.iter().map(|n| (*n, 0)))
        {
            let mut row = [0u8; 18];
            if name.len() <= 8 {
                row[..name.len()].copy_from_slice(name.as_bytes());
            } else {
                row[4..8].copy_from_slice(&(strings.len() as u32).to_le_bytes());
                strings.extend_from_slice(name.as_bytes());
                strings.push(0);
            }
            row[12] = section;
            row[16] = 2;
            data.extend(row);
        }
        let len = strings.len() as u32;
        strings[..4].copy_from_slice(&len.to_le_bytes());
        data.extend(strings);
        data
    }

    #[test]
    fn coff_requires_unique_strong_providers_and_bounded_names() -> Result<()> {
        let source = object(&[1], &["boom_m20", "boom_class7"]);
        let (defs, refs) = assembly_cache::coff_symbols(&source)?;
        assert_eq!(defs, definitions(&Ids::from([1])));
        assert_eq!(refs, Names::from(["boom_m20".into(), "boom_class7".into()]));
        for (offset, byte) in [
            (0, 0),
            (8, 0),
            (12, 240),
            (60 + 12, 2),
            (60 + 16, 105),
            (60 + 17, 9),
            (60 + 18 + 4, 1),
            (60 + 36 + 8, 1),
        ] {
            let mut bad = source.clone();
            bad[offset] = byte;
            assert!(assembly_cache::coff_symbols(&bad).is_err(), "{offset}");
        }
        assert!(assembly_cache::coff_symbols(&object(&[1], &["boom_m1"])).is_err());
        assert!(assembly_cache::coff_symbols(&source[..source.len() - 1]).is_err());
        let mut state = LinkInputs::default();
        assert!(state.add(&source, &Ids::from([2])).is_err());
        state.add(&source, &Ids::from([1]))?;
        assert!(state.add(&source, &Ids::from([1])).is_err());
        Ok(())
    }

    #[test]
    fn gl_calls_require_vulkan_but_unrelated_calls_remain_available() {
        for (owner, name) in [
            ("org/lwjgl/opengl/GL11", "glClear"),
            ("org/lwjgl/opengl/GL", "<clinit>"),
            ("org/lwjgl/glfw/GLFWNativeWGL", "glfwGetWGLContext"),
            ("org/lwjgl/glfw/GLFW", "nglfwCreateWindow"),
            ("org/lwjgl/glfw/GLFW", "glfwMakeContextCurrent"),
            ("org/lwjgl/glfw/GLFW", "glfwSwapBuffers"),
        ] {
            assert!(needs_vulkan(owner, name));
        }
        for (owner, name) in [
            ("org/lwjgl/vulkan/VK10", "vkCreateImage"),
            ("org/lwjgl/glfw/GLFW", "glfwGetMonitors"),
            ("org/lwjgl/glfw/GLFWNativeWin32", "glfwGetWin32Window"),
            ("example/GLFW", "glfwSwapBuffers"),
        ] {
            assert!(!needs_vulkan(owner, name));
        }
    }

    #[test]
    fn class_initializers_and_direct_methods_only_enter_once() -> Result<()> {
        let refs = [
            "boom_m5",
            "boom_m4_body",
            "boom_m1",
            "boom_class10",
            "boom_s10_0",
            "boom_s20_0",
            "boom_s20_1",
            "boom_system_dispatch",
            "boom_class_ensure32",
            "boom_batch_call_8_9_182",
            "boom_trace_method8",
        ];
        let names = refs.into_iter().map(String::from).collect();
        let mut seen = Ids::from([1]);
        let mut classes = Ids::new();
        let dispatch =
            EntryTargets::from([("boom_batch_call_8_9_182".into(), Ids::from([1, 4, 30, 31]))]);
        let required = frontier(&names, &dispatch, &mut seen, &mut classes, |id| {
            Ok(match id {
                10 => Ids::from([5, 7]),
                20 => Ids::from([8]),
                _ => panic!("unexpected class state"),
            })
        })?;
        assert_eq!(required, Ids::from([4, 5, 7, 8, 30, 31]));
        assert_eq!(classes, Ids::from([10, 20]));
        assert!(
            frontier(&names, &dispatch, &mut seen, &mut classes, |_| panic!(
                "repeated initializer"
            ))?
            .is_empty()
        );
        assert_eq!(state_owner("boom_system_helper_01")?, None);
        assert!(state_owner("boom_s01_1").is_err());
        assert!(method("boom_m0004").is_err());
        assert!(method("boom_m9999999999999999999999999999").is_err());
        Ok(())
    }

    #[test]
    fn dispatch_and_concat_share_the_existing_method_and_class_sets() -> Result<()> {
        let mut seen = Ids::from([1, 2]);
        let mut classes = Ids::from([8]);
        let plan = Expansion {
            targets: Ids::from([2, 3, 4]),
            concat_owner: Some(12),
            ..Expansion::default()
        };
        let needed = expand_methods(&plan, &mut seen, &mut classes, |owner| {
            assert_eq!(owner, 12);
            Ok(Ids::from([1, 3, 5]))
        })?;
        assert_eq!(needed, Ids::from([3, 4, 5]));
        assert_eq!(classes, Ids::from([8, 12]));
        assert!(
            expand_methods(&plan, &mut seen, &mut classes, |_| panic!("duplicate init"))?
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn graph_verification_replays_direct_imports_and_dispatch_expansion() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let request = [Request {
            class_id: 0,
            method_id: 1,
            name: "main".into(),
            descriptor: "()V".into(),
            class_sha256: "a".into(),
            code_sha256: "b".into(),
        }];
        fs::write(
            dir.join("method-1.obj"),
            object(&[1], &["boom_m2", "boom_class8"]),
        )?;
        let obj = object(&[2, 3], &["boom_m1", "boom_m4", "boom_batch_call_8_50_185"]);
        let asm = b"test dependency assembly";
        fs::write(dir.join("deps-0.obj"), &obj)?;
        fs::write(dir.join("deps-0.asm"), asm)?;
        let item = |id, native: bool| Method {
            id,
            class_id: 8,
            owner: "test/Client".into(),
            source_id: "test".into(),
            class_sha256: "a".into(),
            name: "java".into(),
            descriptor: "()V".into(),
            code_sha256: (!native).then(|| "b".into()),
            bindings: vec![],
            diagnostic: native.then(|| "native provider required".into()),
        };
        let mut graph = Graph {
            key: "key".into(),
            ir_identity: "ir".into(),
            roots: Ids::from([1]),
            entry_dispatch: EntryTargets::new(),
            expansion: Expansion {
                after_waves: 2,
                imports: Names::from(["boom_batch_call_8_50_185".into()]),
                targets: Ids::from([2, 4]),
                concat_owner: None,
            },
            initializers: BTreeMap::from([(8, Ids::from([3]))]),
            waves: vec![
                Wave {
                    methods: vec![item(2, false), item(3, false)],
                    objects: vec![Pack {
                        members: Ids::from([2, 3]),
                        assembly: files::digest_bytes(asm),
                        object: files::digest_bytes(&obj),
                    }],
                },
                Wave {
                    methods: vec![item(4, true)],
                    objects: vec![],
                },
            ],
            unresolved: Names::from([
                "boom_m4".into(),
                "boom_class8".into(),
                "boom_batch_call_8_50_185".into(),
            ]),
            linked: false,
            game_executed: false,
        };
        let check = |g: &Graph| -> Result<Summary> {
            let bytes = serde_json::to_vec(g)?;
            fs::write(dir.join("dependencies.json"), &bytes)?;
            verify(dir, "key", "ir", &request, &files::digest_bytes(&bytes))
        };
        let result = check(&graph)?;
        assert_eq!((result.methods, result.link.unresolved().len()), (2, 3));
        graph.expansion.after_waves = 1;
        assert!(check(&graph).is_err());
        graph.expansion.after_waves = 3;
        assert!(check(&graph).is_err());
        graph.expansion.after_waves = 2;
        graph.expansion.imports.clear();
        assert!(check(&graph).is_err());
        graph
            .expansion
            .imports
            .insert("boom_batch_call_8_50_185".into());
        graph.expansion.targets.insert(5);
        assert!(check(&graph).is_err());
        graph.waves.push(Wave {
            methods: vec![item(5, true)],
            objects: vec![],
        });
        check(&graph)?;
        graph.waves.pop();
        graph.expansion.targets.remove(&5);
        graph.waves[0].methods[0].owner = "org/lwjgl/opengl/GL11".into();
        assert!(check(&graph).is_err());
        graph.waves[0].methods[0].owner = "test/Client".into();
        graph.linked = true;
        assert!(check(&graph).is_err());
        graph.linked = false;
        let last = graph.waves.pop().unwrap();
        assert!(check(&graph).is_err());
        graph.waves.push(last);
        graph.unresolved.remove("boom_m4");
        assert!(check(&graph).is_err());
        graph.unresolved.insert("boom_m4".into());
        graph.initializers.clear();
        assert!(check(&graph).is_err());
        graph.initializers.insert(8, Ids::from([3]));
        graph.waves[0].objects[0].members.remove(&3);
        assert!(check(&graph).is_err());
        graph.waves[0].objects[0].members.insert(3);
        check(&graph)?;
        fs::write(
            dir.join("deps-0.obj"),
            object(&[2, 3], &["boom_m1", "boom_m5", "boom_batch_call_8_50_185"]),
        )?;
        assert!(check(&graph).is_err());
        Ok(())
    }
}
