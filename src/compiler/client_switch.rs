//! Lower the Class-only typeSwitch sites in the original constant pools.
//! Other bootstrap protocols and non-Class cases stay unresolved.
use super::{
    batch_catalog::Catalog,
    batch_compile::{Symbols, write_unit},
    batch_types::Binding,
    classfile::{ClassFile, DynamicSite},
    client_calls,
    client_graph::{self, LinkInputs},
    client_metadata::{AssemblyPass, Group},
    client_reflection::member,
    symbolic::Constant,
    translation_ir::Class,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Cursor,
    path::Path,
};
use zip::ZipArchive;

const OWNER: &str = "java/lang/runtime/SwitchBootstraps";
const METHOD: &str = "typeSwitch";
const BSM: &str = "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;";
const DESC: &str = "(Ljava/lang/Object;I)I";
const PROFILE: &str = "23cff78db399c196892cae4b843314b1a9c5a6683703145acc185e4697a5fdc4";
const DIR: &str = "type-switch";
type Names = BTreeSet<String>;

#[derive(Default)]
pub(super) struct Requests {
    pending: BTreeMap<usize, Vec<(Binding, String)>>,
    sites: BTreeMap<String, Site>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Site {
    label: String,
    caller_class: usize,
    caller_methods: BTreeSet<usize>,
    class_sha256: String,
    constant: u16,
    opcode: u8,
    source: DynamicSite,
    targets: Vec<usize>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    owner: usize,
    bootstrap: usize,
    initializer: usize,
    check_index: usize,
    profile: String,
    group: Group,
}

pub(super) fn recognizes(b: &Binding) -> bool {
    b.kind == "invokedynamic"
        && b.descriptor == DESC
        && b.protocol
            .as_deref()
            .is_some_and(|s| s == format!("{OWNER}.{METHOD}{BSM}"))
}

fn supported(s: &DynamicSite) -> bool {
    let b = &s.bootstrap;
    s.name == METHOD
        && s.descriptor == DESC
        && b.reference_kind == 6
        && !b.interface
        && b.owner == OWNER
        && b.name == METHOD
        && b.descriptor == BSM
        && s.arguments.len() <= u16::MAX as usize
        && !s.arguments.contains(&0)
}

impl Site {
    fn table(&self) -> String {
        format!(
            "boom_client_switch_labels_{}_{}",
            self.caller_class, self.constant
        )
    }
    fn append(&self, body: &mut String) {
        let table = self.table();
        let label = &self.label;
        body.push_str(&format!(
            ".const\nALIGN 8\nPUBLIC {table}\n{table} DWORD {},0\n",
            self.targets.len()
        ));
        for id in &self.targets {
            body.push_str(&format!(" QWORD OFFSET boom_t{id}\n"));
        }
        body.push_str(&format!(
            ".code\n{label} PROC\n lea r8,{table}\n jmp boom_client_type_switch\n{label} ENDP\n"
        ));
    }
}

fn kernel(owner: usize, check: usize) -> String {
    include_str!("../../native/kernels/client_type_switch.asm.inc")
        .replace("@OWNER@", &owner.to_string())
        .replace("@CHECK@", &check.to_string())
}

impl Requests {
    pub(super) fn add(&mut self, b: &Binding, sha: &str) {
        self.pending
            .entry(b.caller_class)
            .or_default()
            .push((b.clone(), sha.into()));
    }
    pub(super) fn owner(&self, c: &Catalog) -> Result<Option<usize>> {
        (!self.pending.is_empty())
            .then(|| c.lookup("bootstrap", OWNER))
            .transpose()
    }

    pub(super) fn capture(&mut self, c: &Catalog, class: &Class, raw: &ClassFile) -> Result<()> {
        let cid = class.class_id;
        let Some(calls) = self.pending.remove(&cid) else {
            return Ok(());
        };
        'call: for (b, sha) in calls {
            let cp = b.constant;
            let source = raw.dynamic_site(cp)?;
            ensure!(
                b.opcode == 186
                    && b.descriptor == source.descriptor
                    && class.name == raw.name
                    && class.origin.sha256 == sha
                    && c.nodes[cid].origin.sha256 == sha
                    && class.methods.iter().any(|m| m.id == b.caller_method)
                    && matches!(class.constants.get(&cp),Some(Constant::InvokeDynamic(s)) if s==&source),
                "typeSwitch caller differs from original"
            );
            if !supported(&source) {
                continue;
            }
            if let Some(site) = self.sites.get_mut(&b.label) {
                ensure!(
                    site.source == source && site.class_sha256 == sha,
                    "Conflicting typeSwitch source"
                );
                site.caller_methods.insert(b.caller_method);
                continue;
            }
            let mut targets = Vec::with_capacity(source.arguments.len());
            for &arg in &source.arguments {
                let Some(name) = raw.class_literal(arg)? else {
                    continue 'call;
                };
                if name.starts_with('[') {
                    continue 'call;
                }
                let Ok(id) = c.lookup(&class.origin.loader, &name) else {
                    continue 'call;
                };
                let target = &c.nodes[id];
                if target.hierarchy_error.is_some()
                    || (target.access & 1 == 0 && !c.same_package(cid, id)?)
                {
                    continue 'call;
                }
                targets.push(id);
            }
            self.sites.insert(
                b.label.clone(),
                Site {
                    label: b.label,
                    caller_class: cid,
                    caller_methods: BTreeSet::from([b.caller_method]),
                    class_sha256: sha,
                    constant: cp,
                    opcode: b.opcode,
                    source,
                    targets,
                },
            );
        }
        Ok(())
    }

    pub(super) fn build(
        mut self,
        c: &Catalog,
        assembly: &mut AssemblyPass<'_>,
        link: &LinkInputs,
    ) -> Result<Option<Manifest>> {
        let root = assembly.root;
        ensure!(self.pending.is_empty(), "Unvisited typeSwitch source");
        let requested = link.unresolved();
        self.sites.retain(|label, _| requested.contains(label));
        if self.sites.is_empty() {
            return Ok(None);
        }
        let (owner, bootstrap) = member(c, OWNER, METHOD, BSM, 0x89)?;
        ensure!(
            c.nodes[owner].origin.sha256 == PROFILE,
            "Unsupported SwitchBootstraps implementation"
        );
        let (_, initializer) = member(c, OWNER, "<clinit>", "()V", 8)?;
        let (_, check_index) = member(c, "java/util/Objects", "checkIndex", "(II)I", 9)?;
        let mut body = kernel(owner, check_index);
        let mut data = Vec::new();
        for site in self.sites.values() {
            site.append(&mut body);
            serde_json::to_writer(&mut data, site)?;
            data.push(b'\n');
        }
        let dir = root.join(DIR);
        fs::create_dir(&dir)?;
        let unit = write_unit(&Symbols::new()?, &dir.join("0000.asm"), 0, &body, false)?;
        let index = client_graph::archive_file(&dir.join("index.zip"), "sites.jsonl", &data)?;
        Ok(Some(Manifest {
            owner,
            bootstrap,
            initializer,
            check_index,
            profile: PROFILE.into(),
            group: assembly.assemble(&dir, index, vec![unit])?,
        }))
    }
}

impl Manifest {
    pub(super) fn inspect(
        &self,
        root: &Path,
        link: &mut LinkInputs,
        requested: &Names,
        seen: &mut Names,
    ) -> Result<usize> {
        let (index, defs, refs) = self.group.objects(&root.join(DIR), "index.zip", link)?;
        let mut zip = ZipArchive::new(Cursor::new(index))?;
        ensure!(
            self.profile == PROFILE
                && self.bootstrap != self.initializer
                && [self.initializer, self.check_index]
                    .iter()
                    .all(|m| link.defines(&format!("boom_m{m}_body"))),
            "Missing typeSwitch initializer or index check"
        );
        let mut expected = Names::from([
            "boom_client_type_switch".into(),
            "boom_client_switch_match".into(),
        ]);
        let mut imports = Names::from([
            format!("boom_class{}", self.owner),
            format!("boom_m{}", self.check_index),
            "boom_heap_ptr".into(),
            "boom_runtime_type_map".into(),
        ]);
        let mut body = kernel(self.owner, self.check_index);
        let mut count = 0;
        client_calls::rows(&mut zip, "sites.jsonl", |s: Site| {
            ensure!(
                requested.contains(&s.label)
                    && seen.insert(s.label.clone())
                    && s.opcode == 186
                    && s.constant != 0
                    && s.label == client_calls::label(s.caller_class, s.constant, s.opcode)
                    && !s.caller_methods.is_empty()
                    && s.caller_methods
                        .iter()
                        .all(|m| link.defines(&format!("boom_m{m}_body")))
                    && s.class_sha256.len() == 64
                    && s.class_sha256.bytes().all(|c| c.is_ascii_hexdigit())
                    && supported(&s.source)
                    && s.source.arguments.len() == s.targets.len(),
                "Invalid typeSwitch site {}",
                s.label
            );
            s.append(&mut body);
            expected.insert(s.table());
            expected.insert(s.label);
            imports.extend(s.targets.iter().map(|id| format!("boom_t{id}")));
            count += 1;
            Ok(())
        })?;
        ensure!(
            count > 0 && expected == defs && imports.iter().all(|n| link.defines(n)),
            "Invalid typeSwitch export or missing type"
        );
        imports.extend(
            [
                "boom_class_ensure32",
                "boom_heap_contains",
                "boom_runtime_type",
                "boom_type_assignable",
            ]
            .map(str::to_owned),
        );
        ensure!(
            refs == imports && self.group.matches_source(&Symbols::new()?.module(&body).0),
            "Different typeSwitch bindings"
        );
        link.extend(defs, refs)?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::super::classfile::MethodHandle;
    use super::*;
    fn example() -> DynamicSite {
        DynamicSite {
            name: METHOD.into(),
            descriptor: DESC.into(),
            bootstrap: MethodHandle {
                reference_kind: 6,
                interface: false,
                owner: OWNER.into(),
                name: METHOD.into(),
                descriptor: BSM.into(),
            },
            arguments: vec![7, 8, 7],
        }
    }
    #[test]
    fn type_switch_requires_a_known_static_bootstrap() {
        let mut s = example();
        assert!(supported(&s));
        s.bootstrap.interface = true;
        assert!(!supported(&s));
        s = example();
        s.bootstrap.reference_kind = 5;
        assert!(!supported(&s));
        s = example();
        s.name = "enumSwitch".into();
        assert!(!supported(&s));
        s = example();
        s.descriptor = "(Ljava/lang/Object;)I".into();
        assert!(!supported(&s));
        s = example();
        s.arguments.push(0);
        assert!(!supported(&s));
    }
    #[test]
    fn restart_needs_the_original_order_including_repetitions() {
        let s = Site {
            label: client_calls::label(4, 17, 186),
            caller_class: 4,
            caller_methods: BTreeSet::from([53]),
            class_sha256: "0".repeat(64),
            constant: 17,
            opcode: 186,
            source: example(),
            targets: vec![98, 52, 98],
        };
        let mut asm = kernel(27, 39);
        s.append(&mut asm);
        assert!(asm.contains(
            "DWORD 3,0\n QWORD OFFSET boom_t98\n QWORD OFFSET boom_t52\n QWORD OFFSET boom_t98\n"
        ));
        assert!(asm.contains("lea rcx,boom_class27\n") && asm.contains("call boom_m39\n"));
        assert!(!asm.contains('@'));
    }
}
