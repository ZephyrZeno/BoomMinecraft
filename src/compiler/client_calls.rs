//! Convert emitted client call bindings into MASM adapters. Selection uses
//! the complete locked class hierarchy. Uncompiled targets remain imports.
use super::{
    batch_array_clone, batch_concat,
    batch_dispatch::{self, Requests, Table},
    batch_literals::StringShape,
    batch_types::{Binding, VirtualCall},
    client_graph::{self, EntryTargets, LinkInputs},
    client_metadata::{Group, assemble},
    original_replay::ReplaySession,
    translation_ir::Class,
};
use crate::files::{self, FileDigest};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader, Cursor},
    path::Path,
};
use zip::ZipArchive;

type Names = BTreeSet<String>;
type Ids = BTreeSet<usize>;
const PREFIX: &str = "boom_batch_call_";
const WORKERS: usize = 2;

fn label(owner: usize, cp: u16, opcode: u8) -> String {
    format!("{PREFIX}{owner}_{cp}_{opcode}")
}

/// Capture the boundary after the entry's direct dependency walk. A later
/// pass can reproduce it from the sealed COFF imports and final tables.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Expansion {
    pub after_waves: usize,
    pub imports: Names,
    pub targets: Ids,
    pub concat_owner: Option<usize>,
}

impl Expansion {
    fn imports(link: &LinkInputs) -> Names {
        link.unresolved()
            .into_iter()
            .filter(|name| name.starts_with(PREFIX))
            .collect()
    }
    pub(super) fn check(&self, link: &LinkInputs) -> Result<()> {
        ensure!(
            self.imports == Self::imports(link),
            "Dispatch expansion differs from emitted imports"
        );
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Calls {
    requests: Requests,
    concat: BTreeMap<usize, Vec<(Binding, String)>>,
}

impl Calls {
    pub(super) fn add(&mut self, method: usize, sha: &str, bindings: &[Binding]) -> Result<()> {
        let mut direct = Vec::new();
        for b in bindings.iter().filter(|b| b.label.starts_with(PREFIX)) {
            ensure!(
                b.caller_method == method
                    && b.constant != 0
                    && b.label == label(b.caller_class, b.constant, b.opcode),
                "Different client call binding"
            );
            if batch_concat::recognizes(b) {
                // The recipe and bootstrap arguments live in the caller's
                // original constant pool. Capture those on the metadata pass.
                self.concat
                    .entry(b.caller_class)
                    .or_default()
                    .push((b.clone(), sha.to_owned()));
            } else {
                direct.push(b.clone());
            }
        }
        self.requests.record(method, sha, &direct, &BTreeMap::new())
    }

    pub(super) fn capture(&mut self, class: &Class) -> Result<()> {
        if let Some(rows) = self.concat.remove(&class.class_id) {
            for (binding, sha) in rows {
                ensure!(
                    sha == class.origin.sha256
                        && class.methods.iter().any(|m| m.id == binding.caller_method),
                    "Different client concat owner"
                );
                batch_concat::record(
                    &mut self.requests.concat_sites,
                    binding.caller_method,
                    &sha,
                    &binding,
                    &class.constants,
                )?;
            }
        }
        Ok(())
    }

    /// Called before adding dependency waves. These edges retain real
    /// invokevirtual/invokeinterface dispatch; no receiver is guessed here.
    pub(super) fn entry_targets(
        &self,
        session: &ReplaySession<'_>,
        refs: &Names,
    ) -> Result<EntryTargets> {
        let mut targets = self.requests.entry_targets(
            session.catalog(),
            session.universe(),
            session.layouts(),
            WORKERS,
        )?;
        targets.retain(|name, _| refs.contains(name));
        Ok(targets)
    }

    pub(super) fn concat_owner(&self, session: &ReplaySession<'_>) -> Result<Option<usize>> {
        if self.concat.is_empty() {
            return Ok(None);
        }
        Ok(Some(
            session.catalog().lookup("bootstrap", batch_concat::OWNER)?,
        ))
    }

    pub(super) fn expand(
        &self,
        session: &ReplaySession<'_>,
        link: &LinkInputs,
        after_waves: usize,
    ) -> Result<Expansion> {
        let imports = Expansion::imports(link);
        let targets = self.requests.selected_methods(
            session.catalog(),
            session.universe(),
            session.layouts(),
            &imports,
            WORKERS,
        )?;
        Ok(Expansion {
            after_waves,
            imports,
            targets,
            concat_owner: self.concat_owner(session)?,
        })
    }

    pub(super) fn build(
        mut self,
        session: &ReplaySession<'_>,
        shape: &StringShape,
        dir: &Path,
        key: &str,
        link: &mut LinkInputs,
    ) -> Result<FileDigest> {
        ensure!(self.concat.is_empty(), "Missing client concat sources");
        let catalog = session.catalog();
        let universe = session.universe();
        let requests = &mut self.requests;
        requests.retain_call_imports(&link.unresolved());
        requests.resolve_native_methods(&link.native_methods()?);
        let a = batch_array_clone::generate(
            catalog,
            universe,
            std::mem::take(&mut requests.array_clones),
            dir,
            false,
        )?;
        let (c, rejected) = batch_concat::generate(
            catalog,
            shape,
            std::mem::take(&mut requests.concat_sites),
            dir,
            false,
        )?;
        requests.reject_concat(rejected)?;
        let d = batch_dispatch::generate(
            catalog,
            universe,
            session.layouts(),
            self.requests,
            dir,
            false,
            WORKERS,
        )?;
        let mut report = Manifest {
            key: key.to_owned(),
            dispatch: assemble(&dir.join("dispatch"), d.index.digest, d.units)?,
            clones: assemble(&dir.join("array-clone"), a.index.digest, a.units)?,
            concat: assemble(&dir.join("string-concat"), c.index.digest, c.units)?,
            unresolved: Names::new(),
            linked: false,
            game_executed: false,
        };
        report.inspect(dir, link, None)?;
        report.unresolved = link.unresolved();
        let path = dir.join("calls.json");
        files::write_atomic(&path, &serde_json::to_vec(&report)?)?;
        files::digest(&path)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    key: String,
    dispatch: Group,
    clones: Group,
    concat: Group,
    unresolved: Names,
    linked: bool,
    game_executed: bool,
}

// Read just the contracts needed to compare the archived source selection
// with the actual public symbols and imports of all assembled units.
#[derive(Deserialize)]
struct Site {
    label: String,
    caller_class: usize,
    caller_methods: Ids,
    constant: u16,
    opcode: u8,
    assembly_unit: Option<usize>,
    diagnostic: Option<String>,
    table: Option<usize>,
    resolved_method: Option<usize>,
    dispatch: Option<VirtualCall>,
    plan: Option<Plan>,
}
#[derive(Deserialize)]
struct Plan {
    conversions: Vec<Conversion>,
}
#[derive(Deserialize)]
struct Conversion {
    method: usize,
}

fn rows<T: serde::de::DeserializeOwned>(
    zip: &mut ZipArchive<Cursor<Vec<u8>>>,
    name: &str,
    mut visit: impl FnMut(T) -> Result<()>,
) -> Result<()> {
    let file = zip.by_name(name)?;
    for line in BufReader::new(file).lines() {
        visit(serde_json::from_str(&line?)?)?;
    }
    Ok(())
}

struct Selection {
    method: usize,
    interface: bool,
    emitted: bool,
    targets: Ids,
}

fn selection(table: &Table) -> Result<Selection> {
    let emitted = table.assembly_unit.is_some();
    ensure!(
        emitted == table.diagnostic.is_none()
            && table.rows.windows(2).all(|p| p[0].receiver < p[1].receiver)
            && table
                .rows
                .iter()
                .all(|r| matches!((r.error, r.target), (0, Some(_)) | (13..=15, None)))
            && matches!(
                (table.array_error, table.array_target),
                (0, Some(_)) | (13, None)
            ),
        "Invalid client receiver table"
    );
    Ok(Selection {
        method: table.resolved_method,
        interface: table.interface,
        emitted,
        targets: table.targets(),
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Dispatch,
    Clone,
    Concat,
}

fn method_refs(refs: &Names) -> Result<Ids> {
    let mut methods = Ids::new();
    for name in refs {
        if let Some(id) = client_graph::method(name)? {
            ensure!(
                *name == format!("boom_m{id}"),
                "Adapter bypassed Java method entry"
            );
            methods.insert(id);
        }
    }
    Ok(methods)
}

impl Manifest {
    fn inspect(
        &self,
        dir: &Path,
        link: &mut LinkInputs,
        entry: Option<(usize, &EntryTargets, &Expansion)>,
    ) -> Result<usize> {
        let requested = link.unresolved();
        let mut seen = Names::new();
        let mut provided = 0;
        let mut root_sites = EntryTargets::new();
        let mut expanded = Ids::new();
        let mut selected_tables = Ids::new();
        for (kind, folder, group) in [
            (Kind::Dispatch, "dispatch", &self.dispatch),
            (Kind::Clone, "array-clone", &self.clones),
            (Kind::Concat, "string-concat", &self.concat),
        ] {
            let (index, defs, refs) = group.objects(&dir.join(folder), "index.zip")?;
            let mut zip = ZipArchive::new(Cursor::new(index))?;
            let mut expected = Names::new();
            let mut targets = Ids::new();
            let mut tables = Vec::new();
            if kind == Kind::Dispatch {
                rows(&mut zip, "tables.jsonl", |table: Table| {
                    ensure!(
                        table.id == tables.len(),
                        "Wrong client selection table identity"
                    );
                    let row = selection(&table)?;
                    if row.emitted {
                        expected.insert(format!("boom_batch_vtable{}", table.id));
                        targets.extend(&row.targets);
                    }
                    tables.push(row);
                    Ok(())
                })?;
                if !tables.is_empty() {
                    expected.insert("boom_batch_virtual_invoke".to_owned());
                }
            }
            rows(&mut zip, "sites.jsonl", |s: Site| {
                let emitted = s.assembly_unit.is_some();
                ensure!(
                    requested.contains(&s.label)
                        && seen.insert(s.label.clone())
                        && s.label == label(s.caller_class, s.constant, s.opcode)
                        && !s.caller_methods.is_empty()
                        && s.caller_methods
                            .iter()
                            .all(|id| link.defines(&format!("boom_m{id}_body")))
                        && emitted == s.diagnostic.is_none(),
                    "Unrequested, duplicate or inconsistent client call site {}",
                    s.label
                );
                match kind {
                    Kind::Dispatch => {
                        let id = s.table.context("Missing virtual table ID")?;
                        let spec = s.dispatch.context("Missing dispatch constraints")?;
                        let table = tables.get(id).context("Unknown client dispatch table")?;
                        ensure!(
                            s.resolved_method == Some(table.method)
                                && table.interface == spec.interface
                                && emitted == table.emitted
                                && matches!(s.opcode, 182 | 185),
                            "Different client dispatch contract"
                        );
                        if let Some((class, _, expansion)) = entry {
                            if class == s.caller_class {
                                root_sites.insert(s.label.clone(), table.targets.clone());
                            }
                            if expansion.imports.contains(&s.label) && selected_tables.insert(id) {
                                expanded.extend(&table.targets);
                            }
                        }
                    }
                    Kind::Clone => {
                        ensure!(s.opcode == 182 && emitted, "Invalid array clone contract");
                        expected.insert("boom_batch_array_clone_pool".to_owned());
                    }
                    Kind::Concat => {
                        ensure!(
                            s.opcode == 186 && emitted == s.plan.is_some(),
                            "Invalid concat contract"
                        );
                        if let Some(plan) = s.plan {
                            targets.extend(plan.conversions.into_iter().map(|c| c.method));
                        }
                    }
                }
                if emitted {
                    expected.insert(s.label);
                    provided += 1;
                }
                Ok(())
            })?;
            ensure!(expected == defs, "Different {folder} adapter definitions");
            ensure!(
                targets == method_refs(&refs)?,
                "Different {folder} target imports"
            );
            link.extend(defs, refs)?;
        }
        if let Some((_, expected, expansion)) = entry {
            ensure!(
                expanded == expansion.targets,
                "Follow-up methods differ from actual client dispatch tables"
            );
            if let Some(id) = expansion.concat_owner {
                ensure!(
                    link.defines(&format!("boom_class{id}")),
                    "Missing client concat bootstrap class"
                );
            }
            ensure!(
                &root_sites == expected,
                "Entry dependency targets differ from assembled dispatch"
            );
        }
        Ok(provided)
    }
}

pub(super) fn verify(
    dir: &Path,
    key: &str,
    digest: &FileDigest,
    link: &mut LinkInputs,
    entry_class: usize,
    entry: &EntryTargets,
    expansion: &Expansion,
) -> Result<(usize, usize)> {
    let data = client_graph::checked(&dir.join("calls.json"), digest)?;
    let report: Manifest = serde_json::from_slice(&data)?;
    ensure!(
        report.key == key && !report.linked && !report.game_executed,
        "Invalid client call cache"
    );
    let emitted = report.inspect(dir, link, Some((entry_class, entry, expansion)))?;
    let remaining = link.unresolved();
    ensure!(
        remaining == report.unresolved,
        "Different unresolved client calls"
    );
    Ok((remaining.len(), emitted))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_receivers_keep_real_java_entries_and_array_selection() -> Result<()> {
        use batch_dispatch::Row;
        let mut table = Table {
            id: 0,
            resolved_method: 8,
            interface: false,
            rows: vec![
                Row {
                    receiver: 2,
                    target: Some(7),
                    error: 0,
                },
                Row {
                    receiver: 4,
                    target: None,
                    error: 14,
                },
                Row {
                    receiver: 8,
                    target: Some(7),
                    error: 0,
                },
            ],
            array_target: Some(8),
            array_error: 0,
            assembly_unit: Some(1),
            diagnostic: None,
        };
        assert_eq!(selection(&table)?.targets, Ids::from([7, 8]));
        table.rows[1].target = Some(1);
        assert!(selection(&table).is_err());
        table.rows[1].target = None;
        table.rows[1].receiver = 8;
        assert!(selection(&table).is_err());
        assert!(method_refs(&Names::from(["boom_m7_body".into()])).is_err());
        Ok(())
    }

    #[test]
    fn adapter_requests_are_bound_to_the_original_caller_and_opcode() -> Result<()> {
        let mut calls = Calls::default();
        let mut b: Binding = serde_json::from_value(serde_json::json!({
            "kind":"array_clone","caller_class":42,"caller_method":16,"opcode":182,"constant":7,
            "array_type":50,"resolved_method":null,"label":"boom_batch_call_42_7_182",
            "descriptor":"()Ljava/lang/Object;","implemented":false
        }))?;
        calls.add(16, "sha", std::slice::from_ref(&b))?;
        calls.add(16, "sha", std::slice::from_ref(&b))?;
        assert_eq!(calls.requests.array_clones.len(), 1);
        assert!(calls.add(17, "sha", std::slice::from_ref(&b)).is_err());
        b.constant = 8;
        assert!(calls.add(16, "sha", std::slice::from_ref(&b)).is_err());
        Ok(())
    }
}
