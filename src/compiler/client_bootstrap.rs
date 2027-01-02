//! Original bootstrap JDK entries called by the assembly process, including methods
//! that have no Java caller. Keep their Java bodies in the normal dependency
//! graph and only bind exact native declarations to the existing MASM services.
use super::{
    batch_bitcasts, batch_class_bootstrap, batch_class_lookup, batch_class_state, batch_literals,
    batch_metadata, batch_properties, batch_runtime_resources, batch_string_intern,
    batch_unsafe_fields, batch_unsafe_memory, batch_vm, client_arrays, client_calls, client_clone,
    client_graph::{self, LinkInputs},
    client_handles, client_intrinsics,
    client_metadata::{AssemblyPass, Group},
    client_natives, client_phase2, client_process, client_reflection, client_streams,
    client_workers,
    original_replay::ReplaySession,
    system_properties,
    translation_ir::Store,
};
use crate::{bytecode::ClassArchives, lock::InputLock};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Cursor,
    path::Path,
};
use zip::ZipArchive;

// Cross-check the client-only static relocations against the normal class
// state definitions. The provider cannot introduce a second storage location.
fn verify_field_cells(
    index: &mut ZipArchive<Cursor<Vec<u8>>>,
    link: &LinkInputs,
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
) -> Result<()> {
    #[derive(Deserialize)]
    struct FieldCell {
        id: usize,
        class_id: usize,
        field_index: usize,
        access: u16,
        address_map: Option<usize>,
        static_cell: Option<String>,
    }
    let mut cells = BTreeSet::new();
    let mut id = 0;
    client_calls::rows(index, "fields.jsonl", |row: FieldCell| {
        ensure!(row.id == id, "Reordered field declarations");
        id += 1;
        if row.access & 8 == 0 {
            ensure!(
                row.static_cell.is_none(),
                "Instance field aliases static storage"
            );
            return Ok(());
        }
        let symbol = format!("boom_s{}_{}", row.class_id, row.field_index);
        ensure!(
            row.address_map.is_none() && row.static_cell.is_some() == link.defines(&symbol),
            "Static field storage differs"
        );
        if let Some(actual) = row.static_cell {
            ensure!(
                actual == symbol && cells.insert(actual),
                "Incorrect static field relocation"
            );
        }
        Ok(())
    })?;
    let actual: BTreeSet<_> = refs
        .iter()
        .filter(|s| {
            s.strip_prefix("boom_s")
                .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
        })
        .cloned()
        .collect();
    ensure!(
        defs.contains("boom_java_unsafe_field_pool"),
        "Missing field pool in the unsafe-fields group"
    );
    ensure!(
        !cells.is_empty() && actual == cells,
        "Static field import set differs (expected {}, found {})",
        cells.len(),
        actual.len()
    );
    Ok(())
}

const SYSTEM: &str = "java/lang/System";
const STRING: &str = "java/lang/String";
const UNSAFE: &str = "jdk/internal/misc/Unsafe";
const CLASS: &str = "java/lang/Class";
const PHASES: [(&str, &str); 3] = [
    ("initPhase1", "()V"),
    ("initPhase2", "(ZZ)I"),
    ("initPhase3", "()V"),
];

pub(super) fn phases(store: &Store, system: usize) -> Result<[usize; 3]> {
    let header = client_natives::owner(store, system, SYSTEM)?;
    let mut ids = [0; 3];
    for (i, (name, descriptor)) in PHASES.iter().enumerate() {
        let mut found = header
            .methods
            .iter()
            .filter(|m| m.name == *name && m.descriptor == *descriptor);
        let m = found
            .next()
            .context("Missing System initialization phase")?;
        ensure!(
            found.next().is_none() && m.access == 0xa && m.code_sha256.is_some(),
            "Changed System initialization contract"
        );
        ids[i] = m.id;
    }
    Ok(ids)
}

type Ids = BTreeSet<usize>;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Services {
    pub array_type: usize,
    object_array: usize,
    owners: BTreeMap<String, usize>,
    groups: BTreeMap<String, Group>,
}

struct Spec {
    group: &'static str,
    owner: &'static str,
    name: String,
    descriptor: String,
    access: u16,
    operation: Option<u32>,
}

// Only the pinned JNA owners are application classes. JDK providers still
// require the bootstrap loader even for a same-named application class.
pub(super) fn service_loader(owner: &str) -> &'static str {
    if super::client_jna::application(owner) {
        super::client_jna::LOADER
    } else {
        "bootstrap"
    }
}

// Keep each management provider pinned to its own JDK module.
pub(super) fn service_source(owner: &str) -> &'static str {
    match owner {
        name if super::client_jna::application(name) => super::client_jna::SOURCE,
        super::client_management::OWNER | super::client_heap_management::OWNER => {
            super::client_management::SOURCE
        }
        name if super::client_heap_management::SUPPORT.contains(&name) => {
            super::client_management::SOURCE
        }
        super::client_os_management::OWNER => super::client_os_management::SOURCE,
        _ => "jdk:java.base",
    }
}

pub(super) fn native_declaration(
    c: &super::batch_catalog::Catalog,
    expected: u16,
    (owner, name, descriptor, access, operation): (&str, &str, &str, u16, u32),
) -> Result<super::batch_class_bootstrap::Method> {
    use super::batch_class_bootstrap::Method;
    let class_id = c.lookup(service_loader(owner), owner)?;
    let node = &c.nodes[class_id];
    ensure!(
        node.origin.loader == service_loader(owner)
            && node.origin.generated.is_none()
            && node.origin.source_id == service_source(owner),
        "Wrong provider source for {owner}"
    );
    let mut matches = node
        .methods
        .iter()
        .enumerate()
        .filter(|(_, m)| m.name == name && m.descriptor == descriptor);
    let (index, m) = matches
        .next()
        .with_context(|| format!("Missing {owner}.{name}"))?;
    ensure!(
        matches.next().is_none() && node.access == expected && m.access == access,
        "Changed bootstrap native {owner}.{name}"
    );
    Ok(Method {
        method: node.method_ids[index],
        class_id,
        class_sha256: node.origin.sha256.clone(),
        name: name.into(),
        descriptor: descriptor.into(),
        access,
        operation,
        assembly_unit: 0,
    })
}

fn specs() -> Vec<Spec> {
    let mut result = vec![];
    let mut add = |group, owner, name: &str, descriptor: &str, access, operation| {
        result.push(Spec {
            group,
            owner,
            name: name.into(),
            descriptor: descriptor.into(),
            access,
            operation,
        })
    };
    for (group, owner, list) in [
        ("class-bootstrap", CLASS, &batch_class_bootstrap::SPECS[..]),
        (
            "runtime-resources",
            batch_runtime_resources::OWNER,
            &batch_runtime_resources::SPECS[..],
        ),
        ("vm-registration", batch_vm::OWNER, &batch_vm::SPECS[..]),
    ] {
        for &(name, desc, access, op) in list {
            add(group, owner, name, desc, access, Some(op));
        }
    }
    for (owner, name, desc, op) in client_streams::SPECS {
        add(client_streams::GROUP, owner, name, desc, 0x10a, Some(op));
    }
    for (owner, name, desc, access, op) in client_phase2::specs() {
        add(client_phase2::GROUP, owner, name, desc, access, Some(op));
    }
    for (owner, name, desc, access, op) in client_workers::SPECS {
        add(client_workers::GROUP, owner, name, desc, access, Some(op));
    }
    for (owner, name, desc, access, op) in client_process::specs() {
        add(client_process::GROUP, owner, name, desc, access, Some(op));
    }
    for (owner, name, desc, access, op) in client_reflection::specs() {
        add(
            client_reflection::GROUP,
            owner,
            name,
            desc,
            access,
            Some(op),
        );
    }
    for (owner, name, desc, access, op) in client_arrays::SPECS {
        add(client_arrays::GROUP, owner, name, desc, access, Some(op));
    }
    for (owner, name, desc, access, op) in client_handles::SPECS {
        add(client_handles::GROUP, owner, name, desc, access, Some(op));
    }
    let (owner, name, desc, access, op) = client_clone::SPEC;
    add(client_clone::GROUP, owner, name, desc, access, Some(op));
    for (owner, name, desc, access, op) in client_intrinsics::specs() {
        add(
            client_intrinsics::GROUP,
            owner,
            name,
            desc,
            access,
            Some(op),
        );
    }
    for (owner, name, desc, op) in batch_class_lookup::SPECS {
        add("class-lookup", owner, name, desc, 0x10a, Some(op));
    }
    let (owner, name, desc, op) = batch_class_lookup::FIND_LOADED;
    add("class-lookup", owner, name, desc, 0x112, Some(op));
    for (owner, name, desc, op) in batch_bitcasts::SPECS {
        add("bitcasts", owner, name, desc, 0x109, Some(op));
    }
    add(
        "string-intern",
        STRING,
        "intern",
        "()Ljava/lang/String;",
        0x101,
        None,
    );
    for (op, name) in ["platformProperties", "vmProperties"]
        .into_iter()
        .enumerate()
    {
        add(
            "properties",
            system_properties::OWNER,
            name,
            system_properties::DESCRIPTOR,
            0x10a,
            Some(op as u32),
        );
    }
    add(
        "unsafe-fields",
        UNSAFE,
        "objectFieldOffset1",
        "(Ljava/lang/Class;Ljava/lang/String;)J",
        0x102,
        Some(0),
    );
    for (name, desc, access, op) in batch_unsafe_memory::specs() {
        add("unsafe-memory", UNSAFE, &name, &desc, access, Some(op));
    }
    result
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    method: usize,
    class_id: usize,
    class_sha256: String,
    name: String,
    descriptor: String,
    access: u16,
    operation: Option<u32>,
    assembly_unit: usize,
}

impl Services {
    pub(super) fn add_owners(session: &ReplaySession<'_>, wanted: &mut Ids) -> Result<()> {
        for name in specs()
            .into_iter()
            .map(|s| s.owner)
            .chain(client_handles::SUPPORT)
            .chain(client_arrays::support())
            .chain(client_phase2::SUPPORT)
            .chain(super::client_heap_management::SUPPORT)
            .chain(super::client_nio::support())
            .chain(super::client_jna::owners())
            .chain(client_clone::SUPPORT)
            .chain([super::client_methods::OWNER, super::client_fields::OWNER])
        {
            wanted.insert(session.catalog().lookup(service_loader(name), name)?);
        }
        Ok(())
    }

    pub(super) fn build(
        session: &ReplaySession<'_>,
        inputs: &InputLock,
        assembly: &mut AssemblyPass<'_>,
        types: &batch_metadata::Summary,
        classes: &batch_class_state::Summary,
        strings: &batch_literals::Summary,
        reflection: Group,
        process: Group,
        workers: Group,
        phase2: Group,
        handles: Group,
        unsafe_fields: batch_unsafe_fields::Summary,
    ) -> Result<Self> {
        let dir = assembly.root;
        let string = &strings.source_layout;
        let catalog = session.catalog();
        let mut selected = Ids::new();
        Self::add_owners(session, &mut selected)?;
        let mut owners = BTreeMap::new();
        session.visit_classes(&selected, &ClassArchives::default(), |c, _| {
            ensure!(
                c.origin.loader == service_loader(&c.name)
                    && c.origin.source_id == service_source(&c.name)
                    && c.origin.generated.is_none(),
                "Invalid VM service owner"
            );
            owners.insert(c.name.clone(), c.class_id);
            Ok(())
        })?;
        let mut groups = BTreeMap::new();
        groups.insert(client_reflection::GROUP.into(), reflection);
        groups.insert(client_handles::GROUP.into(), handles);
        groups.insert(
            client_arrays::GROUP.into(),
            client_arrays::build(session, types, assembly)?,
        );
        groups.insert(
            client_clone::GROUP.into(),
            client_clone::build(catalog, assembly)?,
        );
        groups.insert(client_process::GROUP.into(), process);
        groups.insert(client_workers::GROUP.into(), workers);
        groups.insert(client_phase2::GROUP.into(), phase2);
        let mut profile = super::vm_properties::Profile::for_image(inputs, dir)?;
        profile.java_home = super::client_jimage::home(&inputs.java)?.to_owned();
        let props =
            batch_properties::generate(profile, catalog, string, types, classes, dir, false)?.0;
        let array_type = props.array_type;
        // Every module produces a methods.jsonl index and independent COFF units.
        // Do not pass through the native entry IDs returned by the emitter:
        // replay below derives them again from the locked class headers.
        macro_rules! group {
            ($folder:literal, $summary:expr) => {{
                let s = $summary;
                let g = assembly.assemble(&dir.join($folder), s.index.digest, s.units)?;
                groups.insert($folder.into(), g);
            }};
        }
        groups.insert(
            client_intrinsics::GROUP.into(),
            client_intrinsics::build(catalog, assembly)?,
        );
        groups.insert(
            client_streams::GROUP.into(),
            client_streams::build(session, assembly)?,
        );
        group!("properties", props);
        group!(
            "class-lookup",
            batch_class_lookup::generate_client(catalog, types, classes, strings, dir)?
        );
        group!(
            "class-bootstrap",
            batch_class_bootstrap::generate(catalog, types, dir, false)?.0
        );
        group!(
            "runtime-resources",
            batch_runtime_resources::generate(catalog, dir, false)?.0
        );
        group!("bitcasts", batch_bitcasts::generate(catalog, dir, false)?.0);
        group!(
            "vm-registration",
            batch_vm::generate(catalog, dir, false)?.0
        );
        group!(
            "string-intern",
            batch_string_intern::generate(catalog, string, dir, false)?.0
        );
        group!("unsafe-fields", unsafe_fields);
        group!(
            "unsafe-memory",
            batch_unsafe_memory::generate(catalog, dir, false, true)?.0
        );
        Ok(Self {
            array_type,
            object_array: session.universe().array_id(
                catalog,
                "bootstrap",
                &super::symbolic::JavaType::field("[Ljava/lang/Object;")?,
            )?,
            owners,
            groups,
        })
    }

    pub(super) fn inspect(
        &self,
        dir: &Path,
        store: &Store,
        link: &mut LinkInputs,
        lookup: &super::client_lookup::Roots,
    ) -> Result<Ids> {
        let specs = specs();
        let keys: BTreeSet<_> = specs.iter().map(|s| s.group).collect();
        let owners: BTreeSet<_> = specs
            .iter()
            .map(|s| s.owner)
            .chain(client_handles::SUPPORT)
            .chain(client_arrays::support())
            .chain(client_phase2::SUPPORT)
            .chain(super::client_heap_management::SUPPORT)
            .chain(super::client_nio::support())
            .chain(super::client_jna::owners())
            .chain(client_clone::SUPPORT)
            .chain([super::client_methods::OWNER, super::client_fields::OWNER])
            .collect();
        ensure!(
            keys.iter()
                .copied()
                .eq(self.groups.keys().map(String::as_str))
                && owners
                    .iter()
                    .copied()
                    .eq(self.owners.keys().map(String::as_str)),
            "Different bootstrap service inventory"
        );
        let mut headers = BTreeMap::new();
        for owner in owners {
            let id = self.owners[owner];
            let h = client_natives::owner(store, id, owner)?;
            ensure!(
                link.defines(&format!("boom_class{id}")),
                "Missing service class state for {owner}"
            );
            headers.insert(owner, h);
        }
        let mut all = Ids::new();
        for folder in keys {
            let group = &self.groups[folder];
            let (index, defs, refs) = group.objects(&dir.join(folder), "index.zip", link)?;
            if refs.contains("boom_trace_enter") {
                ensure!(
                    refs.contains("boom_java_check_deep_stack")
                        && link.defines("boom_java_check_deep_stack"),
                    "Missing Java stack budget for {folder}"
                );
            }
            if folder == client_arrays::GROUP {
                client_arrays::verify(link, &defs, &refs, &headers, group.unit_count())?;
            }
            if folder == client_handles::GROUP {
                client_handles::verify(
                    link,
                    &defs,
                    &refs,
                    &headers,
                    self.object_array,
                    group.unit_count(),
                )?;
            }
            if folder == client_clone::GROUP {
                client_clone::verify(link, &defs, &refs, &headers)?;
            }
            if folder == client_phase2::GROUP {
                client_phase2::verify(
                    link,
                    &defs,
                    &refs,
                    &self.owners,
                    &headers,
                    &lookup.callbacks,
                    self.array_type,
                )?;
            }
            if folder == client_workers::GROUP {
                client_workers::verify(link, &defs, &refs, &lookup.callbacks)?;
            }
            if folder == client_process::GROUP {
                lookup.domains.verify(group, &link.lambda_hosts)?;
                let seed = &headers[client_process::SEED_OWNER];
                ensure!(
                    seed.origin.java_class_major == 65
                        && seed.access == 0x20
                        && seed.superclass == "sun/security/provider/SeedGenerator"
                        && seed.diagnostic.is_none(),
                    "Unexpected Windows seed generator declaration"
                );
                client_process::verify(link, &defs, &refs, &lookup.callbacks)?;
            }
            if folder == client_streams::GROUP {
                client_streams::verify_symbols(&defs, &refs, &self.owners)?;
            }
            if folder == client_intrinsics::GROUP {
                client_intrinsics::verify_symbols(&defs, &refs, &self.owners)?;
            }
            let mut z = ZipArchive::new(Cursor::new(index))?;
            if folder == client_reflection::GROUP {
                client_reflection::verify(&mut z, store, link, &defs, &refs, group, lookup)?;
            }
            if folder == "class-lookup" {
                lookup.verify_species_exports(&defs)?;
                lookup.verify_map(&mut z, link)?;
                let callback = lookup
                    .load_class
                    .context("Missing client class loader callback")?;
                ensure!(
                    refs.contains(&format!("boom_m{callback}"))
                        && link.defines(&format!("boom_m{callback}_body")),
                    "Class loader callback is not linked"
                );
            }
            if folder == "unsafe-memory" {
                ensure!(
                    refs.contains(super::client_memory::TYPED)
                        && refs.contains("boom_java_unsafe_memory"),
                    "Missing typed memory routing"
                );
            }
            if folder == "unsafe-fields" {
                verify_field_cells(&mut z, link, &defs, &refs)?;
            }
            let mut expected = specs.iter().filter(|s| s.group == folder);
            let mut methods = Ids::new();
            client_calls::rows(&mut z, "methods.jsonl", |b: Binding| {
                let s = expected.next().context("Extra native bootstrap service")?;
                let h = &headers[s.owner];
                let m = h
                    .methods
                    .iter()
                    .find(|m| m.id == b.method)
                    .context("Unknown bootstrap native")?;
                ensure!(
                    b.class_id == h.class_id
                        && b.class_sha256 == h.origin.sha256
                        && b.name == s.name
                        && b.descriptor == s.descriptor
                        && b.operation == s.operation
                        && b.access == s.access
                        && b.assembly_unit < group.unit_count()
                        && m.access == b.access
                        && m.name == b.name
                        && m.descriptor == b.descriptor
                        && m.code_sha256.is_none()
                        && all.insert(b.method)
                        && methods.insert(b.method),
                    "Different native declaration for {}",
                    s.name
                );
                if (folder == client_process::GROUP && client_process::traced(s.owner, &b.name))
                    || folder == client_reflection::GROUP
                        && (b.name == "invoke0"
                            || b.name == super::client_nesting::NESTMATES.1
                            || super::client_fields::SPECS
                                .iter()
                                .any(|spec| spec.0 == s.owner && spec.1 == b.name))
                {
                    let frame = format!("boom_trace_method{}", b.method);
                    ensure!(
                        link.defines(&frame) && refs.contains(&frame),
                        "Missing native frame for {}",
                        b.name
                    );
                }
                Ok(())
            })?;
            ensure!(expected.next().is_none(), "Missing bootstrap service");
            if matches!(
                folder,
                client_workers::GROUP | client_phase2::GROUP | "class-lookup"
            ) {
                ensure!(
                    methods.iter().all(|id| {
                        let frame = format!("boom_trace_method{id}");
                        link.defines(&frame) && refs.contains(&frame)
                    }),
                    "Incomplete native frames for {folder}"
                );
            }
            let expected: BTreeSet<_> = methods
                .iter()
                .flat_map(|m| [format!("boom_m{m}"), format!("boom_m{m}_native")])
                .collect();
            let actual: BTreeSet<_> = defs
                .iter()
                .filter(|n| {
                    n.strip_prefix("boom_m")
                        .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
                })
                .cloned()
                .collect();
            ensure!(expected == actual, "Wrong native exports for {folder}");
            link.extend(defs, refs)?;
        }
        ensure!(
            link.defines("boom_client_method_pages")
                && link.defines(&format!("boom_t{}", self.array_type))
                && link.defines("boom_java_string_literals_bind_heap"),
            "Incomplete entry argument runtime"
        );
        Ok(all)
    }
    pub(super) fn check_arguments(
        &self,
        dir: &Path,
        types: &Group,
    ) -> Result<BTreeMap<usize, String>> {
        let mut classes = BTreeMap::new();
        let bytes = client_graph::checked(&dir.join("runtime-metadata/index.zip"), &types.index)?;
        let mut z = ZipArchive::new(Cursor::new(bytes))?;
        let mut found = false;
        let mut object_found = false;
        client_calls::rows(&mut z, "types.jsonl", |t: batch_metadata::TypeRecord| {
            if t.id == self.object_array {
                ensure!(
                    !object_found
                        && t.kind == 3
                        && t.name == "[Ljava/lang/Object;"
                        && t.defining_loader == "bootstrap"
                        && t.parent_component == self.owners.get("java/lang/Object").copied(),
                    "Wrong VM info array type"
                );
                object_found = true;
            }
            if t.id == self.array_type {
                ensure!(
                    !found
                        && t.kind == 3
                        && t.name == "[Ljava/lang/String;"
                        && t.defining_loader == "bootstrap"
                        && t.parent_component == self.owners.get(STRING).copied(),
                    "Wrong entry argument type"
                );
                found = true;
            }
            if t.kind == 1 {
                ensure!(
                    classes.insert(t.id, t.name).is_none(),
                    "Duplicate client class type"
                );
            }
            Ok(())
        })?;
        ensure!(
            found && object_found,
            "Missing String[] or Object[] metadata"
        );
        Ok(classes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn field_pool_is_local_but_static_cells_come_from_class_state() -> Result<()> {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file("fields.jsonl", zip::write::SimpleFileOptions::default())?;
        zip.write_all(
            br#"{"id":0,"class_id":7,"field_index":4,"access":8,"static_cell":"boom_s7_4"}"#,
        )?;
        let mut index = ZipArchive::new(zip.finish()?)?;
        let mut link = LinkInputs::default();
        let pool = BTreeSet::from(["boom_java_unsafe_field_pool".to_owned()]);
        let cells = BTreeSet::from(["boom_s7_4".to_owned()]);
        let empty = BTreeSet::new();
        assert!(verify_field_cells(&mut index, &link, &pool, &cells).is_err());
        link.extend(cells.clone(), empty.clone())?;
        verify_field_cells(&mut index, &link, &pool, &cells)?;
        assert!(verify_field_cells(&mut index, &link, &pool, &empty).is_err());
        link.extend(pool.clone(), empty.clone())?;
        assert!(verify_field_cells(&mut index, &link, &empty, &cells).is_err());
        Ok(())
    }

    #[test]
    fn bootstrap_natives_are_unique_and_keep_raw_slots() {
        let specs = specs();
        let keys: BTreeSet<_> = specs
            .iter()
            .map(|s| (s.owner, &s.name, &s.descriptor))
            .collect();
        assert_eq!(keys.len(), specs.len());
        assert_eq!(specs.len(), 299);
        for (name, descriptor, operation) in [
            ("list0", "(Ljava/io/File;)[Ljava/lang/String;", 7),
            ("createDirectory0", "(Ljava/io/File;)Z", 8),
            ("createFileExclusively0", "(Ljava/lang/String;)Z", 9),
            ("delete0", "(Ljava/io/File;)Z", 10),
        ] {
            assert!(specs.iter().any(|s| s.group == client_phase2::GROUP
                && s.owner == "java/io/WinNTFileSystem"
                && s.name == name
                && s.descriptor == descriptor
                && s.access == 0x102
                && s.operation == Some(operation)));
        }
        use super::super::client_heap_management as beans;
        assert_eq!(
            client_process::CALLBACKS[beans::CALLBACKS],
            beans::FACTORIES
        );
        for owner in beans::SUPPORT {
            assert_eq!(service_source(owner), "jdk:java.management");
        }
        for (owner, name, desc, access, op) in super::super::client_management::SPECS
            .into_iter()
            .chain(beans::SPECS)
        {
            assert!(specs.iter().any(|s| s.group == client_phase2::GROUP
                && s.owner == owner
                && s.name == name
                && s.descriptor == desc
                && s.access == access
                && s.operation == Some(op)));
            assert_eq!(service_source(owner), "jdk:java.management");
        }
        assert_eq!(service_source("sun/management/Other"), "jdk:java.base");
        for (i, (owner, name, desc, access, op)) in super::super::client_os_management::SPECS
            .into_iter()
            .enumerate()
        {
            assert_eq!(op as usize, i);
            assert_eq!(service_source(owner), "jdk:jdk.management");
            assert!(specs.iter().any(|s| s.group == client_phase2::GROUP
                && s.owner == owner
                && s.name == name
                && s.descriptor == desc
                && s.access == access
                && s.operation == Some(op)));
        }
        assert_eq!(
            service_source("com/sun/management/internal/Other"),
            "jdk:java.base"
        );
        for (owner, name, desc, access, op) in super::super::client_inet::SPECS.into_iter().chain([
            super::super::client_stack_elements::SPEC,
            client_process::SEED_SPEC,
        ]) {
            assert!(client_process::traced(owner, name));
            assert!(specs.iter().any(|s| s.group == client_process::GROUP
                && s.owner == owner
                && s.name == name
                && s.descriptor == desc
                && s.operation == Some(op)
                && s.access == access));
        }
        for (name, descriptor, operation) in [
            (
                "getSystemTimeZoneID",
                "(Ljava/lang/String;)Ljava/lang/String;",
                0,
            ),
            ("getSystemGMTOffsetID", "()Ljava/lang/String;", 1),
        ] {
            assert!(specs.iter().any(|s| s.group == client_process::GROUP
                && s.owner == "java/util/TimeZone"
                && s.name == name
                && s.descriptor == descriptor
                && s.access == 0x10a
                && s.operation == Some(operation)
                && client_process::traced(s.owner, &s.name)));
        }
        for (name, descriptor, operation) in [
            ("getLength", "(Ljava/lang/Object;)I", 2),
            ("get", "(Ljava/lang/Object;I)Ljava/lang/Object;", 3),
            ("getShort", "(Ljava/lang/Object;I)S", 4),
            ("getInt", "(Ljava/lang/Object;I)I", 5),
            ("getLong", "(Ljava/lang/Object;I)J", 6),
        ] {
            assert!(specs.iter().any(|s| s.group == client_arrays::GROUP
                && s.owner == "java/lang/reflect/Array"
                && s.name == name
                && s.descriptor == descriptor
                && s.access == 0x109
                && s.operation == Some(operation)));
        }
        for (owner, name, desc, access, op) in super::super::client_class_attributes::SPECS {
            assert!(specs.iter().any(|s| s.group == client_reflection::GROUP
                && s.owner == owner
                && s.name == name
                && s.descriptor == desc
                && s.access == access
                && s.operation == Some(op)));
        }
        use super::super::client_stack_walk as walk;
        for (owner, name, desc, access, op) in [walk::CHECK, walk::FIRST, walk::FETCH] {
            assert!(specs.iter().any(|s| s.group == client_process::GROUP
                && s.owner == owner
                && s.name == name
                && s.descriptor == desc
                && s.access == access
                && s.operation == Some(op)
                && client_process::traced(owner, name)));
        }
        assert_eq!(
            client_process::CALLBACKS[walk::CALLBACK_SLOT],
            walk::CALLBACK
        );
        assert!(specs.iter().any(|s| s.group == client_process::GROUP
            && s.owner == "java/security/AccessController"
            && s.name == "getProtectionDomain"
            && s.descriptor == "(Ljava/lang/Class;)Ljava/security/ProtectionDomain;"
            && s.access == 0x10a
            && s.operation == Some(0)
            && client_process::traced(s.owner, &s.name)));
        assert!(!client_process::traced(
            "java/security/AccessController",
            "getStackAccessControlContext"
        ));
        assert!(specs.iter().any(|s| s.group == client_process::GROUP
            && s.owner == "java/lang/ProcessEnvironment"
            && s.name == "environmentBlock"
            && s.descriptor == "()Ljava/lang/String;"
            && s.access == 0x10a
            && s.operation == Some(0)));
        let (owner, name, desc, access, op) = super::super::client_nesting::NESTMATES;
        assert!(specs.iter().any(|s| s.group == client_reflection::GROUP
            && s.owner == owner
            && s.name == name
            && s.descriptor == desc
            && s.access == access
            && s.operation == Some(op)));
        assert!(specs.iter().any(|s| s.group == client_workers::GROUP
            && s.owner == UNSAFE
            && s.name == "allocateInstance"
            && s.descriptor == "(Ljava/lang/Class;)Ljava/lang/Object;"
            && s.access == 0x101
            && s.operation == Some(2)));
        let (owner, name, descriptor, access, op) = super::super::client_domains::NATIVE;
        assert!(specs.iter().any(|s| s.group == client_process::GROUP
            && s.owner == owner
            && s.name == name
            && s.descriptor == descriptor
            && s.access == access
            && s.operation == Some(op)));
        for (owner, name, desc, access, op) in super::super::client_fields::SPECS {
            assert!(specs.iter().any(|s| s.group == client_reflection::GROUP
                && s.owner == owner
                && s.name == name
                && s.descriptor == desc
                && s.access == access
                && s.operation == Some(op)));
        }
        for (owner, name, op) in [
            (super::super::client_jimage::BUFFER, "getNativeMap", 0),
            ("java/lang/System", "mapLibraryName", 0),
            (super::super::client_jimage::LIBRARIES, "findBuiltinLib", 0),
            (super::super::client_jimage::LIBRARIES, "load", 1),
            (super::super::client_jimage::LIBRARIES, "unload", 2),
            (super::super::client_nio::OWNER, "initIDs", 0),
            (super::super::client_nio::OWNER, "GetFileAttributesEx0", 0),
            (super::super::client_nio::OWNER, "CreateDirectory0", 0),
            (super::super::client_nio::OWNER, "FindFirstFile0", 0),
            (super::super::client_nio::OWNER, "FindFirstFile1", 1),
            (super::super::client_nio::OWNER, "FindNextFile0", 2),
            (super::super::client_nio::OWNER, "FindClose", 3),
            (super::super::client_files::RAF, "getFilePointer", 3),
            (super::super::client_files::RAF, "setLength0", 8),
            (super::super::client_files::INPUT, "readBytes", 2),
            (super::super::client_files::FD, "close0", 7),
            (super::super::client_files::IO_UTIL, "initIDs", 0),
            (super::super::client_files::IO_UTIL, "fdVal", 5),
            (
                super::super::client_files::FILE_DISPATCHER,
                "allocationGranularity0",
                3,
            ),
            (super::super::client_output::OWNER, "write", 0),
            (super::super::client_output::OWNER, "writeBytes", 1),
            (super::super::client_output::OWNER, "open0", 2),
            (
                super::super::client_zip::INFLATER,
                "inflateBufferBuffer",
                10,
            ),
            (super::super::client_zip::CRC, "updateBytes0", 1),
            (super::super::client_zip::ADLER, "updateByteBuffer", 5),
            (super::super::client_perf::OWNER, "createLong", 3),
            (super::super::client_perf::OWNER, "highResFrequency", 6),
            (UNSAFE, "allocateMemory0", 0),
            (UNSAFE, "reallocateMemory0", 1),
            (UNSAFE, "freeMemory0", 2),
            (UNSAFE, "setMemory0", 3),
            (UNSAFE, "copyMemory0", 4),
            (UNSAFE, "copySwapMemory0", 5),
            ("java/util/concurrent/atomic/AtomicLong", "VMSupportsCS8", 0),
        ] {
            assert!(specs.iter().any(|s| s.group == client_phase2::GROUP
                && s.owner == owner
                && s.name == name
                && s.operation == Some(op)));
        }
        let handles: Vec<_> = specs
            .iter()
            .filter(|s| s.group == client_handles::GROUP)
            .map(|s| (s.name.as_str(), s.operation))
            .collect();
        assert_eq!(
            handles,
            [
                ("registerNatives", Some(0)),
                ("resolve", Some(1)),
                ("getMemberVMInfo", Some(2)),
                ("objectFieldOffset", Some(3)),
                ("staticFieldOffset", Some(4)),
                ("staticFieldBase", Some(5)),
                ("init", Some(6)),
            ]
        );
        assert_eq!(
            specs.iter().filter(|s| s.group == "class-lookup").count(),
            3
        );
        assert!(specs.iter().all(|s| s.access & 0x100 != 0));
        assert!(specs.iter().any(|s| s.group == "properties"
            && s.operation == Some(1)
            && s.descriptor == "()[Ljava/lang/String;"));
    }
}
