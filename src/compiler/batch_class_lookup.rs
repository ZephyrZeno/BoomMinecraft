//! Source-bound name lookup. Guest lookup and initialization use MASM.
use super::{
    batch_catalog::Catalog,
    batch_class_bootstrap::Method,
    batch_class_state,
    batch_compile::{AssemblyUnit, Symbols, write_unit},
    batch_frames::native_adapter,
    batch_literals,
    batch_metadata::{self, TypeRecord},
    translation_plan::Artifact,
};
use crate::files;
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    io::{Read, Write},
    path::Path,
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

pub(super) const SPECS: [(&str, &str, &str, u32); 2] = [
    (
        "java/lang/Class",
        "forName0",
        "(Ljava/lang/String;ZLjava/lang/ClassLoader;Ljava/lang/Class;)Ljava/lang/Class;",
        0,
    ),
    (
        "java/lang/ClassLoader",
        "findBootstrapClass",
        "(Ljava/lang/String;)Ljava/lang/Class;",
        1,
    ),
];

// An array can be constructed from a hidden Class mirror without making
// its descriptor a valid Class.forName lookup. Peel every array dimension.
pub(super) fn named_component(name: &[u16]) -> Result<Option<&[u16]>> {
    let dimensions = name.iter().take_while(|&&c| c == u16::from(b'[')).count();
    ensure!(
        (1..=255).contains(&dimensions),
        "Invalid array name in bootstrap lookup"
    );
    let base = &name[dimensions..];
    if let [primitive] = base {
        ensure!(
            b"ZBCSIJFD".iter().any(|&c| u16::from(c) == *primitive),
            "Invalid array component"
        );
        return Ok(None);
    }
    ensure!(
        base.len() > 2 && base[0] == u16::from(b'L') && base.last() == Some(&u16::from(b';')),
        "Invalid reference array name"
    );
    Ok(Some(&base[1..base.len() - 1]))
}

pub(super) const FIND_LOADED: (&str, &str, &str, u32) = (
    super::client_services::CLASS_LOADER,
    "findLoadedClass0",
    super::client_services::LOAD_DESC,
    2,
);

pub(super) fn source_methods(catalog: &Catalog) -> Result<Vec<Method>> {
    declarations(catalog, false)
}

pub(super) fn client_methods(catalog: &Catalog) -> Result<Vec<Method>> {
    declarations(catalog, true)
}

fn declarations(catalog: &Catalog, client: bool) -> Result<Vec<Method>> {
    let mut out = vec![];
    for (owner, name, desc, operation) in SPECS.into_iter().chain(client.then_some(FIND_LOADED)) {
        let access = if operation == 2 { 0x112 } else { 0x10a };
        let class_id = catalog.lookup("bootstrap", owner)?;
        let c = &catalog.nodes[class_id];
        ensure!(
            c.origin.source_id == "jdk:java.base" && c.origin.generated.is_none(),
            "Name lookup requires original java.base owner"
        );
        let found: Vec<_> = c
            .methods
            .iter()
            .enumerate()
            .filter(|(_, m)| m.name == name && m.descriptor == desc)
            .collect();
        ensure!(
            found.len() == 1 && found[0].1.access == access,
            "Name lookup native declaration changed"
        );
        out.push(Method {
            method: c.method_ids[found[0].0],
            class_id,
            class_sha256: c.origin.sha256.clone(),
            name: name.into(),
            descriptor: desc.into(),
            access,
            operation,
            assembly_unit: 0,
        });
    }
    Ok(out)
}
pub(super) fn java_hash(units: &[u16]) -> u32 {
    units
        .iter()
        .fold(0u32, |h, u| h.wrapping_mul(31).wrapping_add(u32::from(*u)))
}

// Bound loader roots have exactly these two JDK receiver classes. Their
// one-argument entry is inherited and its two-argument call stays virtual.
fn load_class(c: &Catalog) -> Result<usize> {
    use super::client_services::{CLASS_LOADER, LOAD_DESC};
    let base = c.lookup("bootstrap", CLASS_LOADER)?;
    let mut method = None;
    for name in [
        "jdk/internal/loader/ClassLoaders$AppClassLoader",
        "jdk/internal/loader/ClassLoaders$PlatformClassLoader",
    ] {
        let mut id = c.lookup("bootstrap", name)?;
        loop {
            let n = &c.nodes[id];
            ensure!(
                n.origin.source_id == "jdk:java.base" && n.origin.generated.is_none(),
                "Unexpected built-in class loader"
            );
            if let Some(i) = n
                .methods
                .iter()
                .position(|m| m.name == "loadClass" && m.descriptor == LOAD_DESC)
            {
                ensure!(
                    id == base && n.methods[i].access == 1,
                    "Different built-in loadClass target"
                );
                method = Some(n.method_ids[i]);
                break;
            }
            id = n
                .superclass
                .ok_or_else(|| anyhow::anyhow!("Missing loader parent"))?;
        }
    }
    method.ok_or_else(|| anyhow::anyhow!("Missing loadClass target"))
}
#[derive(Serialize)]
pub struct Name {
    pub loader: u32,
    pub type_id: usize,
    pub utf16: Vec<u16>,
    pub java_hash: u32,
    pub offset: usize,
    pub flags: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publication: Option<usize>,
}
#[derive(Serialize)]
pub struct Initialization {
    pub class_id: usize,
    pub source_sha256: String,
}
#[derive(Serialize)]
pub struct Summary {
    pub abi: u32,
    pub context_bytes: usize,
    pub pool_bytes: usize,
    pub record_bytes: usize,
    pub initialization_record_bytes: usize,
    pub native_methods: usize,
    pub type_capacity: usize,
    pub names: usize,
    pub name_units: usize,
    pub initializers: usize,
    pub kernel_sha256: BTreeMap<String, String>,
    pub index: Artifact,
    pub units: Vec<AssemblyUnit>,
    pub bootstrap_loader: bool,
    pub custom_loaders: bool,
    pub dynamic_array_types: bool,
    pub throwable_objects_materialized: bool,
    pub original_initialization_executed: bool,
    pub automatic_gc: bool,
    pub game_started: bool,
}
pub(super) fn generate(
    catalog: &Catalog,
    metadata: &batch_metadata::Summary,
    states: &batch_class_state::Summary,
    strings: &batch_literals::Summary,
    output: &Path,
    assemble: bool,
) -> Result<(Summary, BTreeSet<usize>)> {
    build(catalog, metadata, states, strings, output, assemble, false)
}
pub(super) fn generate_client(
    catalog: &Catalog,
    metadata: &batch_metadata::Summary,
    states: &batch_class_state::Summary,
    strings: &batch_literals::Summary,
    output: &Path,
) -> Result<Summary> {
    Ok(build(catalog, metadata, states, strings, output, false, true)?.0)
}
fn build(
    catalog: &Catalog,
    metadata: &batch_metadata::Summary,
    states: &batch_class_state::Summary,
    strings: &batch_literals::Summary,
    output: &Path,
    assemble: bool,
    client: bool,
) -> Result<(Summary, BTreeSet<usize>)> {
    let methods = declarations(catalog, client)?;
    let mut z = ZipArchive::new(fs::File::open(&metadata.index.path)?)?;
    let mut text = String::new();
    z.by_name("types.jsonl")?.read_to_string(&mut text)?;
    let types: BTreeMap<usize, TypeRecord> = text
        .lines()
        .map(|l| {
            let t: TypeRecord = serde_json::from_str(l)?;
            Ok((t.id, t))
        })
        .collect::<Result<_>>()?;
    let mut names = BTreeMap::<(u32, Vec<u16>), (usize, u32)>::new();
    // Generated named bootstrap classes become visible to name lookup only
    // after defineClass0 commits. Their arrays share the component gate.
    let mut gates = BTreeMap::new();
    let mut generated = BTreeMap::new();
    let owner_slot = |loader: &str| {
        if client {
            super::client_services::slot(loader)
        } else {
            (loader == "bootstrap").then_some(0)
        }
    };
    for (id, c) in catalog.nodes.iter().enumerate() {
        let Some(loader) = owner_slot(&c.origin.loader) else {
            continue;
        };
        let bound = client && c.origin.source_id == super::client_species::SOURCE;
        if (c.origin.generated.is_some() && !bound)
            || c.key.name == "module-info"
            || c.access & 0x8000 != 0
        {
            continue;
        }
        if let Some(t) = types.get(&id) {
            ensure!(
                t.defining_loader == c.origin.loader
                    && matches!(t.kind, 1 | 2)
                    && t.name == c.key.name,
                "Different lookup class type"
            );
        }
        let key: (u32, Vec<u16>) = (
            loader,
            c.key.name.replace('/', ".").encode_utf16().collect(),
        );
        if bound {
            ensure!(
                loader == 0
                    && types.contains_key(&id)
                    && c.superclass == Some(super::client_species::parent(catalog, &c.origin)?),
                "Invalid publication owner"
            );
            generated.insert(key.1.clone(), id);
            gates.insert(id, id);
        }
        ensure!(
            names
                .insert(key, (id, u32::from(types.contains_key(&id))))
                .is_none(),
            "Duplicate class name in defining loader"
        );
    }
    for t in types.values().filter(|t| t.kind == 3) {
        let Some(loader) = owner_slot(&t.defining_loader) else {
            continue;
        };
        let descriptor: Vec<u16> = t.name.replace('/', ".").encode_utf16().collect();
        if let Some(base) = named_component(&descriptor)? {
            if !names.contains_key(&(loader, base.to_vec())) {
                continue;
            }
            if loader == 0
                && let Some(&id) = generated.get(base)
            {
                gates.insert(t.id, id);
            }
        } else {
            ensure!(loader == 0, "Invalid primitive array loader");
        }
        ensure!(
            names.insert((loader, descriptor), (t.id, 3)).is_none(),
            "Duplicate array lookup name"
        );
    }
    let mut names: Vec<_> = names
        .into_iter()
        .map(|((loader, utf16), (type_id, flags))| Name {
            type_id,
            publication: gates.get(&type_id).copied(),
            java_hash: java_hash(&utf16),
            utf16,
            flags,
            loader,
            offset: 0,
        })
        .collect();
    names.sort_by(|a, b| {
        a.java_hash
            .cmp(&b.java_hash)
            .then_with(|| a.utf16.cmp(&b.utf16))
            .then_with(|| a.loader.cmp(&b.loader))
    });
    let mut units_count = 0;
    for n in &mut names {
        ensure!(
            !n.utf16.is_empty() && n.utf16.len() <= 65535,
            "Lookup name length invalid"
        );
        n.offset = units_count;
        units_count += n.utf16.len();
    }
    let mut z = ZipArchive::new(fs::File::open(&states.index.path)?)?;
    text.clear();
    z.by_name("classes.jsonl")?.read_to_string(&mut text)?;
    let mut initializers = vec![];
    for line in text.lines() {
        let state: serde_json::Value = serde_json::from_str(line)?;
        let id = state["class_id"].as_u64().unwrap() as usize;
        if types
            .get(&id)
            .is_some_and(|t| matches!(t.kind, 1 | 2) && owner_slot(&t.defining_loader).is_some())
            && state["diagnostic"].is_null()
        {
            initializers.push(Initialization {
                class_id: id,
                source_sha256: catalog.nodes[id].origin.sha256.clone(),
            });
        }
    }
    let capacity = metadata.type_capacity;
    let class = methods[0].class_id;
    let loader = methods[1].class_id;
    let s = &strings.source_layout;
    let abi = if !generated.is_empty() {
        3
    } else if client {
        2
    } else {
        1
    };
    let publication = if abi == 3 {
        "OFFSET boom_species_gates"
    } else {
        "0"
    };
    let callback = if client {
        format!("OFFSET boom_m{}", load_class(catalog)?)
    } else {
        "0".to_owned()
    };
    let mut body = format!(
        ".const\nALIGN 8\nPUBLIC boom_java_class_lookup_pool\nboom_java_class_lookup_pool DWORD 04A43464Eh,{abi},{capacity},{}\n QWORD OFFSET boom_java_class_pool,OFFSET boom_java_string_literal_pool,OFFSET boom_java_class_bootstrap_pool,OFFSET boom_java_class_lookup_rows\n QWORD OFFSET boom_java_class_initialization_map,OFFSET boom_heap_ptr\n DWORD {},{},{},0\n QWORD OFFSET boom_java_class_lookup_names\n DWORD {units_count},32,16,{class},{loader},1\n QWORD {callback},{publication}\nPUBLIC boom_java_class_lookup_rows\nboom_java_class_lookup_rows LABEL BYTE\n",
        names.len(),
        s.value_offset,
        s.coder_offset,
        s.class_id
    );
    for n in &names {
        writeln!(
            body,
            " DWORD {},{},0{:08X}h,{},{},{}\n QWORD {}",
            n.offset,
            n.utf16.len(),
            n.java_hash,
            n.type_id,
            n.flags,
            n.loader,
            n.publication.map_or(0, |id| id + 1)
        )?;
    }
    body.push_str(
        "ALIGN 2\nPUBLIC boom_java_class_lookup_names\nboom_java_class_lookup_names LABEL WORD\n",
    );
    for n in &names {
        for chunk in n.utf16.chunks(16) {
            body.push_str(" WORD ");
            body.push_str(
                &chunk
                    .iter()
                    .map(|u| format!("0{u:04X}h"))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            body.push('\n');
        }
    }
    if abi == 3 {
        // Row+24 is a bounded, one-based owner ID, never a guest pointer.
        body.push_str(".data\nALIGN 4\nboom_species_gates LABEL DWORD\n");
        let mut at = 0;
        for id in generated.values().copied().collect::<BTreeSet<_>>() {
            ensure!(id >= at && id < capacity, "Invalid class definition gate");
            if id > at {
                writeln!(body, " DWORD {} DUP(0)", id - at)?;
            }
            writeln!(
                body,
                "PUBLIC boom_species_gate{id}\nboom_species_gate{id} DWORD 0"
            )?;
            at = id + 1;
        }
        if at < capacity {
            writeln!(body, " DWORD {} DUP(0)", capacity - at)?;
        }
        body.push_str(".const\n");
    }
    for m in &methods {
        body.push_str(&native_adapter(
            m.method,
            m.class_id,
            "boom_java_class_lookup_pool",
            "boom_java_class_lookup",
            m.operation,
            client,
        ));
    }
    let mut init = String::from(
        ".const\nALIGN 8\nPUBLIC boom_java_class_initialization_map\nboom_java_class_initialization_map LABEL QWORD\n",
    );
    let ids: BTreeSet<_> = initializers.iter().map(|r| r.class_id).collect();
    for id in 0..capacity {
        if ids.contains(&id) {
            writeln!(init, " QWORD OFFSET boom_class{id},0")?;
        } else {
            init.push_str(" QWORD 0,0\n");
        }
    }
    let dir = output.join("class-lookup");
    fs::create_dir_all(&dir)?;
    let symbols = Symbols::new()?;
    let units = vec![
        write_unit(&symbols, &dir.join("0000.asm"), 0, &body, assemble)?,
        write_unit(&symbols, &dir.join("0001.asm"), 1, &init, assemble)?,
    ];
    let path = dir.join("index.zip");
    let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
    {
        let mut z = ZipWriter::new(tmp.as_file_mut());
        for (name, rows) in [
            (
                "methods.jsonl",
                methods
                    .iter()
                    .map(serde_json::to_value)
                    .collect::<std::result::Result<Vec<_>, _>>()?,
            ),
            (
                "names.jsonl",
                names
                    .iter()
                    .map(serde_json::to_value)
                    .collect::<std::result::Result<Vec<_>, _>>()?,
            ),
            (
                "initializers.jsonl",
                initializers
                    .iter()
                    .map(serde_json::to_value)
                    .collect::<std::result::Result<Vec<_>, _>>()?,
            ),
        ] {
            z.start_file(
                name,
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated),
            )?;
            for row in rows {
                serde_json::to_writer(&mut z, &row)?;
                z.write_all(b"\n")?;
            }
        }
        z.finish()?;
    }
    tmp.persist(&path).map_err(|e| e.error)?;
    let kernel_sha256 = [
        "java_class_lookup.asm",
        "java_classes.asm",
        "java_class_bootstrap.asm",
        "classes32.asm",
        "objects.asm",
        "heap.asm",
        "frames.asm",
    ]
    .into_iter()
    .map(|n| {
        let p = format!("native/runtime/{n}");
        Ok((p.clone(), files::digest(Path::new(&p))?.sha256))
    })
    .collect::<Result<_>>()?;
    Ok((
        Summary {
            abi,
            context_bytes: 32,
            pool_bytes: 128,
            record_bytes: 32,
            initialization_record_bytes: 16,
            native_methods: methods.len(),
            type_capacity: capacity,
            names: names.len(),
            name_units: units_count,
            initializers: initializers.len(),
            kernel_sha256,
            index: Artifact {
                path: path.display().to_string(),
                digest: files::digest(&path)?,
            },
            units,
            bootstrap_loader: true,
            custom_loaders: false,
            dynamic_array_types: false,
            throwable_objects_materialized: false,
            original_initialization_executed: false,
            automatic_gc: false,
            game_started: false,
        },
        methods.iter().map(|m| m.method).collect(),
    ))
}
