//! Services reached while System.initPhase2 creates the boot layer. The JDK
//! constructs the unnamed Module. MASM publishes that same reference in the
//! existing class-mirror root table.
use super::{
    batch_catalog::Catalog,
    batch_class_bootstrap::Method,
    batch_classes::{self, Module},
    batch_compile::{Symbols, write_unit},
    batch_frames, client_bootstrap, client_files as files, client_graph,
    client_heap_management as beans, client_jimage as image, client_jna as jna,
    client_loader as loader, client_management as management, client_memory as memory,
    client_metadata::{AssemblyPass, Group},
    client_modules as modules, client_nio as nio, client_os_management as os,
    client_output as output, client_perf as perf,
    client_process::{CALLBACKS, Field, java},
    client_winpaths as paths, client_zip as zip,
    original_replay::ReplaySession,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
};

pub(super) const GROUP: &str = "module-bootstrap";
const WINDOWS: &str = "java/io/WinNTFileSystem";
const FILE: &str = "java/io/File";
const BOOT: &str = "jdk/internal/loader/BootLoader";
pub(super) const MODULE: &str = "java/lang/Module";
pub(super) const SUPPORT: [&str; 16] = [
    perf::OOM,
    files::NOT_FOUND,
    files::NULL,
    files::BOUNDS,
    image::DIRECT,
    image::IMPL,
    image::LINK_ERROR,
    FILE,
    modules::LOADERS,
    modules::ERRORS[0],
    modules::ERRORS[1],
    modules::ERRORS[2],
    modules::ERRORS[3],
    loader::DIRECTIVES,
    loader::FINAL,
    paths::ERROR,
];
const FILE_POOL: &str = "boom_provider_winnt_file_pool";
const FILE_INIT: &str = "boom_provider_winnt_file_service";
const PUBLISH: &str = "boom_boot_unnamed_normal";
const ATOMIC_LONG: &str = "java/util/concurrent/atomic/AtomicLong";
const LONG_CAS: (&str, &str) = (
    "boom_provider_atomic_long_cas_pool",
    "boom_provider_atomic_long_cas_service",
);
const SPECS: [(&str, &str, &str, u16, u32); 42] = [
    (WINDOWS, "initIDs", "()V", 0x10a, 0),
    (ATOMIC_LONG, "VMSupportsCS8", "()Z", 0x10a, 0),
    (
        BOOT,
        "setBootLoaderUnnamedModule0",
        "(Ljava/lang/Module;)V",
        0x10a,
        0,
    ),
    (loader::LOADER, "registerNatives", "()V", 0x10a, 0),
    (
        loader::LOADER,
        "retrieveDirectives",
        "()Ljava/lang/AssertionStatusDirectives;",
        0x10a,
        1,
    ),
    (loader::REFERENCE, "get0", "()Ljava/lang/Object;", 0x102, 0),
    (
        loader::REFERENCE,
        "refersTo0",
        "(Ljava/lang/Object;)Z",
        0x102,
        1,
    ),
    (loader::REFERENCE, "clear0", "()V", 0x102, 2),
    (
        loader::PHANTOM,
        "refersTo0",
        "(Ljava/lang/Object;)Z",
        0x102,
        3,
    ),
    (
        WINDOWS,
        "canonicalize0",
        "(Ljava/lang/String;)Ljava/lang/String;",
        0x102,
        0,
    ),
    (
        WINDOWS,
        "getDriveDirectory",
        "(I)Ljava/lang/String;",
        0x102,
        1,
    ),
    (
        WINDOWS,
        "getBooleanAttributes0",
        "(Ljava/io/File;)I",
        0x102,
        0,
    ),
    (
        WINDOWS,
        "getLastModifiedTime0",
        "(Ljava/io/File;)J",
        0x102,
        1,
    ),
    (WINDOWS, "getLength0", "(Ljava/io/File;)J", 0x102, 2),
    (WINDOWS, "listRoots0", "()I", 0x10a, 3),
    (WINDOWS, "getSpace0", "(Ljava/io/File;I)J", 0x102, 4),
    (WINDOWS, "getNameMax0", "(Ljava/lang/String;)I", 0x102, 5),
    (WINDOWS, "checkAccess0", "(Ljava/io/File;I)Z", 0x102, 6),
    (
        paths::THROWABLE,
        "fillInStackTrace",
        "(I)Ljava/lang/Throwable;",
        0x102,
        0,
    ),
    (
        MODULE,
        "defineModule0",
        "(Ljava/lang/Module;ZLjava/lang/String;Ljava/lang/String;[Ljava/lang/Object;)V",
        0x10a,
        0,
    ),
    (
        MODULE,
        "addReads0",
        "(Ljava/lang/Module;Ljava/lang/Module;)V",
        0x10a,
        1,
    ),
    (
        MODULE,
        "addExports0",
        "(Ljava/lang/Module;Ljava/lang/String;Ljava/lang/Module;)V",
        0x10a,
        2,
    ),
    (
        MODULE,
        "addExportsToAll0",
        "(Ljava/lang/Module;Ljava/lang/String;)V",
        0x10a,
        3,
    ),
    (
        MODULE,
        "addExportsToAllUnnamed0",
        "(Ljava/lang/Module;Ljava/lang/String;)V",
        0x10a,
        4,
    ),
    (
        image::BUFFER,
        "getNativeMap",
        "(Ljava/lang/String;)Ljava/nio/ByteBuffer;",
        0x108,
        0,
    ),
    (
        "java/lang/System",
        "mapLibraryName",
        "(Ljava/lang/String;)Ljava/lang/String;",
        0x109,
        0,
    ),
    (
        image::LIBRARIES,
        "findBuiltinLib",
        "(Ljava/lang/String;)Ljava/lang/String;",
        0x10a,
        0,
    ),
    (
        image::LIBRARIES,
        "load",
        "(Ljdk/internal/loader/NativeLibraries$NativeLibraryImpl;Ljava/lang/String;ZZ)Z",
        0x10a,
        1,
    ),
    (
        image::LIBRARIES,
        "unload",
        "(Ljava/lang/String;ZJ)V",
        0x10a,
        2,
    ),
    (
        "jdk/internal/misc/Unsafe",
        "allocateMemory0",
        "(J)J",
        0x102,
        0,
    ),
    (
        "jdk/internal/misc/Unsafe",
        "reallocateMemory0",
        "(JJ)J",
        0x102,
        1,
    ),
    ("jdk/internal/misc/Unsafe", "freeMemory0", "(J)V", 0x102, 2),
    (
        "jdk/internal/misc/Unsafe",
        "setMemory0",
        "(Ljava/lang/Object;JJB)V",
        0x102,
        3,
    ),
    (
        "jdk/internal/misc/Unsafe",
        "copyMemory0",
        "(Ljava/lang/Object;JLjava/lang/Object;JJ)V",
        0x102,
        4,
    ),
    (
        "jdk/internal/misc/Unsafe",
        "copySwapMemory0",
        "(Ljava/lang/Object;JLjava/lang/Object;JJJ)V",
        0x102,
        5,
    ),
    (nio::OWNER, "initIDs", "()V", 0x10a, 0),
    (nio::OWNER, "GetFileAttributesEx0", "(JJ)V", 0x10a, 0),
    (nio::OWNER, "CreateDirectory0", "(JJ)V", 0x10a, 0),
    (
        nio::OWNER,
        "FindFirstFile0",
        "(JLsun/nio/fs/WindowsNativeDispatcher$FirstFile;)V",
        0x10a,
        0,
    ),
    (nio::OWNER, "FindFirstFile1", "(JJ)J", 0x10a, 1),
    (
        nio::OWNER,
        "FindNextFile0",
        "(JJ)Ljava/lang/String;",
        0x10a,
        2,
    ),
    (nio::OWNER, "FindClose", "(J)V", 0x108, 3),
];
const PATH: Field = Field {
    owner: FILE,
    name: "path",
    desc: "Ljava/lang/String;",
    access: 0x12,
};
const UNNAMED: Field = Field {
    owner: BOOT,
    name: "UNNAMED_MODULE",
    desc: "Ljava/lang/Module;",
    access: 0x1a,
};

pub(super) fn specs() -> impl Iterator<Item = (&'static str, &'static str, &'static str, u16, u32)>
{
    SPECS
        .into_iter()
        .chain(paths::FILE_OPS.map(|(name, desc, op, _)| (WINDOWS, name, desc, 0x102, op)))
        .chain(files::SPECS)
        .chain(output::SPECS)
        .chain(perf::SPECS)
        .chain(zip::SPECS)
        .chain(management::SPECS)
        .chain(os::SPECS)
        .chain(beans::SPECS)
        .chain(jna::SPECS)
}

pub(super) fn maps(s: &ReplaySession<'_>) -> Result<[usize; 6]> {
    Ok([
        PATH.map_id(s)?,
        files::DESCRIPTOR.map_id(s)?,
        zip::CONSUMED[0].map_id(s)?,
        zip::CONSUMED[1].map_id(s)?,
        loader::REFERENT.map_id(s)?,
        modules::UNNAMED.map_id(s)?,
    ])
}

pub(super) fn declarations(c: &Catalog) -> Result<Vec<Method>> {
    specs()
        .map(|spec| {
            let flags = match spec.0 {
                WINDOWS => 0x30,
                jna::OWNER => 0x31,
                files::RAF
                | files::INPUT
                | output::OWNER
                | zip::INFLATER
                | zip::CRC
                | zip::ADLER => 0x21,
                files::FD | files::IO_UTIL | perf::OWNER => 0x31,
                files::FILE_DISPATCHER => 0x20,
                image::BUFFER | nio::OWNER | management::OWNER | os::OWNER | beans::OWNER => 0x20,
                MODULE | image::LIBRARIES | "jdk/internal/misc/Unsafe" | "java/lang/System" => 0x31,
                BOOT | loader::PHANTOM | paths::THROWABLE | ATOMIC_LONG => 0x21,
                loader::LOADER | loader::REFERENCE => 0x421,
                _ => anyhow::bail!("Unknown phase 2 native"),
            };
            client_bootstrap::native_declaration(c, flags, spec)
        })
        .collect()
}

fn module_slot(modules: &[Module], slot: usize) -> Result<()> {
    ensure!(
        modules.iter().enumerate().all(|(i, m)| i == m.id)
            && modules
                .iter()
                .filter(|m| m.loader == 0 && m.name.is_none())
                .map(|m| m.id)
                .eq([slot]),
        "Ambiguous bootstrap unnamed module"
    );
    Ok(())
}

fn body(session: &ReplaySession<'_>, mirrors: &batch_classes::Summary) -> Result<String> {
    let c = session.catalog();
    let (file, index) = PATH.member(c)?;
    let offset = PATH.offset(session)?;
    let (boot, cell) = UNNAMED.member(c)?;
    let module = java(c, MODULE)?;
    let shape = &mirrors.source_shape;
    let slot = mirrors.bootstrap_unnamed_module_slot;
    let capacity = batch_classes::CLIENT_MODULE_CAPACITY;
    module_slot(&mirrors.modules, slot)?;
    ensure!(
        c.nodes[file].access == 0x21
            && c.nodes[module].access == 0x31
            && mirrors.abi == 1
            && shape.module_type == module
            && mirrors
                .loader_keys
                .first()
                .is_some_and(|v| v == "bootstrap")
            && mirrors.modules.len() < capacity
            && mirrors.root_cells == mirrors.type_capacity + mirrors.loader_keys.len() + capacity,
        "Changed File or module root layout"
    );
    let mut text = format!(
        "EXTERN GetModuleHandleExW:PROC\nEXTERN GetProcAddress:PROC\nEXTERN __imp_CreateFileW:QWORD\n\
        .const\nALIGN 8\nrpr_file_path_field QWORD OFFSET boom_layout{file}\n DWORD {offset},{index},{file},8\n\
        rpr_final_path_name BYTE \"GetFinalPathNameByHandleW\",0\n.data\nALIGN 8\n\
        PUBLIC {FILE_POOL}\n{FILE_POOL} DWORD 053464E57h,1,0,0\n QWORD OFFSET boom_class{file},OFFSET rpr_file_path_field,0,0,0,0\n"
    );
    text.push_str(include_str!(
        "../../native/providers/winnt_filesystem.asm.inc"
    ));
    writeln!(text, "\nBUN_SLOT EQU {slot}\nBUN_MODULES EQU {capacity}")?;
    for (key, name, desc, access) in [
        ("LAYER", "layer", "Ljava/lang/ModuleLayer;", 0x12),
        ("NAME", "name", "Ljava/lang/String;", 0x12),
        ("LOADER", "loader", "Ljava/lang/ClassLoader;", 0x12),
        (
            "DESCRIPTOR",
            "descriptor",
            "Ljava/lang/module/ModuleDescriptor;",
            0x12,
        ),
        ("ENABLE", "enableNativeAccess", "Z", 2),
    ] {
        let at = Field {
            owner: MODULE,
            name,
            desc,
            access,
        }
        .offset(session)?;
        if key == "LOADER" {
            ensure!(
                at == shape.module_loader_offset,
                "Mismatched module loader field"
            );
        }
        writeln!(text, "BUN_{key} EQU {at}")?;
    }
    // Expand symbol operands before write_unit collects the COFF imports.
    for line in include_str!("../../native/providers/boot_unnamed_normal.asm.inc").lines() {
        if !line.starts_with("EXTERN boom_") {
            let line = line
                .replace("BUN_OWNER", &format!("boom_class{boot}"))
                .replace("BUN_STATIC", &format!("boom_s{boot}_{cell}"))
                .replace("BUN_LAYOUT", &format!("boom_layout{module}"));
            writeln!(text, "{line}")?;
        }
    }
    Ok(text)
}

pub(super) fn build(
    session: &ReplaySession<'_>,
    assembly: &mut AssemblyPass<'_>,
    mirrors: &batch_classes::Summary,
    snapshot: &crate::boot_modules::Snapshot,
    methods: &[Method],
    callbacks: &[usize; CALLBACKS.len()],
    java_runtime: &crate::tools::JavaIdentity,
    unsafe_fields: &super::batch_unsafe_fields::Summary,
) -> Result<Group> {
    let root = assembly.root;
    let mut body = body(session, mirrors)?;
    body.push_str(&loader::emit(session, methods)?);
    let windows = java(session.catalog(), WINDOWS)?;
    body.push_str(&paths::emit(session, windows, PATH, callbacks)?);
    body.push_str(&modules::emit(session, mirrors, snapshot, callbacks)?);
    let map = methods
        .iter()
        .find(|m| m.name == "getNativeMap")
        .context("Missing module buffer native")?;
    writeln!(body, "CLIENT_JIMAGE_MAP_ID EQU {}", map.method)?;
    body.push_str(&image::emit(session, java_runtime, callbacks)?);
    let jna_owner = jna::class(session.catalog(), jna::OWNER)?;
    body.push_str(&super::client_jna_tables::emit(session, callbacks[17])?);
    body.push_str(&memory::emit()?);
    body.push_str(&nio::emit(session, unsafe_fields, callbacks[27])?);
    body.push_str(&files::emit(session, unsafe_fields, callbacks)?);
    body.push_str(&perf::emit(session, methods, callbacks)?);
    body.push_str(&zip::emit(session, unsafe_fields, callbacks)?);
    let vm = session.catalog().lookup("bootstrap", management::OWNER)?;
    body.push_str(&management::emit(session, vm)?);
    let system = session.catalog().lookup("bootstrap", os::OWNER)?;
    body.push_str(&os::emit(session, system)?);
    let heap = session.catalog().lookup("bootstrap", beans::OWNER)?;
    body.push_str(&beans::emit(session, &callbacks[beans::CALLBACKS])?);
    let inflater = java(session.catalog(), zip::INFLATER)?;
    let crc = java(session.catalog(), zip::CRC)?;
    let adler = java(session.catalog(), zip::ADLER)?;
    let counters = java(session.catalog(), perf::OWNER)?;
    let dispatcher = java(session.catalog(), nio::OWNER)?;
    let raf = java(session.catalog(), files::RAF)?;
    let input = java(session.catalog(), files::INPUT)?;
    let output = java(session.catalog(), output::OWNER)?;
    let fd = java(session.catalog(), files::FD)?;
    let io_util = java(session.catalog(), files::IO_UTIL)?;
    let file_dispatcher = java(session.catalog(), files::FILE_DISPATCHER)?;
    // DirectByteBuffer initializes Bits, whose counters use AtomicLong.
    // Let AtomicLong.<clinit> publish the result of the actual CPU check.
    writeln!(
        body,
        ".const\nALIGN 8\nPUBLIC {0}\n{0} DWORD 041434153h,1,0,0",
        LONG_CAS.0
    )?;
    for line in include_str!("../../native/providers/atomic_long_cas.asm.inc").lines() {
        if !line.starts_with("PUBLIC ") {
            writeln!(body, "{line}")?;
        }
    }
    let mut records = Vec::new();
    for m in methods {
        let (pool, service) = match m.name.as_str() {
            _ if m.class_id == jna_owner => jna::service(&m.name, &m.descriptor, m.operation)?,
            "initIDs" if m.class_id == inflater => zip::IDS,
            _ if m.class_id == inflater => zip::SERVICE,
            _ if m.class_id == crc || m.class_id == adler => zip::CHECKSUM,
            _ if m.class_id == counters => perf::SERVICE,
            _ if m.class_id == vm => management::SERVICE,
            _ if m.class_id == system => os::SERVICE,
            _ if m.class_id == heap => beans::SERVICE,
            "initIDs" if m.class_id == raf => files::IDS,
            _ if m.class_id == raf => files::RANDOM,
            _ if m.class_id == input || m.class_id == fd => files::READER,
            _ if m.class_id == io_util || m.class_id == file_dispatcher => files::CHANNELS,
            _ if m.class_id == output => output::SERVICE,
            "initIDs" if m.class_id == dispatcher => nio::IDS,
            "GetFileAttributesEx0" if m.class_id == dispatcher => nio::QUERY,
            "CreateDirectory0" if m.class_id == dispatcher => nio::CREATE,
            "FindFirstFile0" | "FindFirstFile1" | "FindNextFile0" | "FindClose"
                if m.class_id == dispatcher =>
            {
                nio::DIRECTORY
            }
            "initIDs" => (FILE_POOL, FILE_INIT),
            "setBootLoaderUnnamedModule0" => ("boom_java_class_pool", PUBLISH),
            "registerNatives" | "retrieveDirectives" => loader::ASSERTIONS,
            "get0" | "refersTo0" | "clear0" => loader::REFERENTS,
            "canonicalize0" | "getDriveDirectory" => paths::CANONICAL,
            "getBooleanAttributes0"
            | "getLastModifiedTime0"
            | "getLength0"
            | "listRoots0"
            | "getSpace0"
            | "getNameMax0"
            | "checkAccess0" => paths::QUERIES,
            _ if m.class_id == windows => paths::file_service(&m.name, &m.descriptor, m.operation)?,
            "fillInStackTrace" => paths::TRACE,
            "VMSupportsCS8" => LONG_CAS,
            "getNativeMap" => image::MAP,
            "findBuiltinLib" => image::LIBRARY,
            "load" | "unload" => (image::LIBRARY.0, jna::ROUTER),
            "mapLibraryName" => image::NAME,
            "allocateMemory0" | "reallocateMemory0" | "freeMemory0" | "setMemory0"
            | "copyMemory0" | "copySwapMemory0" => memory::NATIVE,
            _ if m.class_id == mirrors.source_shape.module_type => modules::DEFINITIONS,
            _ => anyhow::bail!("Unexpected module bootstrap method"),
        };
        body.push_str(&batch_frames::client_native_adapter(
            m.method,
            m.class_id,
            pool,
            service,
            m.operation,
        ));
        serde_json::to_writer(&mut records, m)?;
        records.push(b'\n');
    }
    let dir = root.join(GROUP);
    fs::create_dir(&dir)?;
    let unit = write_unit(&Symbols::new()?, &dir.join("0000.asm"), 0, &body, false)?;
    let index = client_graph::archive_file(&dir.join("index.zip"), "methods.jsonl", &records)?;
    assembly.assemble(&dir, index, vec![unit])
}

pub(super) fn verify(
    link: &client_graph::LinkInputs,
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    owners: &BTreeMap<String, usize>,
    headers: &BTreeMap<&str, super::batch_catalog::Header>,
    ids: &[usize; CALLBACKS.len()],
    string_array: usize,
) -> Result<()> {
    let file = owners[FILE];
    let module = owners[MODULE];
    let boot = owners[BOOT];
    let boot_field = headers[BOOT]
        .fields
        .iter()
        .position(|f| {
            f.name == UNNAMED.name && f.descriptor == UNNAMED.desc && f.access == UNNAMED.access
        })
        .context("Missing BootLoader module root")?;
    for (pool, service) in [
        LONG_CAS,
        nio::IDS,
        nio::QUERY,
        nio::CREATE,
        nio::DIRECTORY,
        files::IDS,
        files::RANDOM,
        files::READER,
        files::CHANNELS,
        output::SERVICE,
        perf::SERVICE,
        zip::IDS,
        zip::SERVICE,
        zip::CHECKSUM,
        loader::ASSERTIONS,
        loader::REFERENTS,
        paths::TRACE,
        modules::DEFINITIONS,
        paths::CANONICAL,
        paths::QUERIES,
    ]
    .into_iter()
    .chain(paths::FILE_OPS.map(|(_, _, _, service)| (paths::QUERIES.0, service)))
    {
        ensure!(
            defs.contains(pool) && defs.contains(service),
            "Missing module bootstrap service {service}"
        );
    }
    modules::verify(link, defs, refs, owners, headers, ids)?;
    image::verify(defs, refs, owners, ids)?;
    jna::verify(link, defs, refs, headers)?;
    management::verify(defs, refs, &headers[management::OWNER])?;
    os::verify(defs, refs, &headers[os::OWNER])?;
    beans::verify(link, defs, refs, headers, &ids[beans::CALLBACKS])?;
    memory::verify(defs, refs)?;
    nio::verify(defs, refs, owners, ids[27])?;
    files::verify(defs, refs, owners, ids)?;
    output::verify(link, defs, refs, &headers[files::FD], ids)?;
    perf::verify(defs, refs, owners, ids)?;
    zip::verify(defs, refs, owners, ids)?;
    for api in paths::IMPORTS {
        ensure!(refs.contains(*api), "Missing Windows metadata API {api}");
    }
    for name in refs {
        if [
            "boom_field_map",
            "boom_s",
            "boom_t",
            "boom_layout",
            "boom_class",
            "boom_m",
        ]
        .iter()
        .any(|p| {
            name.strip_prefix(*p)
                .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
        }) {
            ensure!(
                link.defines(name),
                "Unresolved module bootstrap import {name}"
            );
        }
    }
    for s in [FILE_POOL, FILE_INIT, PUBLISH] {
        ensure!(defs.contains(s), "Missing module bootstrap export {s}");
    }
    for name in [
        format!("boom_layout{module}"),
        format!("boom_layout{file}"),
        format!("boom_t{string_array}"),
        format!("boom_class{file}"),
        format!("boom_class{}", owners[WINDOWS]),
        format!("boom_class{boot}"),
        format!("boom_class{}", owners[loader::DIRECTIVES]),
        format!("boom_layout{}", owners[loader::DIRECTIVES]),
        format!("boom_t{}", owners[loader::FINAL]),
        format!("boom_t{}", owners[loader::PHANTOM]),
        format!("boom_t{}", owners[paths::THROWABLE]),
        format!("boom_m{}", ids[16]),
        format!("boom_m{}", ids[17]),
        format!("boom_m{}", ids[18]),
        "boom_runtime_type_map".into(),
        "boom_java_class_bootstrap_pool".into(),
        format!("boom_s{boot}_{boot_field}"),
        "boom_trace_pool".into(),
        "boom_java_check_deep_stack".into(),
        "boom_java_class_pool".into(),
    ] {
        ensure!(
            refs.contains(&name) && link.defines(&name),
            "Missing module bootstrap dependency {name}"
        );
    }
    for name in [
        "GetModuleHandleExW",
        "GetProcAddress",
        "__imp_CreateFileW",
        "GetCurrentThreadId",
        "boom_class_ensure32",
        "boom_heap_contains",
        "boom_object_check",
        "boom_java_class_bind_module",
        "boom_trace_enter",
        "boom_trace_leave",
    ] {
        ensure!(
            refs.contains(name),
            "Missing module bootstrap import {name}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bootstrap_module_must_be_the_unique_unnamed_root_of_loader_zero() {
        let mut modules = [
            Module {
                id: 0,
                name: Some("java.base".into()),
                loader: 0,
            },
            Module {
                id: 1,
                name: None,
                loader: 1,
            },
            Module {
                id: 2,
                name: None,
                loader: 0,
            },
        ];
        assert!(module_slot(&modules, 2).is_ok());
        assert!(module_slot(&modules, 0).is_err());
        assert!(module_slot(&modules, 1).is_err());
        modules[1].loader = 0;
        assert!(module_slot(&modules, 2).is_err());
        modules[1].loader = 1;
        modules[2].id = 5;
        assert!(module_slot(&modules, 5).is_err());
    }
}
