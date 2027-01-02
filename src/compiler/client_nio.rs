//! Compile the pinned java.base Windows NIO natives. Some of the result
//! fields are only referenced by initIDs, outside the bytecode graph.
use super::{
    batch_metadata, batch_unsafe_fields as fields,
    client_files::context_kernel,
    client_jimage::{append, section},
    client_process::{Field, java},
    client_winpaths::THROWABLE,
    hierarchy,
    original_replay::ReplaySession,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

pub(super) const OWNER: &str = "sun/nio/fs/WindowsNativeDispatcher";
pub(super) const ERROR: &str = "sun/nio/fs/WindowsException";
pub(super) const IDS: (&str, &str) = (
    "boom_windows_nio_dispatcher_pool",
    "boom_windows_nio_dispatcher_init_ids",
);
pub(super) const QUERY: (&str, &str) = (
    "boom_provider_windows_nio_file_attributes_pool",
    "boom_provider_windows_nio_file_attributes_service",
);
// Both operations use the same leased native buffers and exception roots.
pub(super) const CREATE: (&str, &str) = (QUERY.0, "boom_windows_nio_create_directory");
pub(super) const DIRECTORY: (&str, &str) = (
    "boom_windows_directory_pool",
    "boom_windows_directory_service",
);
const FIRST: &str = "sun/nio/fs/WindowsNativeDispatcher$FirstFile";
const STRING: &str = "Ljava/lang/String;";
// WindowsNativeDispatcher.initIDs registration order in the locked JDK.
// The actual field IDs, offsets and type IDs must come from this compilation.
const GROUPS: [(&str, &[(&str, &str)]); 7] = [
    (
        FIRST,
        &[("handle", "J"), ("name", STRING), ("attributes", "I")],
    ),
    (
        "sun/nio/fs/WindowsNativeDispatcher$FirstStream",
        &[("handle", "J"), ("name", STRING)],
    ),
    (
        "sun/nio/fs/WindowsNativeDispatcher$VolumeInformation",
        &[
            ("fileSystemName", STRING),
            ("volumeName", STRING),
            ("volumeSerialNumber", "I"),
            ("flags", "I"),
        ],
    ),
    (
        "sun/nio/fs/WindowsNativeDispatcher$DiskFreeSpace",
        &[
            ("freeBytesAvailable", "J"),
            ("totalNumberOfBytes", "J"),
            ("totalNumberOfFreeBytes", "J"),
            ("bytesPerSector", "J"),
        ],
    ),
    (
        "sun/nio/fs/WindowsNativeDispatcher$Account",
        &[("domain", STRING), ("name", STRING), ("use", "I")],
    ),
    (
        "sun/nio/fs/WindowsNativeDispatcher$AclInformation",
        &[("aceCount", "I")],
    ),
    (
        "sun/nio/fs/WindowsNativeDispatcher$CompletionStatus",
        &[
            ("error", "I"),
            ("bytesTransferred", "I"),
            ("completionKey", "J"),
        ],
    ),
];
pub(super) fn support() -> impl Iterator<Item = &'static str> {
    GROUPS.into_iter().map(|(owner, _)| owner).chain([ERROR])
}
fn members(
    owner: &'static str,
    specs: &'static [(&'static str, &'static str)],
) -> impl Iterator<Item = Field> {
    specs.iter().map(move |&(name, desc)| Field {
        owner,
        name,
        desc,
        access: 2,
    })
}
pub(super) fn maps(s: &ReplaySession<'_>) -> Result<Vec<usize>> {
    GROUPS
        .into_iter()
        .flat_map(|(owner, specs)| members(owner, specs))
        .map(|f| f.map_id(s))
        .collect()
}

const ID_KERNEL: &str = include_str!("../../native/providers/windows_nio_dispatcher_ids.asm.inc");
const SPAN_KERNEL: &str =
    include_str!("../../native/providers/native_memory_borrowed_span.asm.inc");
const QUERY_KERNEL: &str =
    include_str!("../../native/providers/windows_nio_file_attributes.asm.inc");
const CREATE_KERNEL: &str =
    include_str!("../../native/providers/windows_nio_create_directory.asm.inc");
const ERROR_KERNEL: &str = include_str!("../../native/providers/windows_nio_throw_error.asm.inc");

const DIRECTORY_OWNER: &str =
    include_str!("../../native/providers/windows_directory_owner.asm.inc");
const DIRECTORY_KERNEL: &str = include_str!("../../native/providers/windows_directory.asm.inc");

// The original initIDs kernel checked only the last word. In a client
// Context32 that word points at the initialization pool, even on success.
// Preserve both the error code and the actual pending Throwable checks.
fn dispatcher_kernel(src: &str) -> Result<String> {
    const GUARD: &str =
        " cmp DWORD PTR [rbx],0\n jne wni_done\n cmp QWORD PTR [rbx+24],0\n jne wni_done\n";
    let src = src.replace("\r\n", "\n");
    ensure!(
        src.matches(GUARD).count() == 3 && src.matches("[rbx+24]").count() == 3,
        "Changed Windows dispatcher context guards"
    );
    Ok(src.replace(GUARD, &GUARD.replace("[rbx+24]", "[rbx+16]")))
}

// Only the persistent handle owner and its drain belong in the client.
// The provider's standalone file report is specific to the development host.
fn directory(first: usize, error: usize, ctor: usize, throwable: usize) -> Result<String> {
    let mut out = String::from(include_str!(
        "../../native/kernels/client_find_data_abi.asm.inc"
    ));
    out.push('\n');
    append(
        &mut out,
        section(
            DIRECTORY_OWNER,
            ".data",
            "boom_windows_directory_counters QWORD 8 DUP(0)",
        )?,
    );
    append(
        &mut out,
        section(
            DIRECTORY_OWNER,
            ".code",
            "boom_windows_directory_drain ENDP",
        )?,
    );
    let service = DIRECTORY_KERNEL
        .replace("WDR_FIRST_LAYOUT", &format!("boom_layout{first}"))
        .replace("WDR_EXCEPTION_CLASS", &format!("boom_class{error}"))
        .replace("WDR_EXCEPTION_LAYOUT", &format!("boom_layout{error}"))
        .replace("WDR_EXCEPTION_CTOR", &format!("boom_m{ctor}"))
        .replace("WDR_THROWABLE_TYPE", &format!("boom_t{throwable}"));
    append(&mut out, &service);
    Ok(out)
}

pub(super) fn emit(s: &ReplaySession<'_>, uf: &fields::Summary, ctor: usize) -> Result<String> {
    ensure!(
        uf.abi == fields::CLIENT_FIELD_ABI && uf.record_bytes == 64 && uf.page_fields == 1024,
        "Unsupported Windows dispatcher field metadata"
    );
    let c = s.catalog();
    let error = java(c, ERROR)?;
    let throwable = java(c, THROWABLE)?;
    ensure!(
        c.nodes[error].access == 0x20,
        "Unexpected WindowsException flags"
    );
    let (mut groups, mut records, mut rows) = (String::new(), String::new(), String::new());
    let mut first_fields = String::new();
    let mut first = 0;
    for (owner, specs) in GROUPS {
        let id = java(c, owner)?;
        let obj = s.layouts()[id]
            .candidate
            .as_ref()
            .context("Missing dispatcher layout")?;
        let count = specs.len();
        ensure!(
            c.nodes[id].access == 0x20
                && c.nodes[id].fields.len() == count
                && obj.fields.len() == count,
            "Unexpected dispatcher result class {owner}"
        );
        writeln!(
            groups,
            " QWORD OFFSET boom_class{id},OFFSET boom_layout{id}\n DWORD {first},{count}\n QWORD {}\n DWORD {},{count}",
            obj.payload_bytes, obj.reference_prefix
        )?;
        for (index, f) in members(owner, specs).enumerate() {
            ensure!(
                f.member(c)? == (id, index),
                "Reordered dispatcher field {owner}.{}",
                f.name
            );
            let i = first + index;
            let map = f.map_id(s)?;
            let offset = f.offset(s)?;
            if owner == FIRST {
                writeln!(
                    first_fields,
                    "WDR_FIRST_{} EQU {offset}",
                    f.name.to_ascii_uppercase()
                )?;
            }
            let kind = fields::field_kind(f.desc)?;
            let bytes = hierarchy::storage_bytes(f.desc)?;
            let reference = u32::from(f.desc == STRING);
            let ty = batch_metadata::descriptor_id(c, s.universe(), "bootstrap", f.desc)?;
            let page = map / uf.page_fields;
            ensure!(
                map < uf.declared_fields && ty < uf.type_capacity && page < uf.pages,
                "Invalid dispatcher field reference"
            );
            let units: Vec<_> = f.name.encode_utf16().collect();
            writeln!(
                records,
                " DWORD {id},{index},{map},{kind},{bytes},{reference},{offset},{}",
                units.len()
            )?;
            writeln!(
                records,
                " QWORD OFFSET boom_field_map{map},OFFSET boom_batch_field_record{map},OFFSET wnid_name{i},OFFSET wnid_rows{i}"
            )?;
            // Each pinned result class is the sole receiver for its fields.
            // Validate every row before publishing the address procedures.
            writeln!(
                records,
                " DWORD 1,{}\n QWORD OFFSET boom_java_unsafe_field_page{page}",
                ty + 1
            )?;
            write!(rows, "ALIGN 2\nwnid_name{i} WORD ")?;
            for unit in units {
                write!(rows, "{unit},")?;
            }
            writeln!(rows, "0\nALIGN 8\nwnid_rows{i} DWORD {id},{offset}")?;
        }
        first += count;
    }
    let mut body = String::new();
    for (key, value) in [
        ("CLASS_COUNT", GROUPS.len()),
        ("FIELD_COUNT", first),
        ("POOL_BYTES", 64 + first * 8),
        ("UFMP_ABI", uf.abi as usize),
        ("UFMP_TYPES", uf.type_capacity),
        ("UFMP_FIELDS", uf.declared_fields),
        ("UFMP_PAGES", uf.pages),
        ("UFMP_NAME_UNITS", uf.name_units),
    ] {
        writeln!(body, "WNID_{key} EQU {value}")?;
    }
    writeln!(
        body,
        ".const\nALIGN 8\nwnid_groups LABEL BYTE\n{groups}ALIGN 8\nwnid_fields LABEL BYTE\n{records}{rows}"
    )?;
    writeln!(
        body,
        ".data\nALIGN 8\nPUBLIC {0}\n{0} DWORD 044494E57h,1,WNID_POOL_BYTES,0
 DWORD WNID_CLASS_COUNT,WNID_FIELD_COUNT,0,0
 QWORD OFFSET wnid_fields,OFFSET wnid_groups,OFFSET boom_java_unsafe_field_pool,0
 QWORD WNID_FIELD_COUNT DUP(0)",
        IDS.0
    )?;
    append(&mut body, &dispatcher_kernel(ID_KERNEL)?);
    append(&mut body, SPAN_KERNEL);
    let throw = context_kernel(ERROR_KERNEL, 4)?
        .replace("WNFA_ERROR_CLASS", &format!("boom_class{error}"))
        .replace("WNFA_ERROR_LAYOUT", &format!("boom_layout{error}"))
        .replace("WNFA_ERROR_CTOR", &format!("boom_m{ctor}"))
        .replace("WNFA_THROWABLE_TYPE", &format!("boom_t{throwable}"));
    ensure!(!throw.contains("WNFA_"), "Unknown Windows error binding");
    append(&mut body, &throw);
    for name in ["slots", "throwable_roots", "throwable_root_count"] {
        writeln!(body, "PUBLIC boom_windows_nio_attributes_{name}")?;
    }
    append(&mut body, &context_kernel(QUERY_KERNEL, 3)?);
    append(&mut body, CREATE_KERNEL);
    body.push_str(&first_fields);
    body.push_str(&directory(java(c, FIRST)?, error, ctor, throwable)?);
    Ok(body)
}

pub(super) fn verify(
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    owners: &BTreeMap<String, usize>,
    ctor: usize,
) -> Result<()> {
    for name in [
        "boom_native_memory_span_acquire",
        "boom_native_memory_span_release",
        "boom_windows_nio_throw_error",
        "boom_windows_nio_attributes_drain",
        "boom_windows_directory_drain",
        "boom_windows_directory_counters",
        "boom_windows_nio_attributes_throwable_roots",
        "boom_windows_nio_attributes_throwable_root_count",
    ] {
        ensure!(defs.contains(name), "Missing Windows file service {name}");
    }
    for name in [
        "FindFirstFileW".to_owned(),
        "FindNextFileW".to_owned(),
        "FindClose".to_owned(),
        "boom_java_property_copy".to_owned(),
        "boom_java_platform_properties_pool".to_owned(),
        "CreateDirectoryW".to_owned(),
        "GetFileAttributesExW".to_owned(),
        "GetLastError".to_owned(),
        "boom_java_unsafe_field_pages".to_owned(),
        "boom_java_unsafe_field_names".to_owned(),
        format!("boom_class{}", owners[ERROR]),
        format!("boom_layout{}", owners[ERROR]),
        format!("boom_t{}", owners[THROWABLE]),
        format!("boom_m{ctor}"),
    ] {
        ensure!(
            refs.contains(&name),
            "Missing Windows file dependency {name}"
        );
    }
    for (owner, _) in GROUPS {
        let id = owners[owner];
        ensure!(
            refs.contains(&format!("boom_class{id}")) && refs.contains(&format!("boom_layout{id}")),
            "Missing dispatcher result class {owner}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nio_checks_pending_throwables_without_rejecting_client_metadata() -> Result<()> {
        for (src, n) in [
            (dispatcher_kernel(ID_KERNEL)?, 3),
            (context_kernel(QUERY_KERNEL, 3)?, 3),
            (context_kernel(ERROR_KERNEL, 4)?, 4),
        ] {
            assert!(!src.contains(" cmp QWORD PTR [rbx+24],0"));
            assert_eq!(src.matches(" cmp QWORD PTR [rbx+16],0").count(), n);
        }
        assert!(dispatcher_kernel(&ID_KERNEL.replacen("jne wni_done", "je wni_done", 1)).is_err());
        Ok(())
    }

    #[test]
    fn directory_binds_the_image_and_omits_the_debug_writer() -> Result<()> {
        let src = directory(19, 33, 72, 26)?;
        for expected in [
            "lea rdx,boom_layout19",
            "lea rcx,boom_class33",
            "lea rdx,boom_layout33",
            "call boom_m72",
            "lea r9,boom_t26",
            "call FindFirstFileW",
            "call FindNextFileW",
            "call FindClose",
            "boom_windows_directory_drain PROC",
            "boom_windows_directory_service PROC",
        ] {
            assert!(src.contains(expected), "{expected}");
        }
        for forbidden in [
            "wdr_report_name",
            "write_report",
            "CreateFileW",
            "WriteFile",
            "WDR_EXCEPTION_",
        ] {
            assert!(!src.contains(forbidden), "{forbidden}");
        }
        Ok(())
    }

    #[test]
    fn dispatcher_keeps_the_complete_registration_domain() {
        let rows: Vec<_> = GROUPS
            .into_iter()
            .flat_map(|(owner, specs)| members(owner, specs))
            .collect();
        assert_eq!(support().collect::<BTreeSet<_>>().len(), 8);
        assert_eq!(rows.len(), 20);
        assert_eq!(
            rows.iter()
                .map(|f| (f.owner, f.name))
                .collect::<BTreeSet<_>>()
                .len(),
            20
        );
        assert_eq!(rows.iter().filter(|f| f.desc == STRING).count(), 6);
        assert_eq!(
            (rows[6].name, rows[7].name, rows[11].name, rows[12].name),
            (
                "volumeName",
                "volumeSerialNumber",
                "totalNumberOfFreeBytes",
                "bytesPerSector"
            )
        );
    }
}
