//! Windows java.io operations and their normal IOException path.
//! The kernels consume Java strings from this image, call the original String
//! methods and construct an IOException using the compiled JDK constructor.
use super::{
    client_process::{CALLBACKS, Field, java},
    original_replay::ReplaySession,
    symbolic::JavaType,
};
use anyhow::{Context, Result, ensure};
use std::fmt::Write as _;

pub(super) const ERROR: &str = "java/io/IOException";
pub(super) const THROWABLE: &str = "java/lang/Throwable";
pub(super) const CANONICAL: (&str, &str) = (
    "boom_provider_windows_canonical_pool",
    "boom_provider_windows_canonical_service",
);
pub(super) const QUERIES: (&str, &str) = (
    "boom_provider_windows_file_queries_pool",
    "boom_provider_windows_file_queries_service",
);
// The first seven operations share the query dispatcher. These four reuse
// its File.path binding and path conversion, with distinct assembly entries.
pub(super) const FILE_OPS: [(&str, &str, u32, &str); 4] = [
    (
        "list0",
        "(Ljava/io/File;)[Ljava/lang/String;",
        7,
        "boom_windows_file_list",
    ),
    (
        "createDirectory0",
        "(Ljava/io/File;)Z",
        8,
        "boom_windows_file_create_directory",
    ),
    (
        "createFileExclusively0",
        "(Ljava/lang/String;)Z",
        9,
        "boom_windows_file_create_exclusive",
    ),
    (
        "delete0",
        "(Ljava/io/File;)Z",
        10,
        "boom_windows_file_delete",
    ),
];

pub(super) fn file_service(
    name: &str,
    descriptor: &str,
    operation: u32,
) -> Result<(&'static str, &'static str)> {
    FILE_OPS
        .into_iter()
        .find(|&(n, d, op, _)| (n, d, op) == (name, descriptor, operation))
        .map(|(_, _, _, service)| (QUERIES.0, service))
        .context("Unexpected WinNTFileSystem file operation")
}

pub(super) const TRACE: (&str, &str) = ("boom_normal_throwable_pool", "boom_normal_throwable_fill");
pub(super) const IMPORTS: &[&str] = &[
    "CloseHandle",
    "CreateDirectoryW",
    "CreateFileW",
    "DeleteFileW",
    "DeviceIoControl",
    "FindClose",
    "FindFirstFileW",
    "FindNextFileW",
    "FormatMessageW",
    "GetCurrentDirectoryW",
    "GetDiskFreeSpaceExW",
    "GetDriveTypeW",
    "GetFileAttributesExW",
    "GetFileAttributesW",
    "GetFileInformationByHandle",
    "GetFileTime",
    "GetFullPathNameW",
    "GetLastError",
    "GetLogicalDrives",
    "GetProcessHeap",
    "GetVolumeInformationW",
    "GetVolumePathNameW",
    "HeapAlloc",
    "HeapFree",
    "LocalAlloc",
    "LocalFree",
    "RemoveDirectoryW",
    "SetFileAttributesW",
    "SetLastError",
];

fn trace_pool(s: &ReplaySession<'_>, root: usize) -> Result<String> {
    let c = s.catalog();
    let mut data = String::new();
    let mut count = 0;
    // Throwable fields move when a subclass adds references. Keep offsets
    // indexed by the receiver layout, as for ordinary inherited fields.
    for n in &c.nodes {
        let id = n.id;
        if n.access & 0x8200 != 0
            || n.hierarchy_error.is_some()
            || (id != root && !c.ancestors(id)?.contains(&root))
            || s.layouts()[id].candidate.is_none()
        {
            continue;
        }
        let at = |name, desc, access| {
            Field {
                owner: THROWABLE,
                name,
                desc,
                access,
            }
            .receiver_offset(s, id)
        };
        let backtrace = at("backtrace", "Ljava/lang/Object;", 0x82)?;
        let depth = at("depth", "I", 0x82)?;
        let stack = at("stackTrace", "[Ljava/lang/StackTraceElement;", 2)?;
        ensure!(backtrace != stack, "Overlapping Throwable references");
        writeln!(
            data,
            " QWORD OFFSET boom_layout{id}\n DWORD {backtrace},{depth},4,{stack}\n QWORD 0,OFFSET boom_t{id},0"
        )?;
        count += 1;
    }
    ensure!(
        count > 0 && s.layouts()[root].candidate.is_some(),
        "Missing Throwable receiver table"
    );
    let (pool, _) = TRACE;
    let mut text = format!(
        ".const\nALIGN 8\nPUBLIC {pool}\n{pool} DWORD 05048544Eh,1,{count},0\n QWORD OFFSET normal_throwable_receivers,OFFSET boom_trace_pool,OFFSET boom_heap_ptr,OFFSET boom_t{root},0,0\nnormal_throwable_receivers LABEL BYTE\n{data}"
    );
    for line in include_str!("../../native/providers/normal_throwable.asm.inc").lines() {
        if !line.starts_with("EXTERN boom_") {
            writeln!(text, "{line}")?;
        }
    }
    Ok(text)
}

// Keep the standalone MASM kernels verbatim except for the surrounding
// module declarations. All imports are checked against the resulting COFF.
fn primitive(text: &mut String, source: &str) -> Result<()> {
    for line in source.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("option ") && !trimmed.starts_with("EXTERN ") && trimmed != "END" {
            writeln!(text, "{line}")?;
        }
    }
    Ok(())
}

pub(super) fn string_pool(label: &str) -> String {
    format!(
        ".const\nALIGN 8\n{label} DWORD 050524F50h,2,0,0\n QWORD OFFSET boom_heap_ptr,OFFSET boom_java_properties_string_pool,0,0,0\n DWORD 0,0\n QWORD 0,0\n QWORD 0,OFFSET boom_java_property_copy,0,OFFSET boom_java_string_literal\n"
    )
}

pub(super) fn emit(
    s: &ReplaySession<'_>,
    fs: usize,
    path: Field,
    ids: &[usize; CALLBACKS.len()],
) -> Result<String> {
    let c = s.catalog();
    let string = java(c, "java/lang/String")?;
    let error = java(c, ERROR)?;
    let root = java(c, THROWABLE)?;
    ensure!(
        c.ancestors(error)?.contains(&root),
        "IOException superclass differs"
    );
    let (file, index) = path.member(c)?;
    let offset = path.offset(s)?;
    let map = path.map_id(s)?;
    let mut text = trace_pool(s, root)?;
    for api in IMPORTS {
        writeln!(text, "EXTERN {api}:PROC")?;
    }
    let link = |prefix: &str, kernel: &str| {
        let mut out = kernel.to_owned();
        for (key, operand) in [
            ("FS_LAYOUT", format!("boom_layout{fs}")),
            ("STRING_LAYOUT", format!("boom_layout{string}")),
            ("LENGTH", format!("boom_m{}", ids[16])),
            ("CHARS", format!("boom_m{}", ids[17])),
            ("ERROR_CLASS", format!("boom_class{error}")),
            ("ERROR_LAYOUT", format!("boom_layout{error}")),
            ("ERROR_CTOR", format!("boom_m{}", ids[18])),
            ("THROWABLE_TYPE", format!("boom_t{root}")),
        ] {
            out = out.replace(&format!("{prefix}_{key}"), &operand);
        }
        out
    };
    primitive(
        &mut text,
        include_str!("../../native/runtime/windows_canonical_path.asm"),
    )?;
    let (pool, _) = CANONICAL;
    writeln!(text, ".const\nPUBLIC {pool}")?;
    text.push_str(&string_pool(pool));
    text.push_str(&link(
        "WCAN",
        include_str!("../../native/providers/windows_canonical.asm.inc"),
    ));
    text.push('\n');
    let primitive_src = include_str!("../../native/runtime/win32_path_attributes.asm")
        .replace("boom_win32_path_attributes", "boom_query_path_attributes")
        .replace(
            "boom_win32_raw_file_attributes",
            "boom_query_raw_file_attributes",
        );
    primitive(&mut text, &primitive_src)?;
    text.push_str(&string_pool("wfq_string_pool"));
    let (pool, _) = QUERIES;
    writeln!(
        text,
        "ALIGN 8\nPUBLIC {pool}\n{pool} DWORD 059514657h,1\n QWORD OFFSET boom_heap_ptr,OFFSET boom_provider_winnt_file_pool\n QWORD OFFSET boom_field_map{map},OFFSET wfq_string_pool"
    )?;
    let string_array =
        s.universe()
            .array_id(c, "bootstrap", &JavaType::field("[Ljava/lang/String;")?)?;
    // Emit wfq_nt_path once in this unit. In particular, exclusive creation
    // receives a String, while the other operations read the inherited File.path.
    let query = link(
        "WFQ",
        concat!(
            include_str!("../../native/providers/windows_file_queries.asm.inc"),
            "\nWFL_ENABLE_CREATE EQU 1\nWFL_ENABLE_EXCLUSIVE EQU 1\nWFL_ENABLE_DELETE EQU 1\n",
            include_str!("../../native/providers/windows_file_exclusive.asm.inc"),
            "\n",
            include_str!("../../native/providers/windows_file_list.asm.inc"),
        ),
    )
    .replace("WFL_PATH_MAP", &format!("boom_field_map{map}"))
    .replace("WFL_ARRAY_TYPE", &format!("boom_t{string_array}"))
    .replace("WFQ_FILE_LAYOUT", &format!("boom_layout{file}"))
    .replace("WFQ_FILE_CLASS", &file.to_string())
    .replace("WFQ_PATH_INDEX", &index.to_string())
    .replace("WFQ_PATH_OFFSET", &offset.to_string());
    text.push_str(&query);
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_services_require_the_exact_source_and_operation() -> Result<()> {
        for (name, descriptor, operation, service) in FILE_OPS {
            assert_eq!(
                file_service(name, descriptor, operation)?,
                (QUERIES.0, service)
            );
            assert!(file_service(name, "()Z", operation).is_err());
            assert!(file_service(name, descriptor, 6).is_err());
        }
        // mkdir and delete share a descriptor. Never choose a mutation by shape.
        assert!(file_service("delete0", "(Ljava/io/File;)Z", 8).is_err());
        assert!(file_service("createDirectory0", "(Ljava/io/File;)Z", 10).is_err());
        assert!(file_service("createFileExclusively0", "(Ljava/io/File;)Z", 9).is_err());
        Ok(())
    }
    #[test]
    fn inline_windows_primitives_retain_their_instructions_and_data() -> Result<()> {
        let mut s = String::new();
        primitive(
            &mut s,
            "option casemap:none\nEXTERN HeapFree:PROC\n.code\np PROC\n call HeapFree\n ret\np ENDP\n.const\nv DWORD 3\nEND\n",
        )?;
        assert_eq!(
            s,
            ".code\np PROC\n call HeapFree\n ret\np ENDP\n.const\nv DWORD 3\n"
        );
        Ok(())
    }
}
