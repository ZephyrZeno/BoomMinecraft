//! Bind Java file input and random access to a single x64 descriptor registry.
//! FileDescriptor.close0 and exit cleanup must see the same live handles.
use super::{
    batch_unsafe_fields as fields,
    client_jimage::append,
    client_process::{CALLBACKS, Field, java},
    client_winpaths as paths,
    original_replay::ReplaySession,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

pub(super) const RAF: &str = "java/io/RandomAccessFile";
pub(super) const INPUT: &str = "java/io/FileInputStream";
pub(super) const FD: &str = "java/io/FileDescriptor";
pub(super) const IO_UTIL: &str = "sun/nio/ch/IOUtil";
pub(super) const FILE_DISPATCHER: &str = "sun/nio/ch/FileDispatcherImpl";
pub(super) const NOT_FOUND: &str = "java/io/FileNotFoundException";
pub(super) const NULL: &str = "java/lang/NullPointerException";
pub(super) const BOUNDS: &str = "java/lang/IndexOutOfBoundsException";
pub(super) const IMPORTS: &[&str] = &[
    "GetFileType",
    "GetStdHandle",
    "GetSystemInfo",
    "ReadFile",
    "SetFilePointerEx",
    "WriteFile",
    "SetEndOfFile",
];
pub(super) const IDS: (&str, &str) = (
    "boom_random_access_file_init_ids_pool",
    "boom_random_access_file_init_ids",
);
pub(super) const RANDOM: (&str, &str) = (
    "boom_provider_random_access_file_pool",
    "boom_provider_random_access_file_service",
);
pub(super) const READER: (&str, &str) = (
    "boom_provider_file_input_pool",
    "boom_provider_file_input_service",
);
pub(super) const CHANNELS: (&str, &str) = ("boom_file_channel_pool", "boom_file_channel_service");
pub(super) const SPECS: [(&str, &str, &str, u16, u32); 25] = [
    (RAF, "initIDs", "()V", 0x10a, 0),
    (RAF, "open0", "(Ljava/lang/String;I)V", 0x102, 0),
    (RAF, "read0", "()I", 0x102, 1),
    (RAF, "readBytes0", "([BII)I", 0x102, 2),
    (RAF, "getFilePointer", "()J", 0x101, 3),
    (RAF, "seek0", "(J)V", 0x102, 4),
    (RAF, "length0", "()J", 0x102, 5),
    (RAF, "write0", "(I)V", 0x102, 6),
    (RAF, "writeBytes0", "([BII)V", 0x102, 7),
    (RAF, "setLength0", "(J)V", 0x102, 8),
    (INPUT, "open0", "(Ljava/lang/String;)V", 0x102, 0),
    (INPUT, "read0", "()I", 0x102, 1),
    (INPUT, "readBytes", "([BII)I", 0x102, 2),
    (INPUT, "length0", "()J", 0x102, 3),
    (INPUT, "position0", "()J", 0x102, 4),
    (INPUT, "skip0", "(J)J", 0x102, 5),
    (INPUT, "available0", "()I", 0x102, 6),
    (FD, "close0", "()V", 0x102, 7),
    (IO_UTIL, "initIDs", "()V", 0x108, 0),
    (IO_UTIL, "iovMax", "()I", 0x108, 1),
    (IO_UTIL, "writevMax", "()J", 0x108, 2),
    (FILE_DISPATCHER, "allocationGranularity0", "()J", 0x108, 3),
    (FILE_DISPATCHER, "maxDirectTransferSize0", "()I", 0x108, 4),
    (IO_UTIL, "fdVal", "(Ljava/io/FileDescriptor;)I", 0x109, 5),
    (
        IO_UTIL,
        "setfdVal",
        "(Ljava/io/FileDescriptor;I)V",
        0x108,
        6,
    ),
];
pub(super) const DESCRIPTOR: Field = Field {
    owner: RAF,
    name: "fd",
    desc: "Ljava/io/FileDescriptor;",
    access: 0x12,
};

// Both RAF and Inflater may be subclassed. Validate every concrete receiver
// recorded by the runtime metadata before publishing its field accessor.
pub(super) fn receiver_rows(s: &ReplaySession<'_>, field: Field) -> Result<(usize, String)> {
    let catalog = s.catalog();
    let (id, index) = field.member(catalog)?;
    let mut rows = String::new();
    let mut count = 0;
    for node in &catalog.nodes {
        if node.access & 0x8000 != 0 || node.hierarchy_error.is_some() {
            continue;
        }
        if s.layouts()[node.id].candidate.as_ref().is_some_and(|obj| {
            obj.fields
                .iter()
                .any(|f| f.member.owner == id && f.member.index == index)
        }) {
            writeln!(
                rows,
                " DWORD {},{}",
                node.id,
                field.receiver_offset(s, node.id)?
            )?;
            count += 1;
        }
    }
    ensure!(count > 0, "Missing native field receiver table");
    Ok((count, rows))
}

fn registration(s: &ReplaySession<'_>, uf: &fields::Summary) -> Result<String> {
    let catalog = s.catalog();
    let (id, index) = DESCRIPTOR.member(catalog)?;
    let fd = java(catalog, FD)?;
    let layout = s.layouts()[id]
        .candidate
        .as_ref()
        .context("Missing RandomAccessFile layout")?;
    let offset = DESCRIPTOR.offset(s)?;
    let map = DESCRIPTOR.map_id(s)?;
    ensure!(
        uf.abi == fields::CLIENT_FIELD_ABI
            && uf.record_bytes == 64
            && uf.page_fields == 1024
            && map < uf.declared_fields
            && map / uf.page_fields < uf.pages
            && fd < uf.type_capacity,
        "Incompatible file descriptor registration metadata"
    );
    let (count, rows) = receiver_rows(s, DESCRIPTOR)?;
    let mut out = String::new();
    for (name, value) in [
        ("CLASS_COUNT", 1),
        ("FIELD_COUNT", 1),
        ("POOL_BYTES", 128),
        ("UFMP_ABI", uf.abi as usize),
        ("UFMP_TYPES", uf.type_capacity),
        ("UFMP_FIELDS", uf.declared_fields),
        ("UFMP_PAGES", uf.pages),
        ("UFMP_NAME_UNITS", uf.name_units),
        ("FD_TYPE", fd + 1),
    ] {
        writeln!(out, "RFID_{name} EQU {value}")?;
    }
    writeln!(out,".const
ALIGN 8
rfid_groups LABEL BYTE
 QWORD OFFSET boom_class{id},OFFSET boom_layout{id}
 DWORD 0,1
 QWORD {}
 DWORD {},{}
ALIGN 8
rfid_fields DWORD {id},{index},{map},9,8,1,{offset},2
 QWORD OFFSET boom_field_map{map},OFFSET boom_batch_field_record{map},OFFSET rfid_name,OFFSET rfid_rows
 DWORD {count},{}
 QWORD OFFSET boom_java_unsafe_field_page{}
ALIGN 2
rfid_name WORD 102,100,0
ALIGN 8
rfid_rows LABEL DWORD
{rows}ALIGN 8
rfid_stream_table DWORD 053465442h,1
 QWORD OFFSET boom_layout{id}
 DWORD {offset},8
 QWORD 0
.data
ALIGN 8
PUBLIC boom_random_access_file_init_ids_pool
boom_random_access_file_init_ids_pool DWORD 044494652h,1,RFID_POOL_BYTES,0
 DWORD 1,1,0,0
 QWORD OFFSET rfid_fields,OFFSET rfid_groups,OFFSET boom_java_unsafe_field_pool,0
 QWORD 0,0
PUBLIC boom_random_access_file_stream_pool
boom_random_access_file_stream_pool DWORD 05346504Ch,1
 QWORD OFFSET rfid_stream_table,0,0
 QWORD 0,0",layout.payload_bytes,layout.reference_prefix,layout.fields.len(),DESCRIPTOR.access,map/uf.page_fields)?;
    Ok(out)
}

// In Context32 the pending Throwable is at +16. The final QWORD may
// contain execution metadata even during successful file operations.
pub(super) fn context_kernel(src: &str, expected: usize) -> Result<String> {
    const OLD: &str = " cmp QWORD PTR [rbx+24],0\n";
    let mut code = src.replace("\r\n", "\n");
    ensure!(
        code.matches(OLD).count() == expected,
        "Changed legacy file context guards"
    );
    for _ in 0..expected {
        let i = code.find(OLD).context("Missing file context guard")?;
        let j = i + OLD.len();
        let branch = code[j..]
            .lines()
            .next()
            .context("Missing file guard branch")?;
        ensure!(
            branch.starts_with(" jne ")
                && code[..i].ends_with(&format!(" cmp QWORD PTR [rbx+16],0\n{branch}\n")),
            "Unexpected file context guard"
        );
        code.replace_range(i..j + branch.len() + 1, "");
    }
    Ok(code)
}

pub(super) fn emit(
    s: &ReplaySession<'_>,
    uf: &fields::Summary,
    ids: &[usize; CALLBACKS.len()],
) -> Result<String> {
    let c = s.catalog();
    let mut out = registration(s, uf)?;
    for api in IMPORTS {
        writeln!(out, "EXTERN {api}:PROC")?;
    }
    for (key, name, desc) in [
        ("INT", "fd", "I"),
        ("HANDLE", "handle", "J"),
        ("APPEND", "append", "Z"),
    ] {
        let f = Field {
            owner: FD,
            name,
            desc,
            access: 2,
        };
        writeln!(out, "FIR_FD_{key} EQU {}", f.offset(s)?)?;
    }
    writeln!(out, "PUBLIC {}", READER.0)?;
    out.push_str(&paths::string_pool(READER.0));
    let mut input = include_str!("../../native/providers/file_input_readonly.asm.inc")
        .replace(
            "FIR_STREAM_LAYOUT",
            &format!("boom_layout{}", java(c, INPUT)?),
        )
        .replace(
            "FIR_STRING_LAYOUT",
            &format!("boom_layout{}", java(c, "java/lang/String")?),
        )
        .replace("FIR_STRING_LENGTH", &format!("boom_m{}", ids[16]))
        .replace("FIR_STRING_CHARS", &format!("boom_m{}", ids[17]))
        .replace(
            "FIR_THROWABLE_TYPE",
            &format!("boom_t{}", java(c, paths::THROWABLE)?),
        );
    for (prefix, owner, ctor) in [
        ("IOE", paths::ERROR, ids[18]),
        ("FNFE", NOT_FOUND, ids[28]),
        ("NPE", NULL, ids[29]),
        ("BOUNDS", BOUNDS, ids[30]),
    ] {
        let id = java(c, owner)?;
        ensure!(
            c.nodes[id].access == 0x21,
            "Unexpected file exception class {owner}"
        );
        for (key, value) in [
            ("CLASS", format!("boom_class{id}")),
            ("LAYOUT", format!("boom_layout{id}")),
            ("CTOR", format!("boom_m{ctor}")),
        ] {
            input = input.replace(&format!("FIR_{prefix}_{key}"), &value);
        }
    }
    let layout = format!("boom_layout{}", java(c, FD)?);
    // No private descriptor table. Close and shutdown walk these exact slots.
    for name in [
        "owner_roots",
        "owners",
        "live_handles",
        "owned_buffers",
        "close_waits",
    ] {
        writeln!(out, "PUBLIC boom_file_input_{name}")?;
    }
    append(&mut out, &input.replace("FIR_FD_LAYOUT", &layout));
    // The channel provider shares java.io registration, the source layout
    // and the Java exception constructors emitted immediately above.
    let channels = include_str!("../../native/providers/windows_file_channels.asm.inc")
        .replace("FCH_FD_CLASS", &format!("boom_class{}", java(c, FD)?))
        .replace("FIR_FD_LAYOUT", &layout);
    append(&mut out, &channels);
    append(
        &mut out,
        &context_kernel(
            include_str!("../../native/providers/random_access_file_init_ids.asm.inc"),
            3,
        )?,
    );
    append(
        &mut out,
        include_str!("../../native/providers/raf_regular_open.asm.inc"),
    );
    append(
        &mut out,
        include_str!("../../native/providers/client_raf.asm.inc"),
    );
    let io = context_kernel(
        include_str!("../../native/providers/raf_io_shared.asm.inc"),
        7,
    )?
    .replace("FIR_FD_LAYOUT", &layout)
    .replace(
        "RFIO_RAF_FD_MAP",
        &format!("boom_field_map{}", DESCRIPTOR.map_id(s)?),
    );
    append(&mut out, &io);
    super::client_output::connect(&mut out, s, ids)?;
    Ok(out)
}

pub(super) fn verify(
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    owners: &BTreeMap<String, usize>,
    ids: &[usize; CALLBACKS.len()],
) -> Result<()> {
    for name in [
        "boom_random_access_file_io_drain",
        "boom_random_access_file_stream_pool",
        "boom_raf_regular_mode",
        "boom_raf_open_regular",
        "boom_file_input_live_handles",
        "boom_file_input_owner_roots",
        "boom_file_input_owners",
        "boom_file_input_owned_buffers",
        "boom_file_input_close_waits",
    ] {
        ensure!(defs.contains(name), "Missing file registry symbol {name}");
    }
    for name in IMPORTS.iter().copied().chain([
        "boom_stream_descriptor",
        "boom_stream_fields_init",
        "boom_provider_file_bootstrap_pool",
        "boom_exception_set32",
        "boom_heap_contains",
        "WaitOnAddress",
        "WakeByAddressAll",
    ]) {
        ensure!(refs.contains(name), "Missing file service import {name}");
    }
    for owner in [FD, IO_UTIL, FILE_DISPATCHER] {
        ensure!(
            refs.contains(&format!("boom_class{}", owners[owner])),
            "Missing channel class initialization for {owner}"
        );
    }
    for owner in [RAF, FD, INPUT, NOT_FOUND, NULL, BOUNDS] {
        ensure!(
            refs.contains(&format!("boom_layout{}", owners[owner])),
            "Missing file layout {owner}"
        );
    }
    for i in [16, 17, 18, 28, 29, 30] {
        ensure!(
            refs.contains(&format!("boom_m{}", ids[i])),
            "Missing file callback {i}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_services_use_distinct_source_operation_tables() {
        let ops = |owner| {
            SPECS
                .iter()
                .filter(|r| r.0 == owner && r.1 != "initIDs")
                .map(|r| r.4)
                .collect::<Vec<_>>()
        };
        assert_eq!(ops(RAF), (0..9).collect::<Vec<_>>());
        assert_eq!(ops(INPUT), (0..7).collect::<Vec<_>>());
        assert_eq!(ops(FD), [7]);
        assert_eq!(SPECS.iter().filter(|r| r.3 == 0x10a).count(), 1);
    }
    #[test]
    fn channel_operations_match_the_static_windows_declarations() {
        let actual = SPECS
            .into_iter()
            .filter(|s| matches!(s.0, IO_UTIL | FILE_DISPATCHER))
            .map(|(owner, name, desc, flags, op)| (op, (owner, name, desc, flags)))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(actual.len(), 7);
        assert_eq!(actual[&0], (IO_UTIL, "initIDs", "()V", 0x108));
        assert_eq!(actual[&1], (IO_UTIL, "iovMax", "()I", 0x108));
        assert_eq!(actual[&2], (IO_UTIL, "writevMax", "()J", 0x108));
        assert_eq!(
            actual[&3],
            (FILE_DISPATCHER, "allocationGranularity0", "()J", 0x108)
        );
        assert_eq!(
            actual[&4],
            (FILE_DISPATCHER, "maxDirectTransferSize0", "()I", 0x108)
        );
        assert_eq!(
            actual[&5],
            (IO_UTIL, "fdVal", "(Ljava/io/FileDescriptor;)I", 0x109)
        );
        assert_eq!(
            actual[&6],
            (IO_UTIL, "setfdVal", "(Ljava/io/FileDescriptor;I)V", 0x108)
        );
    }

    #[test]
    fn file_context_checks_preserve_pending_exceptions() -> Result<()> {
        for (src, n) in [
            (
                include_str!("../../native/providers/random_access_file_init_ids.asm.inc"),
                3,
            ),
            (
                include_str!("../../native/providers/raf_io_shared.asm.inc"),
                7,
            ),
        ] {
            let result = context_kernel(src, n)?;
            assert!(!result.contains(" cmp QWORD PTR [rbx+24],0"));
            assert_eq!(
                src.matches(" cmp QWORD PTR [rbx+16],0").count(),
                result.matches(" cmp QWORD PTR [rbx+16],0").count()
            );
            assert!(context_kernel(&src.replace(" cmp QWORD PTR [rbx+16],0", " nop"), n).is_err());
        }
        Ok(())
    }
}
