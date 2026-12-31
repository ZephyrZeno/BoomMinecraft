//! Bind the locked java.base ZIP methods to the shared allocator and the
//! incremental x64 DEFLATE / zlib kernels. No native zlib DLL is loaded.
use super::{
    batch_metadata, batch_unsafe_fields as fields,
    client_files::{context_kernel, receiver_rows},
    client_jimage::append,
    client_modules, client_perf,
    client_process::{CALLBACKS, Field, java},
    client_winpaths,
    original_replay::ReplaySession,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

pub(super) const INFLATER: &str = "java/util/zip/Inflater";
pub(super) const FORMAT: &str = "java/util/zip/DataFormatException";
pub(super) const CRC: &str = "java/util/zip/CRC32";
pub(super) const ADLER: &str = "java/util/zip/Adler32";
pub(super) const IMPORTS: &[&str] = &["TryAcquireSRWLockExclusive"];
const POOL: &str = "boom_provider_inflater_pool";
pub(super) const IDS: (&str, &str) = (POOL, "boom_inflater_ids_register");
pub(super) const SERVICE: (&str, &str) = (POOL, "boom_provider_inflater_service");
pub(super) const CHECKSUM: (&str, &str) = (POOL, "boom_client_checksum");
pub(super) const SPECS: [(&str, &str, &str, u16, u32); 17] = [
    (INFLATER, "initIDs", "()V", 0x10a, 0),
    (INFLATER, "init", "(Z)J", 0x10a, 1),
    (INFLATER, "getAdler", "(J)I", 0x10a, 2),
    (INFLATER, "reset", "(J)V", 0x10a, 3),
    (INFLATER, "end", "(J)V", 0x10a, 4),
    (INFLATER, "inflateBytesBytes", "(J[BII[BII)J", 0x102, 5),
    (INFLATER, "setDictionary", "(J[BII)V", 0x10a, 6),
    (INFLATER, "setDictionaryBuffer", "(JJI)V", 0x10a, 7),
    (INFLATER, "inflateBytesBuffer", "(J[BIIJI)J", 0x102, 8),
    (INFLATER, "inflateBufferBytes", "(JJI[BII)J", 0x102, 9),
    (INFLATER, "inflateBufferBuffer", "(JJIJI)J", 0x102, 10),
    (CRC, "update", "(II)I", 0x10a, 0),
    (CRC, "updateBytes0", "(I[BII)I", 0x10a, 1),
    (CRC, "updateByteBuffer0", "(IJII)I", 0x10a, 2),
    (ADLER, "update", "(II)I", 0x10a, 3),
    (ADLER, "updateBytes", "(I[BII)I", 0x10a, 4),
    (ADLER, "updateByteBuffer", "(IJII)I", 0x10a, 5),
];
pub(super) const CONSUMED: [Field; 2] = [
    Field {
        owner: INFLATER,
        name: "inputConsumed",
        desc: "I",
        access: 2,
    },
    Field {
        owner: INFLATER,
        name: "outputConsumed",
        desc: "I",
        access: 2,
    },
];
const CTORS: [(&str, usize); 4] = [
    (FORMAT, 34),
    (client_perf::OOM, 35),
    (client_modules::ERRORS[3], 23),
    (client_modules::ERRORS[1], 32),
];

fn crc_word(mut word: u32) -> u32 {
    for _ in 0..8 {
        word = (word >> 1) ^ if word & 1 != 0 { 0xedb8_8320 } else { 0 };
    }
    word
}

// ABI 3 adds the resolved descriptor type plus one in the field record.
// Keep the standalone registration kernel available for older ABI 2 users.
fn id_kernel(owner: usize, int_type: usize) -> Result<String> {
    let code = context_kernel(
        include_str!("../../native/providers/inflater_ids.asm.inc"),
        3,
    )?;
    const ABI: &str =
        " cmp DWORD PTR [r10+4],2\n jne ini_unsupported\n cmp DWORD PTR [r10+8],INID_UFMP_TYPES";
    const TY: &str = " cmp DWORD PTR [r11+52],0\n jne iniv_bad";
    ensure!(
        code.matches(ABI).count() == 1 && code.matches(TY).count() == 1,
        "Changed Inflater registration checks"
    );
    Ok(code
        .replace(
            ABI,
            " cmp DWORD PTR [r10+4],INID_UFMP_ABI\n jne ini_unsupported\n cmp DWORD PTR [r10+8],INID_UFMP_TYPES",
        )
        .replace(
            TY,
            &format!(" cmp DWORD PTR [r11+52],{}\n jne iniv_bad", int_type + 1),
        )
        .replace("INID_CLASS", &format!("boom_class{owner}"))
        .replace("INID_LAYOUT_FIELDS", "INID_MEMBERS")
        .replace("INID_LAYOUT", &format!("boom_layout{owner}")))
}

pub(super) fn emit(
    s: &ReplaySession<'_>,
    uf: &fields::Summary,
    ids: &[usize; CALLBACKS.len()],
) -> Result<String> {
    let catalog = s.catalog();
    let owner = java(catalog, INFLATER)?;
    let layout = s.layouts()[owner]
        .candidate
        .as_ref()
        .context("Missing Inflater layout")?;
    let int_type = batch_metadata::descriptor_id(catalog, s.universe(), "bootstrap", "I")?;
    ensure!(
        uf.abi == fields::CLIENT_FIELD_ABI
            && uf.record_bytes == 64
            && uf.page_fields == 1024
            && int_type < uf.type_capacity,
        "Invalid Inflater field metadata"
    );
    let mut body = String::from("CLIENT_ZIP EQU 1\nPUBLIC boom_inflater_owner_records\n");
    for api in IMPORTS {
        writeln!(body, "EXTERN {api}:PROC")?;
    }
    for (name, value) in [
        ("UFMP_ABI", uf.abi as usize),
        ("UFMP_TYPES", uf.type_capacity),
        ("UFMP_FIELDS", uf.declared_fields),
        ("UFMP_PAGES", uf.pages),
        ("UFMP_NAME_UNITS", uf.name_units),
        ("PAYLOAD", layout.payload_bytes as usize),
        ("REFS", layout.reference_prefix as usize),
        ("MEMBERS", layout.fields.len()),
    ] {
        writeln!(body, "INID_{name} EQU {value}")?;
    }
    body.push_str(".const\nALIGN 8\n");
    let mut maps = String::new();
    for (slot, field) in CONSUMED.iter().copied().enumerate() {
        let (_, index) = field.member(catalog)?;
        let map = field.map_id(s)?;
        let page = map / uf.page_fields;
        ensure!(
            map < uf.declared_fields && page < uf.pages,
            "Missing Inflater field page"
        );
        let (count, rows) = receiver_rows(s, field)?;
        let kind = fields::field_kind(field.desc)?;
        let units = field.name.encode_utf16().count();
        writeln!(body, "zip_name{slot} LABEL WORD")?;
        for u in field.name.encode_utf16() {
            writeln!(body, " WORD {u}")?;
        }
        writeln!(body, "ALIGN 8\nzip_rows{slot} LABEL DWORD\n{rows}")?;
        writeln!(maps," DWORD {owner},{index},{map},{kind},4,0,{},{units}
 QWORD OFFSET boom_field_map{map},OFFSET boom_batch_field_record{map},OFFSET zip_name{slot},OFFSET zip_rows{slot}
 DWORD {count},{}
 QWORD OFFSET boom_java_unsafe_field_page{page}",field.offset(s)?,field.access)?;
    }
    writeln!(
        body,
        "ALIGN 8\nboom_inflater_expected_fields LABEL BYTE\n{maps}ifr_errors LABEL QWORD"
    )?;
    for (name, slot) in CTORS {
        let class = java(catalog, name)?;
        let desc = if name == client_modules::ERRORS[1] {
            "()V"
        } else {
            "(Ljava/lang/String;)V"
        };
        ensure!(
            CALLBACKS[slot] == (name, "<init>", desc, 1),
            "Changed Inflater exception constructor"
        );
        writeln!(
            body,
            " QWORD OFFSET boom_class{class},OFFSET boom_layout{class},OFFSET boom_m{}",
            ids[slot]
        )?;
    }
    body.push_str("ALIGN 16\nclient_crc_table LABEL DWORD\n");
    for i in 0..256 {
        writeln!(body, " DWORD 0{:08X}h", crc_word(i))?;
    }
    // INFL256/2. Decoder storage belongs to client_memory_owner, while
    // lease records remain valid until the final owner close.
    writeln!(
        body,
        ".data
ALIGN 8
PUBLIC {POOL}
{POOL} DWORD 04C464E49h,2
 QWORD OFFSET boom_heap_ptr
 QWORD 9 DUP(0)
 QWORD OFFSET boom_java_platform_properties_pool
 QWORD 0,0,0,OFFSET boom_inflater_owner_records
 DWORD 256,34608,0,0,256,0,0,0
 QWORD 65536,OFFSET boom_inflater_expected_fields,OFFSET boom_java_unsafe_field_pool
 QWORD OFFSET boom_runtime_type_map,OFFSET boom_class{owner}
 QWORD 7 DUP(0)"
    )?;
    for kernel in [
        include_str!("../../native/kernels/deflate_stream_reason64.asm.inc"),
        include_str!("../../native/kernels/zlib_stream_reason64.asm.inc"),
    ] {
        append(
            &mut body,
            &kernel.replace("_stream_reset_reason", "_stream_reset"),
        );
    }
    append(
        &mut body,
        include_str!("../../native/kernels/inflater_rw_owner64.asm.inc"),
    );
    append(&mut body, &id_kernel(owner, int_type)?);
    append(
        &mut body,
        include_str!("../../native/providers/client_zip.asm.inc"),
    );
    let service = context_kernel(
        include_str!("../../native/providers/inflater_rw_service.asm.inc"),
        1,
    )?
    .replace(
        "IFR_THROWABLE_TYPE",
        &format!("boom_t{}", java(catalog, client_winpaths::THROWABLE)?),
    );
    append(&mut body, &service);
    Ok(body)
}

pub(super) fn verify(
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    owners: &BTreeMap<String, usize>,
    ids: &[usize; CALLBACKS.len()],
) -> Result<()> {
    for name in [
        "boom_inflater_owner_open",
        "boom_inflater_owner_close",
        "boom_inflater_owner_records",
        "boom_inflater_owner_acquire",
        "boom_inflater_owner_release",
        "boom_deflate_stream_step_reason",
        "boom_zlib_stream_step_reason",
        "boom_native_memory_span_acquire",
        "boom_native_memory_span_release",
    ] {
        ensure!(defs.contains(name), "Missing ZIP runtime function {name}");
    }
    for api in IMPORTS {
        ensure!(refs.contains(*api), "Missing ZIP platform API {api}");
    }
    for (_, slot) in CTORS {
        ensure!(
            refs.contains(&format!("boom_m{}", ids[slot])),
            "Missing ZIP exception callback {slot}"
        );
    }
    ensure!(
        refs.contains(&format!("boom_layout{}", owners[INFLATER])),
        "Missing Inflater layout"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn zip_methods_match_the_native_operation_tables() {
        for (owner, ops) in [(INFLATER, 0..11), (CRC, 0..3), (ADLER, 3..6)] {
            let actual = SPECS
                .iter()
                .filter(|s| s.0 == owner)
                .map(|s| s.4)
                .collect::<Vec<_>>();
            assert_eq!(actual, ops.collect::<Vec<_>>());
        }
        for (name, slot) in CTORS {
            assert_eq!(CALLBACKS[slot].0, name);
        }
    }
    #[test]
    fn ids_require_the_resolved_int_type_and_preserve_context_metadata() -> Result<()> {
        let k = id_kernel(17, 95)?;
        assert!(k.contains("cmp DWORD PTR [r11+52],96"));
        assert!(k.contains("cmp DWORD PTR [r10+4],INID_UFMP_ABI"));
        assert!(k.contains("lea r10,boom_layout17"));
        assert!(k.contains(
            "cmp DWORD PTR [r10+4],2\n jne ini_unsupported\n cmp QWORD PTR [r10+8],INID_PAYLOAD"
        ));
        assert!(!k.contains("cmp QWORD PTR [rbx+24],0"));
        assert_eq!(k.matches("cmp QWORD PTR [rbx+16],0").count(), 3);
        Ok(())
    }
    #[test]
    fn crc_table_uses_the_reflected_zip_polynomial() {
        let mut c = u32::MAX;
        for &b in b"123456789" {
            c = (c >> 8) ^ crc_word((c ^ b as u32) & 255);
        }
        assert_eq!(!c, 0xcbf43926);
    }
}
