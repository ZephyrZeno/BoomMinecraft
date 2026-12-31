//! Registration of the six pinned java.base Perf methods, backed by the same
//! writable native memory as their DirectByteBuffer views.
use super::{
    batch_class_bootstrap::Method,
    client_files,
    client_jimage::{self as image, append},
    client_modules,
    client_process::{CALLBACKS, Field, java},
    client_winpaths,
    original_replay::ReplaySession,
};
use anyhow::{Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

pub(super) const OWNER: &str = "jdk/internal/perf/Perf";
pub(super) const OOM: &str = "java/lang/OutOfMemoryError";
pub(super) const BUFFER_CTOR: &str = "(JILjava/lang/Object;Ljava/lang/foreign/MemorySegment;)V";
pub(super) const SERVICE: (&str, &str) = ("boom_provider_perf_pool", "boom_provider_perf_service");
pub(super) const IMPORTS: &[&str] = &[
    "QueryPerformanceCounter",
    "QueryPerformanceFrequency",
    "GetCurrentProcessId",
];
pub(super) const SPECS: [(&str, &str, &str, u16, u32); 7] = [
    (OWNER, "registerNatives", "()V", 0x10a, 0),
    (OWNER, "attach0", "(I)Ljava/nio/ByteBuffer;", 0x102, 1),
    (OWNER, "detach", "(Ljava/nio/ByteBuffer;)V", 0x102, 2),
    (
        OWNER,
        "createLong",
        "(Ljava/lang/String;IIJ)Ljava/nio/ByteBuffer;",
        0x101,
        3,
    ),
    (
        OWNER,
        "createByteArray",
        "(Ljava/lang/String;II[BI)Ljava/nio/ByteBuffer;",
        0x101,
        4,
    ),
    (OWNER, "highResCounter", "()J", 0x101, 5),
    (OWNER, "highResFrequency", "()J", 0x101, 6),
];
const BACKENDS: [&str; 6] = [
    "perf_attach",
    "perf_detach",
    "perf_create_long",
    "perf_create_bytes",
    "perf_high_counter",
    "perf_high_frequency",
];

fn literal(body: &mut String, label: &str, value: &str) -> Result<(usize, u32)> {
    write!(body, "{label} WORD ")?;
    let mut hash = 0u32;
    let mut len = 0;
    for unit in value.encode_utf16() {
        write!(body, "{unit},")?;
        len += 1;
        hash = hash.wrapping_mul(31).wrapping_add(u32::from(unit));
    }
    writeln!(body, "0")?;
    Ok((len, hash))
}

fn registration(owner: usize, methods: &[Method]) -> Result<String> {
    let mut declared = methods.iter().filter(|m| m.class_id == owner);
    let mut body = String::from(
        "CLIENT_PERF_DATA EQU 1\n.const\nALIGN 8\nperf_expected_backends QWORD OFFSET ",
    );
    body.push_str(&BACKENDS.join(",OFFSET "));
    body.push('\n');
    let mut rows = String::new();
    for (i, (_, name, desc, access, operation)) in SPECS.into_iter().enumerate() {
        let m = declared
            .next()
            .ok_or_else(|| anyhow::anyhow!("Missing Perf.{name}"))?;
        ensure!(
            m.name == name
                && m.descriptor == desc
                && m.access == access
                && m.operation == operation
                && operation as usize == i,
            "Changed Perf native registration for {name}"
        );
        if i == 0 {
            continue;
        }
        let slot = i - 1;
        let (nl, nh) = literal(&mut body, &format!("perf_registered_name{slot}"), name)?;
        let (dl, dh) = literal(
            &mut body,
            &format!("perf_registered_descriptor{slot}"),
            desc,
        )?;
        let id = m.method;
        let backend = BACKENDS[slot];
        writeln!(rows," DWORD {id},{owner},{access},32
 QWORD OFFSET boom_trace_method{id},OFFSET boom_class{owner},OFFSET {backend},OFFSET perf_registered_name{slot},OFFSET perf_registered_descriptor{slot}
 DWORD {nl},{dl},{nh},{dh},{operation},0")?;
    }
    ensure!(declared.next().is_none(), "Unexpected extra Perf native");
    for (key, kind) in [("long", "Long"), ("bytes", "ByteArray")] {
        let (len, _) = literal(
            &mut body,
            &format!("perf_duplicate_{key}"),
            &format!("Perf{kind} name already exists"),
        )?;
        writeln!(
            body,
            "PERF_DUP_{}_LENGTH EQU {len}",
            key.to_ascii_uppercase()
        )?;
    }
    writeln!(
        body,
        "ALIGN 8
perf_registration_rows LABEL BYTE
{rows}.data
ALIGN 8
PUBLIC boom_provider_perf_pool
boom_provider_perf_pool LABEL BYTE
 DWORD 046524550h,1,256,0,0,0,0,0
 QWORD 0,0,0,0,0,0,0
 DWORD 0,1024
 QWORD OFFSET perf_registration_rows,OFFSET boom_class{owner}
 QWORD 6 DUP(0)
 QWORD 7 DUP(0)
 DWORD 0,0
 QWORD 0,OFFSET perf_requests
 DWORD 256,6144
 QWORD 0
ALIGN 8
perf_requests BYTE 1572864 DUP(0)
ALIGN 8
perf_counter_names BYTE 2097152 DUP(0)
ALIGN 8
perf_counter_info BYTE 32768 DUP(0)"
    )?;
    Ok(body)
}

pub(super) fn emit(
    s: &ReplaySession<'_>,
    methods: &[Method],
    ids: &[usize; CALLBACKS.len()],
) -> Result<String> {
    let c = s.catalog();
    let owner = java(c, OWNER)?;
    let buffer = java(c, image::DIRECT)?;
    ensure!(
        c.nodes[owner]
            .methods
            .iter()
            .filter(|m| m.access & 0x100 != 0)
            .count()
            == SPECS.len(),
        "Changed Perf native domain"
    );
    let mut body = registration(owner, methods)?;
    for name in IMPORTS {
        writeln!(body, "EXTERN {name}:PROC")?;
    }
    for (name, desc, access) in [("address", "J", 0), ("capacity", "I", 0x12)] {
        let f = Field {
            owner: "java/nio/Buffer",
            name,
            desc,
            access,
        };
        writeln!(
            body,
            "PERF_BUFFER_{} EQU {}",
            name.to_ascii_uppercase(),
            f.receiver_offset(s, buffer)?
        )?;
    }
    let raw = include_str!("../../native/providers/perf_self.asm.inc").replace("\r\n", "\n");
    let legacy = " cmp QWORD PTR [rbx+24],0\n jne psvc_zero\n";
    ensure!(
        raw.matches(legacy).count() == 1
            && raw.contains(" cmp QWORD PTR [rbx+16],0\n jne psvc_zero\n"),
        "Unexpected Perf context guards"
    );
    let mut asm = raw
        .replace(legacy, "")
        .replace("boom_main_native_memory_owner", "client_memory_owner")
        .replace("PERF_CLASS_ID", &owner.to_string())
        .replace("PERF_CLASS", &format!("boom_class{owner}"))
        .replace(
            "PERF_STRING_LAYOUT",
            &format!("boom_layout{}", java(c, "java/lang/String")?),
        )
        .replace("PERF_STRING_CHARS", &format!("boom_m{}", ids[17]))
        .replace(
            "PERF_THROWABLE_TYPE",
            &format!("boom_t{}", java(c, client_winpaths::THROWABLE)?),
        )
        .replace("PERF_IAE_MESSAGE_CTOR", &format!("boom_m{}", ids[21]));
    for (key, name, slot) in [
        ("BUFFER", image::DIRECT, 31),
        ("IAE", client_modules::ERRORS[1], 32),
        ("NPE", client_files::NULL, 29),
        ("OOME", OOM, 33),
    ] {
        let id = java(c, name)?;
        ensure!(
            CALLBACKS[slot].0 == name && CALLBACKS[slot].1 == "<init>",
            "Changed Perf callback for {name}"
        );
        asm = asm
            .replace(&format!("PERF_{key}_CLASS"), &format!("boom_class{id}"))
            .replace(&format!("PERF_{key}_LAYOUT"), &format!("boom_layout{id}"))
            .replace(&format!("PERF_{key}_CTOR"), &format!("boom_m{}", ids[slot]));
    }
    append(&mut body, &asm);
    Ok(body)
}

pub(super) fn verify(
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    owners: &BTreeMap<String, usize>,
    ids: &[usize; CALLBACKS.len()],
) -> Result<()> {
    for name in [
        "boom_perf_owner_open",
        "boom_perf_owner_close",
        "boom_native_memory_service",
        "boom_primitive_heap_span",
    ] {
        ensure!(defs.contains(name), "Missing Perf service {name}");
    }
    for name in IMPORTS {
        ensure!(refs.contains(*name), "Missing Perf platform API {name}");
    }
    for slot in [17, 21, 29, 31, 32, 33] {
        ensure!(
            refs.contains(&format!("boom_m{}", ids[slot])),
            "Missing Perf callback {slot}"
        );
    }
    ensure!(
        refs.contains(&format!("boom_class{}", owners[OWNER]))
            && refs.contains(&format!("boom_layout{}", owners[image::DIRECT])),
        "Missing Perf metadata"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registration_hash_counts_utf16_code_units() -> Result<()> {
        let mut text = String::new();
        let (len, hash) = literal(&mut text, "n", "a😀")?;
        assert_eq!(len, 3);
        assert_eq!(hash, (97 * 31 + 55357) * 31 + 56832);
        assert_eq!(text, "n WORD 97,55357,56832,0\n");
        Ok(())
    }
    #[test]
    fn all_perf_natives_have_separate_frame_and_backend_rows() -> Result<()> {
        let mut methods: Vec<_> = SPECS
            .iter()
            .enumerate()
            .map(|(i, &(_, n, d, a, op))| Method {
                method: i + 203,
                class_id: 101,
                class_sha256: "a".repeat(64),
                name: n.into(),
                descriptor: d.into(),
                access: a,
                operation: op,
                assembly_unit: 0,
            })
            .collect();
        let asm = registration(101, &methods)?;
        assert_eq!(asm.matches("OFFSET boom_trace_method").count(), 6);
        assert!(!asm.contains("boom_trace_method203"));
        for b in BACKENDS {
            assert_eq!(asm.matches(&format!("OFFSET {b}")).count(), 2);
        }
        methods.swap(3, 4);
        assert!(registration(101, &methods).is_err());
        Ok(())
    }
}
