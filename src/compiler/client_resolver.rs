//! Bind the two Windows forward resolvers to the Java 21 client image.
//! The native callback constructs real Java address arrays or throws through
//! the original exception constructors. Hostnames are never compile inputs.
use super::{
    batch_literals, batch_metadata,
    client_inet::{self as inet, BASE_FIELDS, IPV6_FIELDS},
    client_process::{CALLBACKS as JAVA, java},
    inet_address::{HOLDER, IPV4, IPV6, IPV6_HOLDER, OWNER},
    original_replay::ReplaySession,
    symbolic::{Constant, JavaType},
};
use crate::bytecode::ClassArchives;
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeSet, fmt::Write as _};

pub(super) const POOL: &str = "boom_inet_resolver_managed_pool";
pub(super) const SERVICE: &str = "boom_inet_resolver_managed_service";
pub(super) const DRAIN: &str = "boom_inet_resolver_drain_resources";
pub(super) const RESOURCES: &str = "boom_inet_resolver_native_resources";
pub(super) const UNKNOWN: &str = "java/net/UnknownHostException";
pub(super) const CALLBACKS: std::ops::Range<usize> = 57..62;
pub(super) const EXCEPTIONS: [usize; 3] = [20, 21, 35];
const POLICY: &str = "java/net/spi/InetAddressResolver$LookupPolicy";
const BITS: [&str; 4] = ["IPV4", "IPV6", "IPV4_FIRST", "IPV6_FIRST"];
const RECORDS: [(&str, usize); 6] = [
    (IPV4, 57),
    (IPV6, 58),
    (super::client_files::NULL, EXCEPTIONS[0]),
    (super::client_modules::ERRORS[1], EXCEPTIONS[1]),
    (super::client_perf::OOM, EXCEPTIONS[2]),
    (UNKNOWN, 59),
];

fn flags(out: &mut String, values: [i32; 4]) -> Result<()> {
    let mut used = 0;
    for (key, value) in BITS.into_iter().zip(values) {
        ensure!(
            value > 0 && (value as u32).is_power_of_two() && used & value == 0,
            "Invalid address policy bit {key}"
        );
        used |= value;
        writeln!(out, "DNSQ_{key} EQU {value}")?;
    }
    Ok(())
}

fn policy(out: &mut String, s: &ReplaySession<'_>) -> Result<()> {
    let cid = java(s.catalog(), POLICY)?;
    let mut values = [0; 4];
    s.visit_classes(
        &BTreeSet::from([cid]),
        &ClassArchives::default(),
        |class, _| {
            ensure!(
                class.name == POLICY && class.class_id == cid,
                "Incorrect lookup policy"
            );
            for (key, slot) in BITS.into_iter().zip(&mut values) {
                let mut matches = class.fields.iter().filter(|f| f.name == key);
                let f = matches
                    .next()
                    .with_context(|| format!("Missing lookup policy field {key}"))?;
                ensure!(
                    matches.next().is_none() && f.descriptor == "I" && f.access == 0x19,
                    "Invalid lookup policy field {key}"
                );
                let Some(Constant::Int(value)) =
                    f.constant_value.and_then(|i| class.constants.get(&i))
                else {
                    anyhow::bail!("Missing lookup policy constant {key}")
                };
                *slot = *value;
            }
            Ok(())
        },
    )?;
    flags(out, values)
}

// The hostname service and resolver live in the same object. Reuse the
// checked heap, Java callback and JNU helpers instead of duplicating them.
pub(super) fn kernels(out: &mut String) -> Result<()> {
    let source = include_str!("../../native/providers/network_interface_init.asm.inc");
    let (_, init) = source
        .split_once("boom_network_inet_prepare PROC FRAME")
        .context("Missing address preparation")?;
    let (body, _) = init
        .split_once("boom_network_inet_prepare ENDP")
        .context("Changed address preparation")?;
    writeln!(
        out,
        ".code\nboom_network_inet_prepare PROC FRAME{body}boom_network_inet_prepare ENDP"
    )?;
    for source in [
        include_str!("../../native/providers/inet_resolver_query.asm.inc"),
        include_str!("../../native/providers/inet_resolver_managed.asm.inc"),
    ] {
        for line in source.lines() {
            // The shared process unit provides heap and error imports.
            if line.starts_with("EXTERN ")
                || line.starts_with("PUBLIC boom_inet_resolver_") && !line.ends_with(RESOURCES)
            {
                continue;
            }
            let line = line
                .replace("dnsx_utf8", "hnam_utf8_wide")
                .replace("dnsx_", "hnam_");
            writeln!(out, "{line}")?;
        }
    }
    Ok(())
}

pub(super) fn append(
    out: &mut String,
    s: &ReplaySession<'_>,
    types: &batch_metadata::Summary,
    strings: &batch_literals::Summary,
    ids: &[usize; JAVA.len()],
) -> Result<()> {
    let c = s.catalog();
    policy(out, s)?;
    let throwable = java(c, "java/lang/Throwable")?;
    let array =
        s.universe()
            .array_id(c, "bootstrap", &JavaType::field("[Ljava/net/InetAddress;")?)?;
    ensure!(
        !types.omitted_arrays.contains(&array) && !types.omitted_classes.contains(&throwable),
        "Missing address array or Throwable type"
    );
    let holder = java(c, HOLDER)?;
    let holder6 = java(c, IPV6_HOLDER)?;
    let mut offsets = Vec::new();
    for (key, f) in [
        ("HOLDER", BASE_FIELDS[0]),
        ("ORIGINAL_NAME", BASE_FIELDS[4]),
        ("HOST_NAME", BASE_FIELDS[3]),
        ("ADDRESS", BASE_FIELDS[1]),
        ("FAMILY", BASE_FIELDS[2]),
        ("HOLDER6", IPV6_FIELDS[0]),
        ("IP", IPV6_FIELDS[1]),
        ("SCOPE", IPV6_FIELDS[2]),
        ("SCOPE_SET", IPV6_FIELDS[3]),
    ] {
        let off = f.offset(s)?;
        writeln!(out, "DNSM_{key} EQU {off}")?;
        offsets.push(off.to_string());
    }
    writeln!(out, ".const\nALIGN 8\nresolver_stages LABEL BYTE")?;
    for (owner, other, family, cache) in [
        (OWNER, HOLDER, 0, "boom_inet_cache"),
        (IPV4, IPV4, 4, "boom_inet4_cache"),
        (IPV6, IPV6_HOLDER, 6, "boom_inet6_cache"),
    ] {
        let a = java(c, owner)?;
        let b = java(c, other)?;
        writeln!(
            out,
            " QWORD OFFSET boom_class{a},OFFSET boom_class{b},OFFSET {cache}\n DWORD {family},0"
        )?;
    }
    let shape = &strings.source_layout;
    let string = shape.class_id;
    let [_, ctor, charset, encoding] = ids[inet::CALLBACKS] else {
        anyhow::bail!("Changed JNU callback count")
    };
    let [_, _, _, get_bytes, concat] = ids[CALLBACKS] else {
        anyhow::bail!("Changed resolver callback count")
    };
    let coder = shape.coder_offset;
    let size = shape.payload_bytes;
    let compact = u32::from(strings.compact_strings);
    writeln!(out,"resolver_codec DWORD 04D414E48h,1,128,256
 QWORD OFFSET boom_heap_ptr,OFFSET boom_builtin_net_pool,OFFSET boom_layout{string},OFFSET boom_class{string}
 QWORD OFFSET boom_m{ctor},OFFSET boom_m{encoding},OFFSET boom_m{charset},OFFSET hnam_encodings
 DWORD 8,0,{coder},{size}
 DWORD {compact},264
 QWORD 0
 DWORD 5,0
 QWORD 0
PUBLIC {POOL}
{POOL} DWORD 04D534E44h,1,320,0
 QWORD OFFSET boom_heap_ptr,OFFSET boom_builtin_net_pool,OFFSET resolver_codec,OFFSET boom_runtime_type_map,OFFSET boom_t{throwable},OFFSET boom_t{array}
 QWORD OFFSET boom_m{get_bytes},OFFSET boom_m{concat},OFFSET boom_layout{holder},OFFSET boom_layout{holder6}")?;
    for (i, (name, slot)) in RECORDS.into_iter().enumerate() {
        let cid = java(c, name)?;
        let (desc, access) = if i < 2 {
            ("()V", 0)
        } else {
            ("(Ljava/lang/String;)V", 1)
        };
        ensure!(
            JAVA[slot] == (name, "<init>", desc, access) && !types.omitted_classes.contains(&cid),
            "Changed resolver constructor {name}"
        );
        let uid = ids[slot];
        writeln!(
            out,
            " QWORD OFFSET boom_class{cid},OFFSET boom_layout{cid},OFFSET boom_m{uid}"
        )?;
    }
    writeln!(
        out,
        " DWORD {},0\n QWORD OFFSET resolver_stages,OFFSET {RESOURCES},OFFSET boom_network_inet_prepare,0,0",
        offsets.join(",")
    )?;
    kernels(out)
}

pub(super) fn verify(defs: &BTreeSet<String>, refs: &BTreeSet<String>) -> Result<()> {
    for symbol in [
        POOL,
        SERVICE,
        RESOURCES,
        DRAIN,
        "boom_network_inet_prepare",
        "boom_inet_resolver_query",
        "boom_inet_resolver_release",
    ] {
        ensure!(defs.contains(symbol), "Missing resolver export {symbol}");
    }
    for symbol in [
        "boom_runtime_type_map",
        "boom_exception_set32",
        "boom_heap_alloc",
        "boom_heap_contains",
        "boom_object_new",
        "boom_object_check",
        "boom_class_ensure32",
    ] {
        ensure!(
            refs.contains(symbol),
            "Missing resolver dependency {symbol}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy_flags_follow_distinct_nonzero_class_constants() -> Result<()> {
        let mut text = String::new();
        flags(&mut text, [8, 2, 4, 1])?;
        assert!(text.contains("DNSQ_IPV4 EQU 8\n") && text.contains("DNSQ_IPV6_FIRST EQU 1\n"));
        for bad in [[1, 1, 4, 8], [1, 2, 3, 8], [1, 0, 4, 8], [1, 2, 4, -1]] {
            assert!(flags(&mut String::new(), bad).is_err());
        }
        Ok(())
    }
    #[test]
    fn resolver_uses_the_address_stages_and_shared_hostname_helpers() -> Result<()> {
        let mut text = String::new();
        kernels(&mut text)?;
        assert!(text.contains("call hnam_encoding\n") && text.contains("call hnam_string\n"));
        assert!(text.contains("lea r8,hnam_utf8_wide\n"));
        assert!(!text.contains("boom_network_interface_init PROC"));
        assert_eq!(text.matches("call getaddrinfo\n").count(), 1);
        assert_eq!(text.matches("call freeaddrinfo\n").count(), 1);
        // A failed lookup releases its own temporary rows. On success the
        // managed owner releases the rows after constructing the Java array.
        let (query, managed) = text
            .split_once("boom_inet_resolver_query ENDP")
            .context("Missing query body")?;
        assert_eq!(
            query.matches("call boom_inet_resolver_release\n").count(),
            1
        );
        assert_eq!(
            managed.matches("call boom_inet_resolver_release\n").count(),
            1
        );
        assert!(text.contains("PUBLIC boom_inet_resolver_native_resources\n"));
        Ok(())
    }
}
