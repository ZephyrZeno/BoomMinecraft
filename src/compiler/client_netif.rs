//! Windows interface snapshots and property queries share the client's
//! process heap, address caches, Java constructors and Winsock lifetime.
use super::{
    batch_metadata,
    client_inet::{BASE_FIELDS, BINDING, INTERFACE, IPV6_FIELDS},
    client_process::{CALLBACKS as JAVA, java},
    inet_address::{HOLDER, IPV4, IPV6, IPV6_HOLDER, OWNER},
    original_replay::ReplaySession,
    symbolic::JavaType,
};
use anyhow::{Result, ensure};
use std::{collections::BTreeSet, fmt::Write as _};

pub(super) const SOCKET_ERROR: &str = "java/net/SocketException";
pub(super) const CALLBACKS: std::ops::Range<usize> = 66..69;
pub(super) const OBJECTS: &str = "boom_network_objects_pool";
pub(super) const PROPERTIES: &str = "boom_network_properties_pool";
pub(super) const ALL: &str = "boom_network_interface_get_all";
pub(super) const PROPERTY: &str = "boom_network_interface_property";

const LABELS: [&str; 6] = [
    "libnet lease",
    "GetIfTable2",
    "GetUnicastIpAddressTable",
    "GetAnycastIpAddressTable",
    "ConvertInterfaceLuidToNameW",
    "ConvertLengthToIpv4Mask",
];

fn error_labels(out: &mut String, name: &str, labels: &[&str; 6]) -> Result<()> {
    for (i, label) in labels.iter().enumerate() {
        let units: Vec<_> = label.encode_utf16().map(|c| c.to_string()).collect();
        writeln!(out, "{name}_api{i} WORD {}", units.join(","))?;
    }
    writeln!(out, "ALIGN 8\n{name}_labels LABEL BYTE")?;
    for (i, label) in labels.iter().enumerate() {
        writeln!(
            out,
            " QWORD OFFSET {name}_api{i}\n DWORD {},0",
            label.encode_utf16().count()
        )?;
    }
    Ok(())
}

pub(super) fn kernels(out: &mut String) -> Result<()> {
    writeln!(
        out,
        "{}",
        include_str!("../../native/kernels/client_interface_abi.asm.inc")
    )?;
    for module in [
        include_str!("../../native/providers/network_interface_snapshot.asm.inc"),
        include_str!("../../native/providers/network_interface_objects.asm.inc"),
        include_str!("../../native/providers/network_interface_properties.asm.inc"),
    ] {
        for line in module
            .lines()
            .filter(|l| !l.starts_with("EXTERN ") && !l.starts_with("PUBLIC "))
        {
            // One process object can call the same private SocketException helper directly.
            writeln!(
                out,
                "{}",
                line.replace("boom_network_interface_os_error", "nijo_os_error")
            )?;
        }
    }
    Ok(())
}

pub(super) fn append(
    out: &mut String,
    s: &ReplaySession<'_>,
    types: &batch_metadata::Summary,
    ids: &[usize; JAVA.len()],
) -> Result<()> {
    let c = s.catalog();
    let holder = java(c, HOLDER)?;
    let holder6 = java(c, IPV6_HOLDER)?;
    let throwable = java(c, "java/lang/Throwable")?;
    let mut arrays = Vec::new();
    for name in [INTERFACE, OWNER, BINDING] {
        let ty = JavaType::field(&format!("[L{name};"))?;
        let id = s.universe().array_id(c, "bootstrap", &ty)?;
        ensure!(
            !types.omitted_arrays.contains(&id),
            "Missing interface array {name}"
        );
        arrays.push(format!("OFFSET boom_t{id}"));
    }
    for cid in [holder, holder6, throwable] {
        ensure!(
            !types.omitted_classes.contains(&cid),
            "Missing interface support class"
        );
    }
    let v4 = java(c, IPV4)?;
    let v6 = java(c, IPV6)?;
    let parent = BASE_FIELDS[0];
    let off = parent.receiver_offset(s, v4)?;
    ensure!(
        off == parent.receiver_offset(s, v6)? && off == parent.offset(s)?,
        "Inconsistent address holder layout"
    );
    writeln!(out, "NIJ_INET_HOLDER EQU {off}")?;
    for (name, field) in [
        ("HOLDER_ADDRESS", BASE_FIELDS[1]),
        ("HOLDER_FAMILY", BASE_FIELDS[2]),
        ("INET6_HOLDER", IPV6_FIELDS[0]),
        ("HOLDER6_IP", IPV6_FIELDS[1]),
        ("HOLDER6_SCOPE", IPV6_FIELDS[2]),
        ("HOLDER6_SCOPE_SET", IPV6_FIELDS[3]),
        ("HOLDER6_SCOPE_IF", IPV6_FIELDS[4]),
    ] {
        writeln!(out, "NIJ_{name} EQU {}", field.offset(s)?)?;
    }
    let mut records = String::new();
    for (owner, slot) in [
        (INTERFACE, 66),
        (BINDING, 67),
        (IPV4, 57),
        (IPV6, 58),
        (SOCKET_ERROR, 68),
    ] {
        let cid = java(c, owner)?;
        let (desc, access) = if owner == SOCKET_ERROR {
            ("(Ljava/lang/String;)V", 1)
        } else {
            ("()V", 0)
        };
        ensure!(
            JAVA[slot] == (owner, "<init>", desc, access) && !types.omitted_classes.contains(&cid),
            "Changed network constructor {owner}"
        );
        writeln!(
            records,
            " QWORD OFFSET boom_class{cid},OFFSET boom_layout{cid},OFFSET boom_m{}",
            ids[slot]
        )?;
    }
    let mut properties = ["GetIfEntry2"; 6];
    properties[0] = LABELS[0];
    writeln!(out, ".const\nALIGN 8")?;
    for (pool, magic, count, labels) in [
        (OBJECTS, "04F4A494Eh", 1, &LABELS),
        (PROPERTIES, "05050494Eh", 6, &properties),
    ] {
        error_labels(out, pool, labels)?;
        writeln!(out,"PUBLIC {pool}
{pool} DWORD {magic},1,240,{count}
 QWORD OFFSET boom_heap_ptr,OFFSET boom_builtin_net_pool,OFFSET boom_java_platform_properties_pool,OFFSET boom_runtime_type_map,OFFSET boom_t{throwable},OFFSET boom_network_init_ready
{records} QWORD {}
 QWORD OFFSET boom_layout{holder},OFFSET boom_layout{holder6},OFFSET {pool}_labels,0",arrays.join(","))?;
    }
    kernels(out)
}

pub(super) fn verify(defs: &BTreeSet<String>, refs: &BTreeSet<String>) -> Result<()> {
    for name in [
        "boom_netif_snapshot_open",
        "boom_netif_snapshot_close",
        "boom_netif_snapshot_interface",
        "boom_netif_snapshot_addresses",
        "boom_netif_snapshot_address_count",
        "boom_netif_snapshot_address",
        "boom_builtin_net_platform_acquire",
        "boom_builtin_net_platform_release",
    ] {
        ensure!(
            defs.contains(name),
            "Missing network snapshot dependency {name}"
        );
    }
    ensure!(
        refs.contains("boom_java_platform_properties_pool")
            && refs.contains("boom_java_property_copy"),
        "Missing network String support"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn network_services_keep_the_shared_socket_exception_path() -> Result<()> {
        let mut text = String::new();
        kernels(&mut text)?;
        assert!(text.contains("nijo_os_error PROC PRIVATE FRAME"));
        assert_eq!(text.matches("call nijo_os_error").count(), 2);
        assert!(!text.contains("boom_network_interface_os_error"));
        for name in [ALL, PROPERTY] {
            assert_eq!(text.matches(&format!("{name} PROC FRAME")).count(), 1);
        }
        for name in [
            "GetIfTable2",
            "GetIfEntry2",
            "FreeMibTable",
            "ConvertLengthToIpv4Mask",
        ] {
            assert!(text.contains(&format!("call {name}\n")));
        }
        Ok(())
    }
}
