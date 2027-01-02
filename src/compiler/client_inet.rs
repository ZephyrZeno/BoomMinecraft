//! Bootstrap address metadata and the client-owned Winsock lifetime.
//! All class, field and method identities come from the current replay session.
use super::{
    batch_literals, client_netif as netif,
    client_process::{Field, Spec, java},
    inet_address::{HOLDER, IPV4, IPV6, IPV6_HOLDER, OWNER},
    original_replay::ReplaySession,
};
use crate::bytecode::ClassArchives;
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeSet, fmt::Write as _};

pub(super) const INTERFACE: &str = "java/net/NetworkInterface";
pub(super) const BINDING: &str = "java/net/InterfaceAddress";
pub(super) const IMPL4: &str = "java/net/Inet4AddressImpl";
pub(super) const IMPL6: &str = "java/net/Inet6AddressImpl";
pub(super) const IMPORTS: [&str; 16] = [
    "GetIfTable2",
    "GetUnicastIpAddressTable",
    "GetAnycastIpAddressTable",
    "FreeMibTable",
    "ConvertInterfaceLuidToNameW",
    "ConvertLengthToIpv4Mask",
    "GetIfEntry2",
    "WSAStartup",
    "WSACleanup",
    "WSAGetLastError",
    "socket",
    "closesocket",
    "gethostname",
    "getaddrinfo",
    "freeaddrinfo",
    "FormatMessageW",
];
pub(super) const SPECS: [Spec; 17] = [
    (
        INTERFACE,
        "getAll",
        "()[Ljava/net/NetworkInterface;",
        0x10a,
        0,
    ),
    (INTERFACE, "isUp0", "(Ljava/lang/String;I)Z", 0x10a, 0),
    (INTERFACE, "isP2P0", "(Ljava/lang/String;I)Z", 0x10a, 1),
    (INTERFACE, "isLoopback0", "(Ljava/lang/String;I)Z", 0x10a, 2),
    (
        INTERFACE,
        "getMacAddr0",
        "([BLjava/lang/String;I)[B",
        0x10a,
        3,
    ),
    (INTERFACE, "getMTU0", "(Ljava/lang/String;I)I", 0x10a, 4),
    (
        INTERFACE,
        "supportsMulticast0",
        "(Ljava/lang/String;I)Z",
        0x10a,
        5,
    ),
    (INTERFACE, "init", "()V", 0x10a, 0),
    (OWNER, "init", "()V", 0x10a, 0),
    (IPV4, "init", "()V", 0x10a, 0),
    (IPV6, "init", "()V", 0x10a, 0),
    (OWNER, "isIPv4Available", "()Z", 0x10a, 0),
    (OWNER, "isIPv6Supported", "()Z", 0x10a, 1),
    (IMPL4, "getLocalHostName", "()Ljava/lang/String;", 0x101, 0),
    (IMPL6, "getLocalHostName", "()Ljava/lang/String;", 0x101, 1),
    (
        IMPL4,
        "lookupAllHostAddr",
        "(Ljava/lang/String;)[Ljava/net/InetAddress;",
        0x102,
        0,
    ),
    (
        IMPL6,
        "lookupAllHostAddr",
        "(Ljava/lang/String;I)[Ljava/net/InetAddress;",
        0x102,
        1,
    ),
];
pub(super) const CALLBACKS: std::ops::Range<usize> = 53..57;

pub(super) fn binding(owner: &str, name: &str) -> Result<(&'static str, &'static str)> {
    Ok(match (owner, name) {
        (INTERFACE, "getAll") => (netif::OBJECTS, netif::ALL),
        (
            INTERFACE,
            "isUp0" | "isP2P0" | "isLoopback0" | "getMacAddr0" | "getMTU0" | "supportsMulticast0",
        ) => (netif::PROPERTIES, netif::PROPERTY),
        (INTERFACE, "init") => ("boom_network_init_pool", "boom_network_interface_init"),
        (OWNER, "init") => ("boom_client_inet_pool", "boom_client_inet_init"),
        (IPV4, "init") => ("boom_inet4_cache", "boom_inet_address_init"),
        (IPV6, "init") => ("boom_inet6_cache", "boom_inet_address_init"),
        (OWNER, "isIPv4Available" | "isIPv6Supported") => (
            "boom_inet_availability_pool",
            "boom_inet_availability_query",
        ),
        (IMPL4 | IMPL6, "getLocalHostName") => (
            "boom_inet_local_hostname_pool",
            "boom_inet_local_hostname_service",
        ),
        (IMPL4 | IMPL6, "lookupAllHostAddr") => (
            super::client_resolver::POOL,
            super::client_resolver::SERVICE,
        ),
        _ => anyhow::bail!("Unknown network native {owner}.{name}"),
    })
}

pub(super) const BASE_FIELDS: [Field; 5] = [
    Field {
        owner: OWNER,
        name: "holder",
        desc: "Ljava/net/InetAddress$InetAddressHolder;",
        access: 0x90,
    },
    Field {
        owner: HOLDER,
        name: "address",
        desc: "I",
        access: 0,
    },
    Field {
        owner: HOLDER,
        name: "family",
        desc: "I",
        access: 0,
    },
    Field {
        owner: HOLDER,
        name: "hostName",
        desc: "Ljava/lang/String;",
        access: 0,
    },
    Field {
        owner: HOLDER,
        name: "originalHostName",
        desc: "Ljava/lang/String;",
        access: 0,
    },
];
pub(super) const IPV6_FIELDS: [Field; 5] = [
    Field {
        owner: IPV6,
        name: "holder6",
        desc: "Ljava/net/Inet6Address$Inet6AddressHolder;",
        access: 0x92,
    },
    Field {
        owner: IPV6_HOLDER,
        name: "ipaddress",
        desc: "[B",
        access: 0,
    },
    Field {
        owner: IPV6_HOLDER,
        name: "scope_id",
        desc: "I",
        access: 0,
    },
    Field {
        owner: IPV6_HOLDER,
        name: "scope_id_set",
        desc: "Z",
        access: 0,
    },
    Field {
        owner: IPV6_HOLDER,
        name: "scope_ifname",
        desc: "Ljava/net/NetworkInterface;",
        access: 0,
    },
];
const PREFERENCE: Field = Field {
    owner: OWNER,
    name: "PREFER_IPV4_STACK_VALUE",
    desc: "Ljava/lang/String;",
    access: 0x1a,
};

// IADR points straight at the pinned class, type and object descriptors used
// by the rest of the client. Looking up a constructor never invokes it.
fn cache(out: &mut String, s: &ReplaySession<'_>, owner: &str) -> Result<()> {
    let (family, holder, tag, fields): (u32, _, _, &[Field]) = match owner {
        OWNER => (0, HOLDER, "boom_inet", &BASE_FIELDS),
        IPV4 => (4, IPV4, "boom_inet4", &[]),
        IPV6 => (6, IPV6_HOLDER, "boom_inet6", &IPV6_FIELDS),
        _ => anyhow::bail!("Unexpected InetAddress family"),
    };
    let c = s.catalog();
    let id = java(c, owner)?;
    let other = java(c, holder)?;
    let object = java(c, "java/lang/Object")?;
    let base = java(c, OWNER)?;
    ensure!(
        c.nodes[id].superclass == Some(if family == 0 { object } else { base }),
        "Changed InetAddress parent"
    );
    if other != id {
        let h = &c.nodes[other];
        ensure!(
            h.access == 0x20
                && h.superclass == Some(object)
                && !h.methods.iter().any(|m| m.name == "<clinit>"),
            "Address holder requires initialization"
        );
    }
    for cid in [id, other] {
        let l = &s.layouts()[cid];
        ensure!(
            l.diagnostic.is_none()
                && l.source_sha256 == c.nodes[cid].origin.sha256
                && l.candidate.as_ref().is_some_and(|o| o.class == cid),
            "Missing InetAddress layout"
        );
    }
    let mut constructor = String::from("0");
    if family != 0 {
        let mut ms = c.nodes[id]
            .methods
            .iter()
            .enumerate()
            .filter(|(_, m)| m.name == "<init>" && m.descriptor == "()V");
        let (slot, m) = ms.next().context("Missing InetAddress constructor")?;
        ensure!(
            ms.next().is_none() && m.access == 0 && slot < 65535,
            "Changed InetAddress constructor"
        );
        writeln!(
            out,
            ".const\nALIGN 8\n{tag}_constructor DWORD 044494D4Ah,1\n QWORD OFFSET boom_t{id}\n DWORD {slot},0\n QWORD 0"
        )?;
        constructor = format!("OFFSET {tag}_constructor");
    }
    let mut rows = String::from("0");
    if !fields.is_empty() {
        rows = format!("OFFSET {tag}_rows");
        writeln!(out, ".const\nALIGN 8\n{tag}_rows LABEL BYTE")?;
        for &f in fields {
            let (cid, idx) = f.member(c)?;
            ensure!(cid == id || cid == other, "Wrong network field owner");
            let offset = f.offset(s)?;
            let width = super::hierarchy::storage_bytes(f.desc)?;
            let reference = u32::from(f.desc.starts_with(['L', '[']));
            writeln!(
                out,
                " DWORD {},{width}\n QWORD {offset}\n DWORD {idx},{reference}",
                u32::from(cid != id)
            )?;
        }
    }
    let abi = if family == 0 { 1 } else { 2 };
    writeln!(
        out,
        ".data\nALIGN 8\nPUBLIC {tag}_cache\n{tag}_cache DWORD 052444149h,{abi},0,{}\n QWORD OFFSET boom_class{id},OFFSET boom_t{id},OFFSET boom_t{other}\n QWORD OFFSET boom_layout{id},OFFSET boom_layout{other},{rows},{constructor},{family}",
        fields.len()
    )?;
    Ok(())
}

// NetworkInterface.init caches two constructor IDs and nine field locations.
// Resolve both classes through the same bootstrap catalog as InetAddress.
// Nothing here enumerates devices or invokes either Java constructor.
const INTERFACE_FIELDS: [(&str, &str, &str); 9] = [
    (INTERFACE, "name", "Ljava/lang/String;"),
    (INTERFACE, "displayName", "Ljava/lang/String;"),
    (INTERFACE, "index", "I"),
    (INTERFACE, "addrs", "[Ljava/net/InetAddress;"),
    (INTERFACE, "bindings", "[Ljava/net/InterfaceAddress;"),
    (INTERFACE, "childs", "[Ljava/net/NetworkInterface;"),
    (BINDING, "address", "Ljava/net/InetAddress;"),
    (BINDING, "broadcast", "Ljava/net/Inet4Address;"),
    (BINDING, "maskLength", "S"),
];

fn interface_metadata(out: &mut String, s: &ReplaySession<'_>) -> Result<()> {
    let c = s.catalog();
    let object = java(c, "java/lang/Object")?;
    let ids = [java(c, INTERFACE)?, java(c, BINDING)?];
    let mut constructors = [None; 2];
    s.visit_classes(
        &ids.into_iter().collect(),
        &ClassArchives::default(),
        |class, source| {
            let cid = class.class_id;
            let i = ids
                .iter()
                .position(|&id| id == cid)
                .context("Unknown interface class")?;
            let node = &c.nodes[cid];
            let mut candidates = class
                .methods
                .iter()
                .enumerate()
                .filter(|(_, m)| m.name == "<init>" && m.descriptor == "()V");
            let (slot, ctor) = candidates.next().context("Missing interface constructor")?;
            ensure!(
                class.name == [INTERFACE, BINDING][i]
                    && node.access == [0x31, 0x21][i]
                    && node.superclass == Some(object)
                    && node.origin.java_class_major == 65
                    && node.origin.sha256 == class.origin.sha256
                    && candidates.next().is_none()
                    && slot < 65535
                    && ctor.access == 0
                    && ctor.id > 0
                    && node.method_ids.get(slot) == Some(&ctor.id)
                    && ctor.code_sha256.is_some()
                    && source.methods.get(slot).is_some_and(|m| m.code.is_some())
                    && constructors[i].replace((slot, ctor.id)).is_none(),
                "Invalid network interface constructor for {}",
                class.name
            );
            Ok(())
        },
    )?;

    writeln!(out, ".const\nALIGN 8\nni_classes LABEL BYTE")?;
    for id in ids {
        writeln!(
            out,
            " DWORD {id},0\n QWORD OFFSET boom_t{id},OFFSET boom_class{id},OFFSET boom_layout{id}"
        )?;
    }
    writeln!(out, "ni_fields LABEL BYTE")?;
    let offsets = [
        "NET_NAME",
        "NET_DISPLAY",
        "NET_INDEX",
        "NET_ADDRESSES",
        "NET_BINDINGS",
        "NET_CHILDREN",
        "BIND_ADDRESS",
        "BIND_BROADCAST",
        "BIND_MASK",
    ];
    for ((owner, name, desc), key) in INTERFACE_FIELDS.into_iter().zip(offsets) {
        let f = Field {
            owner,
            name,
            desc,
            access: 2,
        };
        let (id, slot) = f.member(c)?;
        let i = usize::from(owner == BINDING);
        ensure!(id == ids[i], "Unexpected network field owner");
        let offset = f.offset(s)?;
        writeln!(out, "NIJ_{key} EQU {offset}")?;
        let width = super::hierarchy::storage_bytes(desc)?;
        let reference = u32::from(desc.starts_with(['L', '[']));
        writeln!(
            out,
            " DWORD {i},{width}\n QWORD {offset}\n DWORD {slot},{reference},{id},0"
        )?;
    }
    writeln!(out, "ni_ctors LABEL BYTE")?;
    for (i, id) in ids.into_iter().enumerate() {
        let (slot, uid) = constructors[i].context("Missing network interface constructor ID")?;
        writeln!(
            out,
            " DWORD {i},{slot},{uid},0\n QWORD OFFSET boom_class{id}"
        )?;
    }
    writeln!(
        out,
        ".const\nALIGN 8\nPUBLIC boom_network_init_stages\nboom_network_init_stages LABEL BYTE"
    )?;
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
    writeln!(out, "PUBLIC boom_network_init_pool
boom_network_init_pool DWORD 0494E494Eh,1,64,9
 QWORD OFFSET ni_classes,OFFSET ni_fields,OFFSET ni_ctors,OFFSET boom_network_init_stages,OFFSET boom_network_init_ready,0
.data
ALIGN 8
PUBLIC boom_network_init_ready
boom_network_init_ready DWORD 0")?;
    Ok(())
}

fn tables(
    out: &mut String,
    preference: (usize, usize),
    shape: &batch_literals::StringShape,
    compact: bool,
    callbacks: &[usize],
) -> Result<()> {
    let [parse, constructor, charset, encoding] = callbacks else {
        anyhow::bail!("Invalid network callback count")
    };
    let (addr, field) = preference;
    let string = shape.class_id;
    let coder = shape.coder_offset;
    let bytes = shape.payload_bytes;
    ensure!(
        shape.value_offset == 0
            && shape.reference_prefix == 1
            && (8..bytes).contains(&coder)
            && bytes <= 65536,
        "Changed hostname String layout"
    );
    writeln!(out,".data\nALIGN 8\nPUBLIC boom_builtin_net_pool
boom_builtin_net_pool DWORD 04D54454Eh,2
 QWORD 9 DUP(0)
.const
ALIGN 8
PUBLIC boom_client_inet_pool
boom_client_inet_pool QWORD OFFSET boom_inet_cache,OFFSET boom_s{addr}_{field},OFFSET boom_m{parse},OFFSET boom_builtin_net_pool
PUBLIC boom_inet_availability_pool
boom_inet_availability_pool DWORD 051414E49h,1,2,0
 QWORD OFFSET boom_builtin_net_pool,0
HNAM_STRING_CLASS EQU {string}")?;
    // Modes and spellings consumed by the shared JNU hostname decoder.
    let encodings = [
        ("UTF-8", 1),
        ("8859_1", 2),
        ("ISO8859-1", 2),
        ("ISO8859_1", 2),
        ("ISO646-US", 3),
        ("Cp1252", 4),
        ("utf-16le", 4),
        // Only the forward resolver consumes the eighth spelling.
        ("ISO-8859-1", 2),
    ];
    for (i, (name, _)) in encodings.iter().enumerate() {
        let words = name
            .encode_utf16()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join(",");
        writeln!(out, "hnam_enc{i} WORD {words}")?;
    }
    writeln!(
        out,
        "hnam_utf8_wide WORD 85,84,70,45,56\nhnam_utf8 BYTE 85,84,70,45,56\nALIGN 8\nhnam_encodings LABEL BYTE"
    )?;
    for (i, (name, mode)) in encodings.iter().enumerate() {
        writeln!(
            out,
            " QWORD OFFSET hnam_enc{i}\n DWORD {},{mode}",
            name.len()
        )?;
    }
    writeln!(out,"PUBLIC boom_inet_local_hostname_pool
boom_inet_local_hostname_pool DWORD 04D414E48h,1,128,256
 QWORD OFFSET boom_heap_ptr,OFFSET boom_builtin_net_pool,OFFSET boom_layout{string},OFFSET boom_class{string}
 QWORD OFFSET boom_m{constructor},OFFSET boom_m{encoding},OFFSET boom_m{charset},OFFSET hnam_encodings
 DWORD 7,0,{coder},{bytes}
 DWORD {},264
 QWORD OFFSET hnam_utf8
 DWORD 5,0
 QWORD 0",u32::from(compact))?;
    Ok(())
}

fn kernels(out: &mut String) -> Result<()> {
    // Share only the address metadata initializer. The older standalone probe
    // owns a different String ABI and a separate, temporary Winsock lifetime.
    let src = include_str!("../../native/runtime/inet_address.asm");
    let (init, _) = src
        .split_once("boom_inet_address_init ENDP")
        .context("Missing address cache initializer")?;
    let (_, body) = init
        .split_once("boom_inet_address_init PROC FRAME")
        .context("Changed address initializer")?;
    writeln!(
        out,
        ".code\nboom_inet_address_init PROC FRAME{body}boom_inet_address_init ENDP"
    )?;
    for api in IMPORTS {
        writeln!(out, "EXTERN {api}:PROC")?;
    }
    // SRW and thread ID imports are shared with the stack walker in this unit.
    for kernel in [
        include_str!("../../native/providers/network_interface_init.asm.inc"),
        include_str!("../../native/providers/builtin_net_platform.asm.inc"),
        include_str!("../../native/providers/inet_availability.asm.inc"),
        include_str!("../../native/providers/inet_local_hostname.asm.inc"),
        include_str!("../../native/kernels/client_inet.asm.inc"),
    ] {
        for line in kernel
            .lines()
            .filter(|l| !l.starts_with("EXTERN ") && !l.starts_with("PUBLIC "))
        {
            writeln!(out, "{line}")?;
        }
    }
    Ok(())
}

pub(super) fn append(
    out: &mut String,
    s: &ReplaySession<'_>,
    strings: &batch_literals::Summary,
    callbacks: &[usize],
) -> Result<()> {
    for owner in [OWNER, IPV4, IPV6] {
        cache(out, s, owner)?;
    }
    interface_metadata(out, s)?;
    tables(
        out,
        PREFERENCE.member(s.catalog())?,
        &strings.source_layout,
        strings.compact_strings,
        callbacks,
    )?;
    kernels(out)
}
pub(super) fn verify(defs: &BTreeSet<String>, refs: &BTreeSet<String>) -> Result<()> {
    for name in [
        "boom_network_init_stages",
        "boom_network_init_ready",
        "boom_network_inet_prepare",
        "boom_builtin_net_pool",
        "boom_builtin_net_platform_start",
        "boom_builtin_net_platform_close",
        "boom_inet_cache",
        "boom_inet4_cache",
        "boom_inet6_cache",
    ] {
        ensure!(
            defs.contains(name),
            "Missing address metadata or platform function {name}"
        );
    }
    for (owner, name, ..) in SPECS {
        let (pool, service) = binding(owner, name)?;
        ensure!(
            defs.contains(pool) && defs.contains(service),
            "Missing {owner}.{name} binding"
        );
    }
    for api in IMPORTS {
        ensure!(refs.contains(api), "Missing network import {api}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_source_declared_network_bindings_are_accepted() -> Result<()> {
        assert!(binding(IPV6, "getLocalHostName").is_err());
        assert!(binding(OWNER, "getByName").is_err());
        assert!(binding(INTERFACE, "getByName0").is_err());
        assert!(binding(BINDING, "init").is_err());
        let mut text = String::new();
        kernels(&mut text)?;
        super::super::client_resolver::kernels(&mut text)?;
        netif::kernels(&mut text)?;
        let (module, _, _) = super::super::batch_compile::Symbols::new()?.module(&text);
        for api in IMPORTS {
            assert_eq!(module.matches(&format!("EXTERN {api}:PROC")).count(), 1);
        }
        for (owner, name, ..) in SPECS {
            let (_, service) = binding(owner, name)?;
            assert_eq!(module.matches(&format!("{service} PROC FRAME")).count(), 1);
            assert!(module.contains(&format!("PUBLIC {service}\n")));
        }
        assert!(
            !module.contains("boom_string_pool") && !module.contains("boom_inet_address_available")
        );
        Ok(())
    }
    #[test]
    fn network_interface_init_and_resolver_share_one_address_initializer() -> Result<()> {
        let mut text = String::new();
        kernels(&mut text)?;
        super::super::client_resolver::kernels(&mut text)?;
        netif::kernels(&mut text)?;
        let (module, _, _) = super::super::batch_compile::Symbols::new()?.module(&text);
        for proc in [
            "boom_network_interface_init",
            "boom_network_inet_prepare",
            "boom_inet_address_init",
        ] {
            assert_eq!(module.matches(&format!("{proc} PROC FRAME")).count(), 1);
            assert!(!module.contains(&format!("EXTERN {proc}:")));
        }
        let (init, _) = module
            .split_once("boom_network_interface_init ENDP")
            .unwrap();
        assert!(init.contains("call boom_network_inet_prepare\n"));
        let mut definitions: BTreeSet<String> = module
            .lines()
            .filter_map(|l| l.strip_prefix("PUBLIC ").map(str::to_owned))
            .collect();
        for data in [
            "boom_network_init_stages",
            "boom_network_init_ready",
            "boom_builtin_net_pool",
            "boom_inet_cache",
            "boom_inet4_cache",
            "boom_inet6_cache",
        ] {
            definitions.insert(data.into());
        }
        for (owner, name, ..) in SPECS {
            definitions.insert(binding(owner, name)?.0.into());
        }
        let imports = IMPORTS.map(str::to_owned).into();
        verify(&definitions, &imports)?;
        for field in [
            "boom_network_init_stages",
            "boom_network_init_ready",
            "boom_network_interface_init",
            "boom_network_init_pool",
        ] {
            let mut missing = definitions.clone();
            assert!(missing.remove(field));
            assert!(verify(&missing, &imports).is_err());
        }
        Ok(())
    }
    #[test]
    fn hostname_and_address_pools_use_current_image_slots() -> Result<()> {
        let mut s = batch_literals::StringShape {
            class_id: 71,
            source_sha256: "test".into(),
            payload_bytes: 14,
            reference_prefix: 1,
            fields: 4,
            value_offset: 0,
            coder_offset: 12,
            hash_offset: 8,
            hash_is_zero_offset: 13,
            field_maps: vec![],
        };
        let mut text = String::new();
        tables(&mut text, (70, 8), &s, true, &[17, 18, 19, 20])?;
        assert!(text.contains("OFFSET boom_s70_8,OFFSET boom_m17,OFFSET boom_builtin_net_pool"));
        assert!(
            text.contains("OFFSET boom_m18,OFFSET boom_m20,OFFSET boom_m19,OFFSET hnam_encodings")
        );
        assert!(text.contains("DWORD 7,0,12,14\n DWORD 1,264"));
        assert_eq!(text.matches(" QWORD OFFSET hnam_enc").count(), 8);
        s.coder_offset = 14;
        assert!(tables(&mut text, (70, 8), &s, true, &[17, 18, 19, 20]).is_err());
        Ok(())
    }
}
