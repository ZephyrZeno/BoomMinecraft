//! JDK-generated application classes in different nests can share bytes.
//! The original lookup class is part of the cache and link identity.
use super::{
    batch_catalog::{Catalog, Header, Node},
    classfile::ClassFile,
    client_service_lambda as service,
    translation_ir::Store,
};
use crate::bytecode::ClassOrigin;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

pub(super) const GENERATOR: &str = "jdk-injected-invoker";
pub(super) const SOURCE: &str = "boom:injected-invoker-v1";
pub(super) const LOADER: &str = "vanilla-application";
pub(super) const ACCESS: u16 = 0x22;
pub(super) const DOMAIN: &str = "boom_client_injected_domain";
pub(super) const SUFFIX: &str = "$$InjectedInvoker";
pub(super) const ROUTE: [(&str, &str, &str, u16); 2] = [
    (
        "java/lang/invoke/MethodHandleImpl$BindCaller",
        "makeInjectedInvoker",
        "(Ljava/lang/Class;)Ljava/lang/Class;",
        10,
    ),
    (
        "java/lang/invoke/MethodHandleImpl$BindCaller$1",
        "computeValue",
        "(Ljava/lang/Class;)Ljava/lang/invoke/MethodHandleImpl$BindCaller$InjectedInvokerHolder;",
        4,
    ),
];

// The eight-byte prefix carries only an original, IR-local class ID. No
// runtime pointer, lookup name, protection domain or class data is persisted.
pub(super) fn tagged(bytes: &[u8]) -> bool {
    bytes.starts_with(b"BIND")
}

pub(super) fn application_source(source: &str) -> bool {
    matches!(source, SOURCE | service::SOURCE)
}

pub(super) fn split(bytes: &[u8]) -> Result<(usize, &[u8])> {
    ensure!(
        (tagged(bytes) || service::tagged(bytes)) && bytes.len() >= 24,
        "Invalid hidden application class request"
    );
    let id = u32::from_le_bytes(bytes[4..8].try_into()?) as usize;
    ensure!(id < 100_000, "Invalid application lookup ID");
    Ok((id, &bytes[8..]))
}

// Verify both invocations before admitting a definition. The bodies still
// go through the normal verifier, bytecode compiler and invokeExact adapter.
pub(super) fn parse(bytes: &[u8]) -> Result<ClassFile> {
    let class = ClassFile::parse(bytes)?;
    ensure!(
        class.major == 65
            && class.name == "InjectedInvoker"
            && class.access == ACCESS
            && class.super_name == "java/lang/Object"
            && class.interface_names.is_empty()
            && class.nest_host.is_none()
            && class.nest_members.is_none()
            && class.field_info.is_empty()
            && class.methods.len() == 2,
        "Unexpected injected class"
    );
    let handle = "java/lang/invoke/MethodHandle";
    let loads: &[u8] = &[0x2a, 0x2b, 0x2c];
    for (i, (name, target)) in [
        ("invoke_V", "([Ljava/lang/Object;)Ljava/lang/Object;"),
        (
            "reflect_invoke_V",
            "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let m = &class.methods[i];
        let code = m.code.as_ref().context("Missing injected method")?;
        let n = i + 2;
        ensure!(
            m.access == 8
                && m.name == name
                && m.descriptor == format!("(L{handle};{}", &target[1..])
                && code.handlers.is_empty()
                && code.max_locals as usize == n
                && code.max_stack as usize == n
                && code.bytes.starts_with(&loads[..n]),
            "Invalid injected forwarder"
        );
        let [0xb6, hi, lo, 0xb0] = code.bytes[n..] else {
            anyhow::bail!("Unexpected injected instructions")
        };
        let (owner, method, desc) = class.method_reference(u16::from_be_bytes([hi, lo]))?;
        ensure!(
            owner == handle && method == "invokeExact" && desc == target,
            "Unexpected injected target"
        );
    }
    Ok(class)
}

pub(super) fn alias(host: &str, site: u16) -> String {
    format!("{host}{SUFFIX}$$BoomHidden{site:04x}")
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Host {
    pub id: usize,
    pub name: String,
}

impl Host {
    fn check_origin(&self, name: &str, origin: &ClassOrigin, access: u16) -> Result<()> {
        ensure!(
            self.name == name
                && name.is_ascii()
                && !name.is_empty()
                && !name.contains(['.', '[', ';', '\0'])
                && name != "module-info"
                && origin.loader == LOADER
                && origin.generated.is_none()
                && origin.binary_name == name.replace('/', ".")
                && access & 0x8000 == 0,
            "Invalid injected invoker host"
        );
        Ok(())
    }
    pub(super) fn read(c: &Catalog, id: usize) -> Result<Self> {
        let node = c
            .nodes
            .get(id)
            .context("Missing hidden application class host")?;
        let host = Self {
            id,
            name: node.key.name.clone(),
        };
        host.check_origin(&node.key.name, &node.origin, node.access)?;
        ensure!(
            node.id == id && node.key.loader == LOADER && c.lookup(LOADER, &host.name)? == id,
            "Noncanonical hidden application class host"
        );
        Ok(host)
    }
    pub(super) fn verify(&self, store: &Store) -> Result<()> {
        let shard = store
            .shards
            .iter()
            .find(|s| s.entries.iter().any(|e| e.class_id == self.id))
            .context("Unknown hidden application class host in IR")?;
        let h = store
            .read_matching::<Header>(shard.id, |i| i == self.id)?
            .pop()
            .context("Missing hidden application class host in IR")?;
        ensure!(
            h.class_id == self.id,
            "Changed hidden application class host ID"
        );
        self.check_origin(&h.name, &h.origin, h.access)
    }
}

// Recheck the original host when assigning loader, module and nest. A
// generated class cannot supply a new host or borrow a boot privilege.
pub(super) fn host_id(c: &Catalog, n: &Node) -> Result<usize> {
    let g = n
        .origin
        .generated
        .as_ref()
        .context("Missing hidden application class provenance")?;
    let id = c.lookup(LOADER, &g.host_class)?;
    let host = Host::read(c, id)?;
    let origin = &c.nodes[id].origin;
    let (access, generator, name) = match n.origin.source_id.as_str() {
        SOURCE => (ACCESS, GENERATOR, alias(&host.name, g.site)),
        service::SOURCE => (
            service::ACCESS,
            service::GENERATOR,
            service::alias(&host.name, g.site),
        ),
        _ => anyhow::bail!("Unknown hidden application class"),
    };
    ensure!(
        id < n.id
            && n.access == access
            && n.key.loader == LOADER
            && n.origin.loader == LOADER
            && g.generator == generator
            && g.abi == 1
            && g.host_loader == LOADER
            && g.site != 0
            && g.host_source_id == origin.source_id
            && g.host_sha256 == origin.sha256
            && n.key.name == name
            && n.origin.binary_name == n.key.name.replace('/', "."),
        "Invalid injected invoker identity"
    );
    Ok(id)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    // Independent constant pool order and an unused entry, so validation
    // must follow the Methodrefs and cannot compare a known blob/hash.
    pub(in crate::compiler) fn fixture(id: u32) -> Vec<u8> {
        fn words(b: &mut Vec<u8>, values: &[u16]) {
            b.extend(values.iter().flat_map(|i| i.to_be_bytes()));
        }
        let mut b = b"BIND".to_vec();
        b.extend(id.to_le_bytes());
        words(&mut b, &[0xcafe, 0xbabe, 0, 65, 20]);
        for s in [
            "InjectedInvoker",
            "java/lang/Object",
            "java/lang/invoke/MethodHandle",
            "Code",
            "invoke_V",
            "reflect_invoke_V",
            "invokeExact",
            "(Ljava/lang/invoke/MethodHandle;[Ljava/lang/Object;)Ljava/lang/Object;",
            "(Ljava/lang/invoke/MethodHandle;Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
            "([Ljava/lang/Object;)Ljava/lang/Object;",
            "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
            "unused",
        ] {
            b.push(1);
            words(&mut b, &[s.len() as u16]);
            b.extend(s.as_bytes());
        }
        for n in 1..=3 {
            b.push(7);
            words(&mut b, &[n]);
        }
        for i in 0..2 {
            b.push(12);
            words(&mut b, &[7, 10 + i]);
            b.push(10);
            words(&mut b, &[15, 16 + 2 * i]);
        }
        words(&mut b, &[ACCESS, 13, 14, 0, 0, 2]);
        for i in 0..2 {
            let size = 6 + i;
            words(
                &mut b,
                &[8, 5 + i, 8 + i, 1, 4, 0, 12 + size, 2 + i, 2 + i, 0, size],
            );
            b.extend([0x2a, 0x2b]);
            if i == 1 {
                b.push(0x2c)
            }
            b.extend([0xb6, 0, 17 + 2 * i as u8, 0xb0]);
            words(&mut b, &[0, 0]);
        }
        words(&mut b, &[0]);
        b
    }

    #[test]
    fn only_exact_static_forwarders_are_admitted() -> Result<()> {
        let packet = fixture(53);
        let (id, bytes) = split(&packet)?;
        assert_eq!(id, 53);
        let mut class = parse(bytes)?;
        let name = alias("app/Outer$Lookup", 3);
        class.rebind_hidden_self(&name)?;
        assert_eq!(class.constant_class(13)?, name);
        assert_eq!(class.constant_class(15)?, "java/lang/invoke/MethodHandle");
        for (at, value) in [
            (0, 0x2b),
            (1, 0x2a),
            (2, 0x2a),
            (3, 0xb8),
            (5, 17),
            (6, 0xac),
        ] {
            let mut bad = bytes.to_vec();
            let pos = bad.len() - 13 + at;
            bad[pos] = value;
            assert!(parse(&bad).is_err());
        }
        assert!(split(&fixture(100_000)).is_err());
        assert!(split(&packet[..7]).is_err());
        assert!(split(bytes).is_err());
        Ok(())
    }
}
