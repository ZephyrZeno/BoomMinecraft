//! Original java.management factories for the assembly VM's heap and collector.
//! MemoryImpl owns synchronization and cache publication, including retries.
use super::{
    batch_catalog::Header, classfile::ClassFile, client_graph::LinkInputs, client_jimage::append,
    client_management, client_process::Spec, original_replay::ReplaySession, symbolic::JavaType,
};
use crate::bytecode::ClassArchives;
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const OWNER: &str = "sun/management/MemoryImpl";
pub(super) const HELPER: &str = "sun/management/ManagementFactoryHelper";
const POOL: &str = "java/lang/management/MemoryPoolMXBean";
const MANAGER: &str = "java/lang/management/MemoryManagerMXBean";
const POOL_IMPL: &str = "sun/management/MemoryPoolImpl";
const GC_IMPL: &str = "sun/management/GarbageCollectorImpl";
pub(super) const SUPPORT: [&str; 5] = [HELPER, POOL, MANAGER, POOL_IMPL, GC_IMPL];
pub(super) const SERVICE: (&str, &str) = (
    client_management::SERVICE.0,
    "boom_management_memory_service",
);
pub(super) const SPECS: [Spec; 2] = [
    (
        OWNER,
        "getMemoryPools0",
        "()[Ljava/lang/management/MemoryPoolMXBean;",
        0x10a,
        0,
    ),
    (
        OWNER,
        "getMemoryManagers0",
        "()[Ljava/lang/management/MemoryManagerMXBean;",
        0x10a,
        1,
    ),
];
pub(super) const CALLBACKS: std::ops::Range<usize> = 64..66;
pub(super) const FACTORIES: [(&str, &str, &str, u16); 2] = [
    (
        HELPER,
        "createMemoryPool",
        "(Ljava/lang/String;ZJJ)Ljava/lang/management/MemoryPoolMXBean;",
        10,
    ),
    (
        HELPER,
        "createGarbageCollector",
        "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/management/GarbageCollectorMXBean;",
        10,
    ),
];
const GETTERS: [(&str, &str); 2] = [("getMemoryPools", "pools"), ("getMemoryManagers", "mgrs")];
const CTORS: [(&str, &str, u16); 2] = [
    (POOL_IMPL, "(Ljava/lang/String;ZJJ)V", 0),
    (GC_IMPL, "(Ljava/lang/String;)V", 4),
];
const KERNEL: &str = include_str!("../../native/providers/management_memory.asm.inc");

fn code<'a>(file: &'a ClassFile, name: &str, desc: &str, flags: u16) -> Result<&'a [u8]> {
    let mut found = file
        .methods
        .iter()
        .filter(|m| m.name == name && m.descriptor == desc);
    let method = found
        .next()
        .with_context(|| format!("Missing memory management method {name}"))?;
    let body = method
        .code
        .as_ref()
        .context("Missing memory management method body")?;
    ensure!(
        method.access == flags && found.next().is_none() && body.handlers.is_empty(),
        "Changed memory management method {name}"
    );
    Ok(&body.bytes)
}

// getstatic, ifnonnull, invokestatic, putstatic, getstatic, areturn.
fn cache_sites(bytes: &[u8]) -> Result<(u16, u16)> {
    let [178, a, b, 199, 0, 9, 184, c, d, 179, e, f, 178, g, h, 176] = *bytes else {
        anyhow::bail!("Changed memory bean cache publication")
    };
    ensure!(
        (a, b) == (e, f) && (a, b) == (g, h),
        "Inconsistent memory bean cache field"
    );
    Ok((u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])))
}

// Both factories delegate to a single constructor. Only the heap pool
// consumes the threshold arguments. Verify the load slots before binding.
fn construction_sites(bytes: &[u8], pool: bool) -> Result<(u16, u16)> {
    let (a, b, c, d) = match *bytes {
        [187, a, b, 89, 42, 27, 32, 22, 4, 183, c, d, 176] if pool => (a, b, c, d),
        [187, a, b, 89, 42, 183, c, d, 176] if !pool => (a, b, c, d),
        _ => anyhow::bail!("Changed memory bean factory arguments"),
    };
    Ok((u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])))
}

fn check_sources(session: &ReplaySession<'_>, owner: usize, helper: usize) -> Result<()> {
    let wanted = BTreeSet::from([owner, helper]);
    let mut visited = BTreeSet::new();
    session.visit_classes(&wanted, &ClassArchives::default(), |class, file| {
        ensure!(
            visited.insert(class.class_id),
            "Duplicated memory bean source"
        );
        for (i, &(_, native, desc, _, _)) in SPECS.iter().enumerate() {
            if class.class_id == owner {
                let (name, field) = GETTERS[i];
                let (cell, call) = cache_sites(code(file, name, desc, 0x28)?)?;
                ensure!(
                    file.field_reference(cell)? == (OWNER.into(), field.into(), desc[2..].into())
                        && file.method_reference(call)?
                            == (OWNER.into(), native.into(), desc.into()),
                    "Wrong memory bean cache or native target"
                );
            } else {
                let (_, name, sig, flags) = FACTORIES[i];
                let (new, init) = construction_sites(code(file, name, sig, flags)?, i == 0)?;
                let (implementation, ctor, _) = CTORS[i];
                ensure!(
                    file.constant_class(new)? == implementation
                        && file.method_reference(init)?
                            == (implementation.into(), "<init>".into(), ctor.into()),
                    "Wrong memory bean constructor"
                );
            }
        }
        Ok(())
    })?;
    ensure!(visited == wanted, "Incomplete memory bean sources");
    Ok(())
}

fn kernel(factories: &[usize], components: [usize; 2], arrays: [usize; 2]) -> Result<String> {
    let &[pool, gc] = factories else {
        anyhow::bail!("Expected two memory factories")
    };
    ensure!(
        pool != gc
            && BTreeSet::from([components[0], components[1], arrays[0], arrays[1]]).len() == 4,
        "Aliased memory factory or array type"
    );
    let mut body = KERNEL.to_owned();
    for (slot, name) in [
        ("BEAN_POOL_FACTORY", format!("boom_m{pool}")),
        ("BEAN_GC_FACTORY", format!("boom_m{gc}")),
        ("BEAN_POOL_TYPE", format!("boom_t{}", components[0])),
        ("BEAN_MANAGER_TYPE", format!("boom_t{}", components[1])),
        ("BEAN_POOL_ARRAY", format!("boom_t{}", arrays[0])),
        ("BEAN_MANAGER_ARRAY", format!("boom_t{}", arrays[1])),
    ] {
        ensure!(
            body.matches(slot).count() == 1,
            "Missing or repeated memory bean operand {slot}"
        );
        body = body.replace(slot, &name);
    }
    let mut out = String::new();
    append(&mut out, &body);
    Ok(out)
}

pub(super) fn emit(session: &ReplaySession<'_>, factories: &[usize]) -> Result<String> {
    let c = session.catalog();
    let lookup = |name: &str| -> Result<usize> {
        let id = c.lookup("bootstrap", name)?;
        let n = &c.nodes[id];
        ensure!(
            n.origin.loader == "bootstrap"
                && n.origin.source_id == client_management::SOURCE
                && n.origin.generated.is_none(),
            "Invalid memory bean source {name}"
        );
        Ok(id)
    };
    check_sources(session, lookup(OWNER)?, lookup(HELPER)?)?;
    let mut arrays = [0; 2];
    for (i, component) in [POOL, MANAGER].into_iter().enumerate() {
        let desc = &SPECS[i].2[2..];
        ensure!(
            desc == format!("[L{component};"),
            "Wrong memory bean array component"
        );
        arrays[i] = session
            .universe()
            .array_id(c, "bootstrap", &JavaType::field(desc)?)?;
    }
    kernel(factories, [lookup(POOL)?, lookup(MANAGER)?], arrays)
}

fn member(h: &Header, name: &str, desc: &str, flags: u16) -> Result<usize> {
    let mut matched = h
        .methods
        .iter()
        .filter(|m| m.name == name && m.descriptor == desc);
    let m = matched
        .next()
        .with_context(|| format!("Missing memory bean member {name}"))?;
    ensure!(
        matched.next().is_none() && m.access == flags && m.code_sha256.is_some(),
        "Invalid memory bean member {name}"
    );
    Ok(m.id)
}

pub(super) fn verify(
    link: &LinkInputs,
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    headers: &BTreeMap<&str, Header>,
    factories: &[usize],
) -> Result<()> {
    ensure!(
        defs.contains(SERVICE.1) && defs.contains(SERVICE.0) && factories.len() == 2,
        "Missing memory management provider"
    );
    for name in [
        "boom_heap_contains",
        "boom_runtime_instanceof",
        "boom_typed_multi_new",
        "boom_java_property_copy",
    ] {
        ensure!(
            refs.contains(name),
            "Missing memory provider dependency {name}"
        );
    }
    for (i, (getter, field)) in GETTERS.into_iter().enumerate() {
        let (_, factory, desc, access) = FACTORIES[i];
        let id = member(&headers[HELPER], factory, desc, access)?;
        let (implementation, ctor, flags) = CTORS[i];
        let ctor = member(&headers[implementation], "<init>", ctor, flags)?;
        let owner = &headers[OWNER];
        let getter = member(owner, getter, SPECS[i].2, 0x28)?;
        let component = &headers[[POOL, MANAGER][i]];
        ensure!(
            owner
                .fields
                .iter()
                .filter(|f| f.name == field && f.descriptor == SPECS[i].2[2..] && f.access == 10)
                .count()
                == 1
                && component.access == 0x601
                && refs.contains(&format!("boom_t{}", component.class_id))
                && factories[i] == id
                && refs.contains(&format!("boom_m{id}"))
                && [id, ctor, getter]
                    .into_iter()
                    .all(|uid| link.defines(&format!("boom_m{uid}"))),
            "Missing or changed memory bean binding {factory}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_caches_and_factory_arguments() -> Result<()> {
        let mut code = [
            178, 0, 55, 199, 0, 9, 184, 0, 59, 179, 0, 55, 178, 0, 55, 176,
        ];
        assert_eq!(cache_sites(&code)?, (55, 59));
        code[5] = 6;
        assert!(cache_sites(&code).is_err());
        code[5] = 9;
        code[11] = 47;
        assert!(cache_sites(&code).is_err());
        let mut pool = [187, 1, 20, 89, 42, 27, 32, 22, 4, 183, 1, 22, 176];
        let gc = [187, 1, 30, 89, 42, 183, 1, 32, 176];
        assert_eq!(construction_sites(&pool, true)?, (276, 278));
        assert_eq!(construction_sites(&gc, false)?, (286, 288));
        assert!(construction_sites(&gc, true).is_err());
        pool[8] = 3;
        assert!(construction_sites(&pool, true).is_err());
        Ok(())
    }

    #[test]
    fn typed_factories_require_distinct_roles() -> Result<()> {
        let asm = kernel(&[11, 12], [21, 22], [31, 32])?;
        assert!(asm.contains("call boom_m11") && asm.contains("call boom_m12"));
        for id in [21, 22, 31, 32] {
            assert!(asm.contains(&format!("boom_t{id}")))
        }
        assert!(!asm.contains("BEAN_"));
        assert!(kernel(&[11, 11], [21, 22], [31, 32]).is_err());
        assert!(kernel(&[11], [21, 22], [31, 32]).is_err());
        assert!(kernel(&[11, 12], [21, 22], [21, 32]).is_err());
        Ok(())
    }
}
