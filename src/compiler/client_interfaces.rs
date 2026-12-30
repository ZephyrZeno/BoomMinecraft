//! Ordered direct interfaces for Class.getInterfaces0. Rows are keyed by
//! the canonical Class mirror id, including array and primitive mirrors.
use super::{
    batch_catalog::Catalog,
    batch_class_bootstrap::{Method, native_adapter},
    batch_metadata::PRIMITIVES,
    client_reflection::{Spec, words},
};
use anyhow::{Result, ensure};
use std::collections::BTreeSet;

pub(super) const SPEC: Spec = (
    "java/lang/Class",
    "getInterfaces0",
    "()[Ljava/lang/Class;",
    0x102,
    0,
);
pub(super) const SERVICE: &str = "boom_class_interfaces_service";
const POOL: &str = "boom_class_interfaces_pool";

fn row(ids: &mut Vec<u32>, interfaces: Option<&[usize]>) -> Result<[u32; 4]> {
    let Some(interfaces) = interfaces else {
        return Ok([0; 4]);
    };
    let count = u16::try_from(interfaces.len())?;
    let first = u32::try_from(ids.len())?;
    let mut seen = BTreeSet::new();
    for &id in interfaces {
        ensure!(seen.insert(id), "Duplicate direct interface");
        ids.push(id.try_into()?);
    }
    Ok([1, count.into(), first, 0])
}

pub(super) fn source(
    c: &Catalog,
    capacity: usize,
    omitted: &BTreeSet<usize>,
    array: usize,
    method: &Method,
) -> Result<String> {
    let array_interfaces = [
        c.lookup("bootstrap", "java/lang/Cloneable")?,
        c.lookup("bootstrap", "java/io/Serializable")?,
    ];
    ensure!(
        c.nodes.len() + PRIMITIVES.len() < capacity && !omitted.contains(&array),
        "Incomplete interface universe"
    );
    let mut ids = Vec::new();
    let mut rows = Vec::with_capacity(capacity * 4);
    for i in 0..capacity {
        let direct: Option<&[usize]> = if omitted.contains(&i) {
            None
        } else if let Some(n) = c.nodes.get(i) {
            Some(&n.interfaces)
        } else if i < capacity - PRIMITIVES.len() {
            Some(&array_interfaces)
        } else {
            Some(&[])
        };
        rows.extend(row(&mut ids, direct)?);
    }
    ensure!(
        ids.iter().all(|&id| c
            .nodes
            .get(id as usize)
            .is_some_and(|n| n.access & 0x200 != 0 && !omitted.contains(&n.id))),
        "Unresolved direct interface"
    );
    let count = u32::try_from(ids.len())?;
    let mut out = format!(".const\nALIGN 8\nPUBLIC {POOL}\n{POOL} DWORD 043464943h,1,80,{capacity}
 QWORD OFFSET boom_class_interfaces_rows,OFFSET boom_java_class_pool,OFFSET boom_heap_ptr,OFFSET boom_t{array},OFFSET boom_class_interfaces_ids
 DWORD {count},16,{array},0
 QWORD 0\n");
    words(&mut out, "boom_class_interfaces_rows", &rows)?;
    words(&mut out, "boom_class_interfaces_ids", &ids)?;
    out.push_str(&native_adapter(
        method.method,
        method.class_id,
        POOL,
        SERVICE,
        method.operation,
    ));
    for line in include_str!("../../native/providers/class_interfaces.asm.inc").lines() {
        if !line.starts_with("EXTERN ") && !line.starts_with("PUBLIC ") {
            out.push_str(line);
            out.push('\n');
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interfaces_keep_source_order_and_distinguish_unavailable() -> Result<()> {
        let mut ids = vec![4];
        assert_eq!(row(&mut ids, Some(&[20, 3]))?, [1, 2, 1, 0]);
        assert_eq!(row(&mut ids, Some(&[]))?, [1, 0, 3, 0]);
        assert_eq!(row(&mut ids, None)?, [0; 4]);
        assert_eq!(ids, [4, 20, 3]);
        assert!(row(&mut ids, Some(&[1, 1])).is_err());
        Ok(())
    }
}
