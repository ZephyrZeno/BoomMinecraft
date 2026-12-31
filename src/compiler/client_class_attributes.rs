//! Class-level reflection data shares the nominal class ids of the constant
//! pool directory. Annotation indexes are never rebased or parsed here.
use super::{
    batch_class_bootstrap::{Method, native_adapter},
    batch_literals::StringShape,
    batch_metadata::PRIMITIVES,
    classfile::ClassAttributes,
    client_reflection::{Spec, words},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

const CLASS: &str = "java/lang/Class";
pub(super) const SPECS: [Spec; 3] = [
    (CLASS, "getRawAnnotations", "()[B", 0x100, 0),
    (CLASS, "getRawTypeAnnotations", "()[B", 0x100, 0),
    (
        CLASS,
        "getGenericSignature0",
        "()Ljava/lang/String;",
        0x102,
        0,
    ),
];
const RAW: &str = "boom_class_raw_annotations_service";
const GENERIC: &str = "boom_class_generic_signature_service";
const PREFIX: [&str; 3] = [
    "boom_client_annotations",
    "boom_client_type_annotations",
    "boom_client_signature",
];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    first_array: usize,
    omitted: BTreeSet<usize>,
    entries: BTreeMap<usize, ClassAttributes>,
    string: usize,
    value: usize,
    coder: usize,
    payload: usize,
}

#[derive(Default)]
struct Table {
    rows: Vec<[u32; 4]>,
    bytes: Vec<u8>,
}

impl Table {
    fn push(&mut self, available: bool, body: Option<&[u8]>, width: usize) -> Result<()> {
        let row = if !available {
            [0; 4]
        } else if let Some(data) = body {
            ensure!(
                data.len() % width == 0 && self.bytes.len() % width == 0,
                "Misaligned class attribute"
            );
            let offset = self.bytes.len() / width;
            let count = data.len() / width;
            ensure!(
                count
                    <= if width == 1 {
                        i32::MAX as usize
                    } else {
                        u16::MAX as usize
                    }
                    && self
                        .bytes
                        .len()
                        .checked_add(data.len())
                        .is_some_and(|n| n <= i32::MAX as usize),
                "Class attribute table overflow"
            );
            self.bytes.extend_from_slice(data);
            [2, count.try_into()?, offset.try_into()?, 0]
        } else {
            [1, 0, 0, 0]
        };
        self.rows.push(row);
        Ok(())
    }

    fn emit(mut self, out: &mut String, name: &str) -> Result<()> {
        writeln!(
            out,
            ".const\nALIGN 8\nPUBLIC {name}_rows\n{name}_rows LABEL DWORD"
        )?;
        // Long runs of arrays and primitive mirrors share the absent row.
        let mut rows = self.rows.as_slice();
        while let Some(first) = rows.first() {
            let n = rows.iter().take(4096).take_while(|r| *r == first).count();
            let [state, len, at, _] = *first;
            if n == 1 {
                writeln!(out, " DWORD {state},{len},{at},0")?;
            } else {
                writeln!(out, " DWORD {n} DUP({state},{len},{at},0)")?;
            }
            rows = &rows[n..];
        }
        // Keep a valid address even if there are no present attributes.
        // Only the pool's unpadded length is accessible.
        self.bytes
            .resize(self.bytes.len().max(1).next_multiple_of(4), 0);
        let data: Vec<_> = self
            .bytes
            .chunks_exact(4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .collect();
        words(out, &format!("{name}_data"), &data)
    }
}

impl Plan {
    pub(super) fn new(
        first_array: usize,
        omitted: BTreeSet<usize>,
        entries: BTreeMap<usize, ClassAttributes>,
        string: &StringShape,
    ) -> Self {
        Self {
            first_array,
            omitted,
            entries,
            string: string.class_id,
            value: string.value_offset,
            coder: string.coder_offset,
            payload: string.payload_bytes,
        }
    }

    fn tables(&self, classes: usize, cap: usize) -> Result<[Table; 3]> {
        ensure!(
            classes <= self.first_array
                && self.first_array < cap
                && cap <= 0x100000
                && self.first_array + PRIMITIVES.len() < cap
                && self.omitted.iter().all(|&id| id < cap - PRIMITIVES.len())
                && self.entries.keys().all(|&id| id < classes),
            "Invalid class attribute universe"
        );
        let mut types = [Table::default(), Table::default(), Table::default()];
        for id in 0..cap {
            let available = (id < classes || id >= self.first_array) && !self.omitted.contains(&id);
            let row = self.entries.get(&id);
            types[0].push(available, row.and_then(|v| v.annotations.as_deref()), 1)?;
            types[1].push(
                available,
                row.and_then(|v| v.type_annotations.as_deref()),
                1,
            )?;
            let signature = row.and_then(|v| v.signature.as_ref()).map(|units| {
                units
                    .iter()
                    .flat_map(|u| u.to_le_bytes())
                    .collect::<Vec<_>>()
            });
            types[2].push(available, signature.as_deref(), 2)?;
        }
        Ok(types)
    }

    pub(super) fn source(&self, classes: usize, cap: usize, methods: &[Method]) -> Result<String> {
        ensure!(
            methods.len() == SPECS.len()
                && self.string < classes
                && !self.omitted.contains(&self.string)
                && self.value == 0
                && self.coder >= 8
                && self.coder < self.payload
                && self.payload <= u32::MAX as usize,
            "Invalid signature String layout or method count"
        );
        let mut out = String::new();
        for (i, table) in self.tables(classes, cap)?.into_iter().enumerate() {
            let (_, name, desc, access, op) = SPECS[i];
            let m = &methods[i];
            ensure!(
                m.name == name
                    && m.descriptor == desc
                    && m.access == access
                    && m.operation == op
                    && m.class_id == methods[0].class_id
                    && m.class_sha256 == methods[0].class_sha256
                    && m.class_id < classes
                    && !self.omitted.contains(&m.class_id),
                "Changed class attribute native"
            );
            let prefix = PREFIX[i];
            let pool = format!("{prefix}_pool");
            writeln!(out, ".const\nALIGN 8\nPUBLIC {pool}")?;
            let len = table.bytes.len();
            let service = if i == 2 {
                writeln!(
                    out,
                    "{pool} DWORD 047495347h,1,96,{cap}
 QWORD OFFSET boom_java_class_pool,OFFSET boom_heap_ptr,OFFSET {prefix}_rows,OFFSET {prefix}_data
 QWORD {},OFFSET boom_layout{}
 DWORD {},{},{},1
 DWORD 16,0
 QWORD 0",
                    len / 2,
                    self.string,
                    self.value,
                    self.coder,
                    self.payload
                )?;
                GENERIC
            } else {
                writeln!(
                    out,
                    "{pool} DWORD 04E4E4152h,1,64,{cap}
 QWORD OFFSET {prefix}_rows,OFFSET boom_java_class_pool,OFFSET boom_heap_ptr
 QWORD OFFSET {prefix}_data,{len}
 DWORD 16,0"
                )?;
                RAW
            };
            table.emit(&mut out, prefix)?;
            out.push_str(&native_adapter(m.method, m.class_id, &pool, service, op));
        }
        for kernel in [
            include_str!("../../native/providers/class_raw_annotations.asm.inc"),
            include_str!("../../native/providers/class_generic_signature.asm.inc"),
        ] {
            for line in kernel
                .lines()
                .filter(|s| !s.starts_with("EXTERN ") && !s.starts_with("PUBLIC "))
            {
                writeln!(out, "{line}")?;
            }
        }
        Ok(out)
    }
    pub(super) fn verify(&self, defs: &BTreeSet<String>, refs: &BTreeSet<String>) -> Result<()> {
        for service in [RAW, GENERIC] {
            ensure!(
                defs.contains(service),
                "Missing class metadata service {service}"
            );
        }
        for prefix in PREFIX {
            for suffix in ["pool", "rows", "data"] {
                ensure!(
                    defs.contains(&format!("{prefix}_{suffix}")),
                    "Missing class attribute table {prefix}"
                );
            }
        }
        for name in [
            "boom_java_class_typeid",
            "boom_java_class_pool",
            "boom_heap_ptr",
            "boom_array_new",
            "boom_object_new",
            "boom_heap_alloc",
            &format!("boom_layout{}", self.string),
        ] {
            ensure!(
                refs.contains(name),
                "Missing class attribute dependency {name}"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan() -> Plan {
        Plan {
            first_array: 5,
            omitted: BTreeSet::from([2, 6]),
            entries: BTreeMap::from([
                (
                    0,
                    ClassAttributes {
                        annotations: Some(vec![0, 1, 0, 8, 0, 0]),
                        type_annotations: Some(vec![]),
                        signature: Some(vec![65, 0x4e16, 0xd800]),
                    },
                ),
                (
                    2,
                    ClassAttributes {
                        annotations: Some(vec![0, 0]),
                        ..Default::default()
                    },
                ),
                (
                    3,
                    ClassAttributes {
                        annotations: Some(vec![0, 0]),
                        type_annotations: Some(vec![0, 0]),
                        signature: Some(vec![66]),
                    },
                ),
            ]),
            string: 1,
            value: 0,
            coder: 12,
            payload: 24,
        }
    }
    #[test]
    fn mirror_rows_distinguish_unavailable_absent_empty_and_present() -> Result<()> {
        let [annotations, types, signatures] = plan().tables(4, 16)?;
        assert_eq!(annotations.bytes, [0, 1, 0, 8, 0, 0, 0, 0]);
        assert_eq!(annotations.rows[0], [2, 6, 0, 0]);
        assert_eq!(annotations.rows[3], [2, 2, 6, 0]);
        assert_eq!(types.rows[0], [2, 0, 0, 0]);
        assert_eq!(types.rows[3], [2, 2, 0, 0]);
        assert_eq!(signatures.bytes, [65, 0, 0x16, 0x4e, 0, 0xd8, 66, 0]);
        assert_eq!(signatures.rows[3], [2, 1, 3, 0]);
        for t in [annotations, types, signatures] {
            for i in [2, 4, 6] {
                assert_eq!(t.rows[i], [0; 4]);
            }
            for i in [1, 5, 7, 15] {
                assert_eq!(t.rows[i], [1, 0, 0, 0]);
            }
        }
        Ok(())
    }

    #[test]
    fn cached_tables_require_exact_methods_and_layout() -> Result<()> {
        let mut p = plan();
        let mut methods: Vec<Method> = SPECS
            .iter()
            .enumerate()
            .map(|(i, &(_, name, desc, access, operation))| Method {
                method: i + 10,
                class_id: 1,
                class_sha256: "ab".repeat(32),
                name: name.into(),
                descriptor: desc.into(),
                access,
                operation,
                assembly_unit: 4,
            })
            .collect();
        let src = p.source(4, 16, &methods)?;
        assert!(src.contains("QWORD OFFSET boom_client_annotations_data,8"));
        assert!(src.contains("QWORD OFFSET boom_client_type_annotations_data,2"));
        assert!(src.contains("QWORD 4,OFFSET boom_layout1"));
        assert_eq!(
            src.matches("jmp boom_class_raw_annotations_service")
                .count(),
            2
        );
        assert_eq!(
            src.matches("jmp boom_class_generic_signature_service")
                .count(),
            1
        );
        assert!(p.source(4, 16, &methods[..2]).is_err());
        methods.swap(0, 1);
        assert!(p.source(4, 16, &methods).is_err());
        methods.swap(0, 1);
        p.coder = p.payload;
        assert!(p.source(4, 16, &methods).is_err());
        p.first_array = usize::MAX;
        assert!(p.tables(4, 16).is_err());
        Ok(())
    }
}
