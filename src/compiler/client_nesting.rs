//! Source-backed Class nesting queries. A missing attribute and an
//! unresolvable outer class have different encodings and runtime behavior.
use super::{
    batch_catalog::Catalog,
    batch_class_bootstrap::Method,
    classfile::ClassFile,
    client_reflection::{Spec, words},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

pub(super) const NESTMATES: Spec = (
    "jdk/internal/reflect/Reflection",
    "areNestMates",
    "(Ljava/lang/Class;Ljava/lang/Class;)Z",
    0x109,
    3,
);
pub(super) const SPECS: [Spec; 4] = [
    (
        "java/lang/Class",
        "getSimpleBinaryName0",
        "()Ljava/lang/String;",
        0x102,
        0,
    ),
    (
        "java/lang/Class",
        "getDeclaringClass0",
        "()Ljava/lang/Class;",
        0x102,
        1,
    ),
    (
        "java/lang/Class",
        "getEnclosingMethod0",
        "()[Ljava/lang/Object;",
        0x102,
        2,
    ),
    NESTMATES,
];
const UNAVAILABLE: u32 = u32::MAX;

#[derive(Default)]
pub(super) struct Sources {
    // Reciprocal InnerClasses records in the outer class, resolved with
    // that class's loader. A binary name alone is not a class identity.
    members: BTreeSet<(usize, usize)>,
    nested: BTreeMap<usize, Attributes>,
}
struct Attributes {
    name: Option<String>,
    declaring: Option<String>,
    enclosing: Option<String>,
    method: Option<(String, String)>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    // Text offsets are measured in DWORDs. Class IDs use id+1, since
    // zero is reserved for an absent attribute.
    rows: Vec<[u32; 5]>,
    text: Vec<u32>,
}

impl Sources {
    pub(super) fn capture(&mut self, c: &Catalog, id: usize, raw: &ClassFile) {
        let loader = &c.nodes[id].key.loader;
        for name in &raw.declared_members {
            if let Some(child) = c.find(loader, name) {
                self.members.insert((id, child));
            }
        }
        if raw.inner_class_entry || raw.enclosing_class.is_some() {
            self.nested.insert(
                id,
                Attributes {
                    name: raw.inner_simple_name.clone(),
                    declaring: raw.declaring_class.clone(),
                    enclosing: raw.enclosing_class.clone(),
                    method: raw.enclosing_method.clone(),
                },
            );
        }
    }

    pub(super) fn build(self, c: &Catalog, omitted: &BTreeSet<usize>) -> Result<Plan> {
        let mut plan = Plan {
            rows: vec![[0; 5]; c.nodes.len()],
            text: vec![0],
        };
        let mut offsets = BTreeMap::new();
        let mut text = |value: String| -> Result<u32> {
            if let Some(&offset) = offsets.get(&value) {
                return Ok(offset);
            }
            let offset = pack(&mut plan.text, &value)?;
            offsets.insert(value, offset);
            Ok(offset)
        };
        for (id, a) in self.nested {
            let owner = |name: Option<&str>, reciprocal: bool| -> u32 {
                let Some(name) = name else { return 0 };
                c.find(&c.nodes[id].key.loader, name)
                    .filter(|&v| v != id && !omitted.contains(&v))
                    .filter(|&v| !reciprocal || self.members.contains(&(v, id)))
                    .and_then(|v| u32::try_from(v + 1).ok())
                    .unwrap_or(UNAVAILABLE)
            };
            let row = &mut plan.rows[id];
            if let Some(name) = a.name {
                row[0] = text(name)?;
            }
            row[1] = owner(a.declaring.as_deref(), true);
            row[2] = owner(a.enclosing.as_deref(), false);
            if let Some((name, desc)) = a.method {
                row[3] = text(name)?;
                row[4] = text(desc)?;
            }
        }
        Ok(plan)
    }
}

fn pack(data: &mut Vec<u32>, text: &str) -> Result<u32> {
    let offset = u32::try_from(data.len())?;
    let units: Vec<_> = text.encode_utf16().collect();
    ensure!(
        (1..=65535).contains(&units.len()),
        "Invalid nesting attribute text"
    );
    data.push(units.len() as u32);
    for pair in units.chunks(2) {
        data.push(u32::from(pair[0]) | (u32::from(pair.get(1).copied().unwrap_or(0)) << 16));
    }
    Ok(offset)
}

impl Plan {
    fn validate(&self, classes: usize) -> Result<()> {
        ensure!(
            self.rows.len() == classes
                && self.text.first() == Some(&0)
                && self.text.len() < (1 << 29),
            "Invalid nesting table"
        );
        let mut valid = BTreeSet::from([0u32]);
        let mut pos = 1;
        while pos < self.text.len() {
            valid.insert(pos as u32);
            let len = self.text[pos] as usize;
            pos += 1 + len.div_ceil(2);
            ensure!(
                (1..=65535).contains(&len) && pos <= self.text.len(),
                "Invalid nesting text size"
            );
        }
        for (id, &[name, declaring, enclosing, method, desc]) in self.rows.iter().enumerate() {
            ensure!(
                [name, method, desc].iter().all(|n| valid.contains(n))
                    && (method == 0) == (desc == 0)
                    && (method == 0 || enclosing != 0)
                    && [declaring, enclosing]
                        .into_iter()
                        .all(|n| n == UNAVAILABLE || n as usize <= classes && n as usize != id + 1),
                "Invalid nesting row {id}"
            );
        }
        Ok(())
    }
    pub(super) fn source(
        &self,
        classes: usize,
        capacity: usize,
        array: usize,
        methods: &[Method],
    ) -> Result<String> {
        self.validate(classes)?;
        ensure!(
            methods.len() == SPECS.len()
                && classes < capacity
                && (classes..capacity).contains(&array),
            "Invalid nesting service layout"
        );
        let mut asm = include_str!("../../native/kernels/client_nesting.asm.inc")
            .replace("@CLASSES@", &classes.to_string())
            .replace("@CAPACITY@", &capacity.to_string())
            .replace("@ARRAY@", &array.to_string());
        for (m, (_, name, desc, access, op)) in methods.iter().zip(SPECS) {
            ensure!(
                m.name == name && m.descriptor == desc && m.access == access && m.operation == op,
                "Different Class nesting operation"
            );
            let id = m.method;
            if name == NESTMATES.1 {
                // This is a static Reflection native. Only its declaring class
                // is initialized, never the classes represented by its arguments.
                asm.push_str(&super::batch_frames::client_native_adapter(
                    id,
                    m.class_id,
                    super::client_handles::HOLDERS,
                    "boom_client_nesting",
                    op,
                ));
                continue;
            }
            writeln!(
                asm,
                ".code\nboom_m{id} PROC\n jmp boom_m{id}_native\nboom_m{id} ENDP\nboom_m{id}_native PROC\n mov r9d,{op}\n jmp boom_client_nesting\nboom_m{id}_native ENDP"
            )?;
        }
        words(
            &mut asm,
            "boom_client_nesting_rows",
            self.rows.as_flattened(),
        )?;
        words(&mut asm, "boom_client_nesting_text", &self.text)?;
        Ok(asm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nested_text_offsets_are_word_aligned_and_preserve_utf16() -> Result<()> {
        let mut t = vec![0];
        assert_eq!(pack(&mut t, "A𐐀")?, 1);
        assert_eq!(pack(&mut t, "()V")?, 4);
        assert_eq!(t, [0, 3, 0xd8010041, 0xdc00, 3, 0x00290028, 0x0056]);
        assert!(pack(&mut t, "").is_err());
        Ok(())
    }
    #[test]
    fn nestmates_use_the_handle_class_table_and_a_static_frame() -> Result<()> {
        let p = Plan {
            rows: vec![[0; 5]; 4],
            text: vec![0],
        };
        let mut entries: Vec<Method> = SPECS
            .into_iter()
            .enumerate()
            .map(|(i, (owner, name, desc, access, operation))| Method {
                method: 80 + i,
                class_id: if owner == "java/lang/Class" { 0 } else { 1 },
                class_sha256: "0".repeat(64),
                name: name.to_owned(),
                descriptor: desc.to_owned(),
                access,
                operation,
                assembly_unit: 0,
            })
            .collect();
        let asm = p.source(4, 16, 4, &entries)?;
        assert!(asm.contains("lea rcx,boom_class1\n"));
        assert!(
            asm.contains("lea r8,boom_client_handle_classes\n mov r9d,3\n jmp boom_client_nesting")
        );
        assert!(asm.contains("boom_trace_method83"));
        assert!(!asm.contains("boom_trace_method82"));
        entries[3].access = 0x101;
        assert!(p.source(4, 16, 4, &entries).is_err());
        Ok(())
    }
    #[test]
    fn unresolved_outer_is_distinct_from_absent_and_pair_is_atomic() -> Result<()> {
        let mut text = vec![0];
        let n = pack(&mut text, "method")?;
        let d = pack(&mut text, "()V")?;
        let mut p = Plan {
            rows: vec![[0; 5], [0, UNAVAILABLE, 1, n, d]],
            text,
        };
        p.validate(2)?;
        for bad in [
            [0, 2, 1, n, d],
            [0, 0, 0, n, d],
            [0, 0, 1, n, 0],
            [0, 0, 3, n, d],
            [2, 0, 1, n, d],
        ] {
            p.rows[1] = bad;
            assert!(p.validate(2).is_err());
        }
        Ok(())
    }
}
