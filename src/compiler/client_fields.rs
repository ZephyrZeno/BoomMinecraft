//! Client field reflection shares the declared slot, type, name and storage
//! identity already emitted for Unsafe. Only the extra Java attributes and
//! the trust bit need a side table. No object references are stored here.
use super::{
    batch_catalog::Catalog,
    batch_class_bootstrap::Method,
    batch_frames,
    batch_types::Universe,
    batch_unsafe_fields,
    classfile::{ClassFile, FieldMetadata},
    client_reflection::{Spec, member, offset, words},
    original_replay::ReplaySession,
    symbolic::JavaType,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const OWNER: &str = "java/lang/reflect/Field";
pub(super) const INIT: &str =
    "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;IZILjava/lang/String;[B)V";
const UNSAFE: &str = "jdk/internal/misc/Unsafe";
pub(super) const ERROR: &str = "java/lang/IllegalArgumentException";
pub(super) const SPECS: [Spec; 4] = [
    (
        "java/lang/Class",
        "getDeclaredFields0",
        "(Z)[Ljava/lang/reflect/Field;",
        0x102,
        0,
    ),
    (
        UNSAFE,
        "objectFieldOffset0",
        "(Ljava/lang/reflect/Field;)J",
        0x102,
        1,
    ),
    (
        UNSAFE,
        "staticFieldOffset0",
        "(Ljava/lang/reflect/Field;)J",
        0x102,
        2,
    ),
    (
        UNSAFE,
        "staticFieldBase0",
        "(Ljava/lang/reflect/Field;)Ljava/lang/Object;",
        0x102,
        3,
    ),
];
pub(super) const SERVICE: &str = "boom_client_reflected_fields";
const POOL: &str = "boom_java_unsafe_field_pool";
pub(super) const INDEX: &str = "boom_client_field_attributes";
const PAYLOAD: &str = "boom_client_field_payload";
const TRUSTED: u32 = 1 << 31;

#[derive(Default)]
pub(super) struct Attributes {
    entries: BTreeMap<usize, FieldMetadata>,
    records: BTreeSet<usize>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Summary {
    pub(super) owner: usize,
    pub(super) constructor: usize,
    pub(super) error_init: usize,
    pub(super) array: usize,
    rows: usize,
    public: usize,
    trusted: usize,
    signatures: usize,
    annotated: usize,
    bytes: usize,
}

// The low 31 bits are a byte offset. Offset zero points at a pair of
// zero lengths and is shared by fields with neither attribute.
fn pack(
    bytes: &mut Vec<u8>,
    meta: Option<&FieldMetadata>,
    access: u16,
    record_or_hidden: bool,
) -> Result<u32> {
    let flags = if access & 0x10 != 0 && (access & 8 != 0 || record_or_hidden) {
        TRUSTED
    } else {
        0
    };
    let Some(meta) = meta else { return Ok(flags) };
    let at = u32::try_from(bytes.len())?;
    ensure!(
        at >= 8 && at < TRUSTED && at % 4 == 0,
        "Invalid field attribute offset"
    );
    let signature = meta.signature.as_deref().unwrap_or("");
    let n = u32::try_from(signature.encode_utf16().count())?;
    ensure!(
        n <= 65535 && (n != 0 || !meta.annotations.is_empty()),
        "Invalid field attribute lengths"
    );
    bytes.extend_from_slice(&n.to_le_bytes());
    bytes.extend_from_slice(&u32::try_from(meta.annotations.len())?.to_le_bytes());
    for unit in signature.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&meta.annotations);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    Ok(at | flags)
}

impl Attributes {
    pub(super) fn capture(
        &mut self,
        c: &Catalog,
        u: &Universe,
        id: usize,
        source: &ClassFile,
    ) -> Result<()> {
        let node = &c.nodes[id];
        ensure!(
            node.fields.len() == source.field_info.len()
                && node
                    .fields
                    .iter()
                    .zip(&source.field_info)
                    .all(|(a, b)| a.name == b.name
                        && a.access == b.access
                        && a.descriptor == b.descriptor),
            "Field declarations differ for class {id}"
        );
        if source.record_components.is_some()
            && source.access & 0x10 != 0
            && source.super_name == "java/lang/Record"
        {
            self.records.insert(id);
        }
        for (&slot, meta) in &source.field_reflection {
            ensure!(
                slot < node.fields.len()
                    && self
                        .entries
                        .insert(u.field_ids[id] + slot, meta.clone())
                        .is_none(),
                "Invalid reflected field slot"
            );
        }
        Ok(())
    }

    pub(super) fn build(
        mut self,
        c: &Catalog,
        u: &Universe,
        capacity: usize,
    ) -> Result<(Summary, String)> {
        let (owner, constructor) = member(c, OWNER, "<init>", INIT, 0)?;
        let (_, error_init) = member(c, ERROR, "<init>", "()V", 1)?;
        let array = u.array_id(
            c,
            "bootstrap",
            &JavaType::field("[Ljava/lang/reflect/Field;")?,
        )?;
        let mut summary = Summary {
            owner,
            constructor,
            error_init,
            array,
            rows: capacity,
            public: 0,
            trusted: 0,
            signatures: 0,
            annotated: 0,
            bytes: 0,
        };
        let mut offsets = Vec::with_capacity(capacity);
        let mut bytes = vec![0; 8];
        for node in &c.nodes {
            ensure!(
                offsets.len() == u.field_ids[node.id],
                "Reordered Unsafe field table"
            );
            let special = self.records.contains(&node.id) || node.origin.generated.is_some();
            for f in &node.fields {
                let meta = self.entries.remove(&offsets.len());
                let index = pack(&mut bytes, meta.as_ref(), f.access, special)?;
                summary.trusted += usize::from(index & TRUSTED != 0);
                summary.public += usize::from(f.access & 1 != 0);
                if let Some(m) = meta {
                    summary.signatures += usize::from(m.signature.is_some());
                    summary.annotated += usize::from(!m.annotations.is_empty());
                }
                offsets.push(index);
            }
        }
        ensure!(
            self.entries.is_empty() && offsets.len() == capacity && bytes.len() < TRUSTED as usize,
            "Inconsistent field attribute coverage"
        );
        summary.bytes = bytes.len();
        let mut data = String::new();
        words(&mut data, INDEX, &offsets)?;
        let payload: Vec<_> = bytes
            .chunks_exact(4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .collect();
        words(&mut data, PAYLOAD, &payload)?;
        Ok((summary, data))
    }
}

impl Summary {
    pub(super) fn kernel(&self, s: &ReplaySession<'_>, methods: &[Method]) -> Result<String> {
        let c = s.catalog();
        let field = self.owner;
        let mut src = String::new();
        ensure!(methods.len() == SPECS.len(), "Field native coverage");
        for (m, &(owner, name, desc, access, op)) in methods.iter().zip(&SPECS) {
            ensure!(
                m.operation == op
                    && (m.class_id, m.method) == member(c, owner, name, desc, access)?,
                "Wrong field native"
            );
            src.push_str(&batch_frames::client_native_adapter(
                m.method, m.class_id, POOL, SERVICE, op,
            ));
        }
        let mut asm = include_str!("../../native/kernels/client_fields.asm.inc").to_string();
        for (key, n) in [
            ("FIELD", field),
            ("FIELD_INIT", self.constructor),
            ("FIELD_ARRAY", self.array),
            ("FIELD_COUNT", self.rows),
            ("FIELD_BYTES", self.bytes),
            ("FIELD_ABI", batch_unsafe_fields::CLIENT_FIELD_ABI as usize),
            (
                "FIELD_OWNER",
                offset(s, field, "clazz", "Ljava/lang/Class;")?,
            ),
            ("FIELD_SLOT", offset(s, field, "slot", "I")?),
            ("FIELD_MODS", offset(s, field, "modifiers", "I")?),
            ("FIELD_TYPE", offset(s, field, "type", "Ljava/lang/Class;")?),
            ("FIELD_ERROR", c.lookup("bootstrap", ERROR)?),
            ("FIELD_ERROR_INIT", self.error_init),
            (
                "FIELD_THROWABLE",
                c.lookup("bootstrap", "java/lang/Throwable")?,
            ),
            ("FIELD_UNSAFE", c.lookup("bootstrap", UNSAFE)?),
        ] {
            asm = asm.replace(&format!("@{key}@"), &n.to_string());
        }
        src.push_str(&asm);
        Ok(src)
    }

    pub(super) fn verify(
        &self,
        classes: usize,
        capacity: usize,
        defs: &BTreeSet<String>,
        refs: &BTreeSet<String>,
    ) -> Result<()> {
        ensure!(
            self.owner < classes
                && (classes..capacity).contains(&self.array)
                && (1..=0xffffff).contains(&self.rows)
                && self.bytes >= 8
                && self.bytes < TRUSTED as usize
                && self.bytes % 4 == 0
                && [self.public, self.trusted, self.signatures, self.annotated]
                    .into_iter()
                    .all(|n| n <= self.rows)
                && [SERVICE, INDEX, PAYLOAD]
                    .iter()
                    .all(|&sym| defs.contains(sym))
                && [INDEX, PAYLOAD, POOL, "boom_java_unsafe_field_record"]
                    .iter()
                    .all(|&sym| refs.contains(sym)),
            "Invalid field reflection service"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trusted_finals_keep_the_original_slot() -> Result<()> {
        let mut bytes = vec![0; 8];
        for (flags, special, wanted) in [
            (0x10, false, 0),
            (0x18, false, TRUSTED),
            (0x12, true, TRUSTED),
            (0x8, true, 0),
            (0x1, false, 0),
        ] {
            assert_eq!(pack(&mut bytes, None, flags, special)?, wanted);
        }
        assert_eq!(bytes.len(), 8);
        Ok(())
    }
    #[test]
    fn field_signature_and_annotations_share_no_padding() -> Result<()> {
        let mut bytes = vec![0; 8];
        let m = FieldMetadata {
            signature: Some("T🚀;".into()),
            annotations: vec![0, 1, 0, 7, 0, 0],
        };
        assert_eq!(pack(&mut bytes, Some(&m), 0x19, false)?, TRUSTED | 8);
        assert_eq!(
            &bytes[8..],
            &[
                4, 0, 0, 0, 6, 0, 0, 0, 84, 0, 61, 216, 128, 222, 59, 0, 0, 1, 0, 7, 0, 0, 0, 0
            ]
        );
        let next = FieldMetadata {
            signature: None,
            annotations: vec![0, 0],
        };
        assert_eq!(pack(&mut bytes, Some(&next), 0, false)?, 32);
        assert_eq!(&bytes[32..], &[0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
        Ok(())
    }
}
