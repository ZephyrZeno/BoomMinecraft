//! Build the read-only declaration table for Class.getDeclaredMethods0.
//! Each class maps to a byte range in one page, with no per-method relocations.
//! JVM slots, including holes left by initializers, remain classfile slots.
use super::{
    batch_catalog::Catalog,
    batch_compile::{AssemblyUnit, Symbols, write_unit},
    batch_metadata::PRIMITIVES,
    batch_types::Universe,
    classfile::ReflectionMetadata,
    client_reflection::{class_id_for_type, words},
    symbolic::{JavaType, MethodType},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    path::Path,
};

pub(super) const OWNER: &str = "java/lang/reflect/Method";
pub(super) const INIT: &str = "(Ljava/lang/Class;Ljava/lang/String;[Ljava/lang/Class;Ljava/lang/Class;[Ljava/lang/Class;IILjava/lang/String;[B[B[B)V";
pub(super) const SHIFT: usize = 11;
pub(super) const PAGE: usize = 1 << SHIFT;
const HEADER: usize = 32;

#[derive(Default)]
pub(super) struct Attributes(BTreeMap<(usize, usize), ReflectionMetadata>);

impl Attributes {
    pub(super) fn capture(&mut self, id: usize, slot: usize, m: &ReflectionMetadata) {
        // Most declarations need only the descriptor already held by Catalog.
        if m.signature.is_some()
            || !m.exceptions.is_empty()
            || !m.annotations.is_empty()
            || !m.parameter_annotations.is_empty()
            || !m.annotation_default.is_empty()
        {
            self.0.insert((id, slot), m.clone());
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Summary {
    rows: usize,
    public: usize,
    unavailable: usize,
    bytes: usize,
    pages: usize,
}

fn utf16(data: &mut Vec<u8>, value: &str) -> Result<u16> {
    let start = data.len();
    for ch in value.encode_utf16() {
        data.extend_from_slice(&ch.to_le_bytes());
    }
    let count = u16::try_from((data.len() - start) / 2)?;
    ensure!(count > 0, "Empty reflected name or signature");
    Ok(count)
}

// Row32: byte distance to next row, access/slot, argument/exception counts,
// result ID, name/signature lengths, three individual attribute byte counts.
// Payload: class IDs, UTF-16 strings, then the raw Java attributes in order.
fn row(
    data: &mut Vec<u8>,
    slot: usize,
    access: u16,
    name: &str,
    descriptor: &MethodType,
    meta: &ReflectionMetadata,
    resolve: impl Fn(&JavaType) -> Option<u32>,
) -> Result<bool> {
    let start = data.len();
    data.resize(start + HEADER, 0);
    let mut put_types = || {
        let result = resolve(&descriptor.result)?;
        for ty in &descriptor.parameters {
            data.extend_from_slice(&resolve(ty)?.to_le_bytes());
        }
        for name in &meta.exceptions {
            data.extend_from_slice(&resolve(&JavaType::Object(name.clone()))?.to_le_bytes());
        }
        Some(result)
    };
    let result = put_types();
    let mut info = [0u32; 8];
    info[1] = u32::from(access) | (u32::from(u16::try_from(slot)?) << 16);
    info[3] = result.unwrap_or(u32::MAX);
    if result.is_some() {
        info[2] = u32::from(u16::try_from(descriptor.parameters.len())?)
            | (u32::from(u16::try_from(meta.exceptions.len())?) << 16);
        info[4] = u32::from(utf16(data, name)?);
        if let Some(signature) = &meta.signature {
            info[4] |= u32::from(utf16(data, signature)?) << 16;
        }
        for (word, value) in info[5..].iter_mut().zip([
            &meta.annotations,
            &meta.parameter_annotations,
            &meta.annotation_default,
        ]) {
            *word = value.len().try_into()?;
            data.extend_from_slice(value);
        }
        data.resize(data.len().next_multiple_of(4), 0);
    } else {
        // Keep the visibility and slot. A non-public failure must not affect
        // publicOnly=true, but exposing the declaration must report an error.
        data.truncate(start + HEADER);
    }
    info[0] = (data.len() - start).try_into()?;
    for (dst, word) in data[start..start + HEADER].chunks_exact_mut(4).zip(info) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    Ok(result.is_some())
}

impl Attributes {
    pub(super) fn pages(
        self,
        c: &Catalog,
        u: &Universe,
        omitted: &BTreeSet<usize>,
    ) -> Result<(Summary, Vec<Vec<u8>>)> {
        let mut summary = Summary::default();
        let mut pages = Vec::new();
        let empty = ReflectionMetadata::default();
        let void = c.nodes.len()
            + u.arrays.len()
            + PRIMITIVES
                .iter()
                .position(|&d| d == "V")
                .context("Missing void primitive")?;
        for (page, nodes) in c.nodes.chunks(PAGE).enumerate() {
            let mut data = vec![0u8; (nodes.len() + 1) * 4];
            for (i, node) in nodes.iter().enumerate() {
                ensure!(node.id == page * PAGE + i, "Unordered method owner");
                let begin = u32::try_from(data.len())?;
                data[4 * i..4 * i + 4].copy_from_slice(&begin.to_le_bytes());
                let resolve = |ty: &JavaType| -> Option<u32> {
                    let id = if *ty == JavaType::Void {
                        void
                    } else {
                        class_id_for_type(c, u, &node.key.loader, ty).ok()?
                    };
                    if omitted.contains(&id) {
                        return None;
                    }
                    id.try_into().ok()
                };
                for (slot, m) in node.methods.iter().enumerate() {
                    if matches!(m.name.as_str(), "<clinit>" | "<init>") {
                        continue;
                    }
                    let descriptor = MethodType::parse(&m.descriptor)?;
                    let meta = self.0.get(&(node.id, slot)).unwrap_or(&empty);
                    let ready = row(
                        &mut data,
                        slot,
                        m.access,
                        &m.name,
                        &descriptor,
                        meta,
                        resolve,
                    )?;
                    summary.rows += 1;
                    summary.public += usize::from(m.access & 1 != 0);
                    summary.unavailable += usize::from(!ready);
                }
            }
            let end = u32::try_from(data.len())?;
            let at = nodes.len() * 4;
            data[at..at + 4].copy_from_slice(&end.to_le_bytes());
            summary.bytes += data.len();
            pages.push(data);
        }
        summary.pages = pages.len();
        Ok((summary, pages))
    }
}

fn page_name(id: usize) -> String {
    format!("boom_client_method_page_{id}")
}

impl Summary {
    pub(super) fn directory(&self, out: &mut String) -> Result<()> {
        out.push_str(".const\nALIGN 8\nPUBLIC boom_client_method_pages\nboom_client_method_pages LABEL QWORD\n");
        for i in 0..self.pages {
            writeln!(out, " QWORD OFFSET {}", page_name(i))?;
        }
        Ok(())
    }

    pub(super) fn verify(
        &self,
        classes: usize,
        defs: &BTreeSet<String>,
        refs: &BTreeSet<String>,
    ) -> Result<usize> {
        ensure!(
            self.pages == classes.div_ceil(PAGE)
                && self.rows > 0
                && self.public <= self.rows
                && self.unavailable <= self.rows
                && self.bytes / HEADER >= self.rows
                && defs.contains("boom_client_method_pages")
                && refs.contains("boom_java_string_intern")
                && refs.contains("boom_java_string_intern_pool"),
            "Incomplete reflective method table"
        );
        for i in 0..self.pages {
            let name = page_name(i);
            ensure!(
                defs.contains(&name) && refs.contains(&name),
                "Missing method page {i}"
            );
        }
        Ok(self.pages)
    }
}

pub(super) fn write_pages(
    symbols: &Symbols,
    dir: &Path,
    pages: Vec<Vec<u8>>,
    units: &mut Vec<AssemblyUnit>,
) -> Result<()> {
    for (page, data) in pages.into_iter().enumerate() {
        let mut text = String::new();
        let values: Vec<_> = data
            .chunks_exact(4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .collect();
        words(&mut text, &page_name(page), &values)?;
        let id = units.len();
        units.push(write_unit(
            symbols,
            &dir.join(format!("{id:04}.asm")),
            id,
            &text,
            false,
        )?);
    }
    Ok(())
}

pub(super) fn kernel() -> String {
    include_str!("../../native/kernels/client_methods.asm.inc")
        .replace("@PAGE_SHIFT@", &SHIFT.to_string())
        .replace("@PAGE_MASK@", &(PAGE - 1).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_row_preserves_types_slot_and_individual_attributes() -> Result<()> {
        let mut data = vec![];
        let metadata = ReflectionMetadata {
            exceptions: vec!["E".into()],
            signature: Some("()V".into()),
            annotations: vec![0, 0],
            parameter_annotations: vec![1, 0, 0],
            annotation_default: vec![b'I', 0, 9],
            ..Default::default()
        };
        assert!(row(
            &mut data,
            17,
            0x1041,
            "a🚀",
            &MethodType::parse("(I)V")?,
            &metadata,
            |t| match t {
                JavaType::Int => Some(22),
                JavaType::Void => Some(31),
                JavaType::Object(n) if n == "E" => Some(9),
                _ => None,
            }
        )?);
        let fields: Vec<_> = data[..40]
            .chunks_exact(4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .collect();
        assert_eq!(fields, [60, 0x111041, 0x10001, 31, 0x30003, 2, 3, 3, 22, 9]);
        assert_eq!(
            &data[40..52],
            &[97, 0, 61, 216, 128, 222, 40, 0, 41, 0, 86, 0]
        );
        assert_eq!(&data[52..], &[0, 0, 1, 0, 0, b'I', 0, 9]);
        Ok(())
    }

    #[test]
    fn partial_method_types_leave_a_visible_unavailable_row() -> Result<()> {
        let mut data = vec![];
        let desc = MethodType::parse("(ILmissing;)I")?;
        assert!(!row(
            &mut data,
            3,
            2,
            "f",
            &desc,
            &ReflectionMetadata::default(),
            |ty| (*ty == JavaType::Int).then_some(6)
        )?);
        assert_eq!(data.len(), HEADER);
        assert_eq!(&data[4..8], &[2, 0, 3, 0]);
        assert_eq!(&data[12..16], &[255; 4]);
        assert!(row(
            &mut data,
            5,
            1,
            "g",
            &MethodType::parse("()V")?,
            &ReflectionMetadata::default(),
            |_| Some(8)
        )?);
        assert_eq!(data.len(), HEADER + 36);
        assert_eq!(&data[HEADER + 4..HEADER + 8], &[1, 0, 5, 0]);
        Ok(())
    }
}
