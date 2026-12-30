//! Read-only, classfile-indexed constant pools for java.base reflection.
//! Only bind class references whose accessibility follows from the locked
//! loader and module graph. The assembly provider diagnoses other resolutions.
use super::{
    batch_class_bootstrap::{Method, native_adapter},
    batch_classes::module_source,
    classfile::ClassFile,
    client_reflection::{Header, Spec, class_id_for_type, offset, words},
    original_replay::ReplaySession,
    symbolic::JavaType,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

const CP: &str = "jdk/internal/reflect/ConstantPool";
const POOL: &str = "boom_normal_constant_pool_pool";
pub(super) const SERVICE: &str = "boom_normal_constant_pool_service";
const SHIFT: u32 = 9;
const PAGE: usize = 1 << SHIFT;
const NONE: u32 = u32::MAX;
pub(super) const SPECS: [Spec; 14] = [
    (
        "java/lang/Class",
        "getConstantPool",
        "()Ljdk/internal/reflect/ConstantPool;",
        0x100,
        0,
    ),
    (CP, "getSize0", "(Ljava/lang/Object;)I", 0x102, 1),
    (
        CP,
        "getClassAt0",
        "(Ljava/lang/Object;I)Ljava/lang/Class;",
        0x102,
        2,
    ),
    (
        CP,
        "getClassRefIndexAt0",
        "(Ljava/lang/Object;I)I",
        0x102,
        4,
    ),
    (
        CP,
        "getMemberRefInfoAt0",
        "(Ljava/lang/Object;I)[Ljava/lang/String;",
        0x102,
        9,
    ),
    (
        CP,
        "getNameAndTypeRefIndexAt0",
        "(Ljava/lang/Object;I)I",
        0x102,
        10,
    ),
    (
        CP,
        "getNameAndTypeRefInfoAt0",
        "(Ljava/lang/Object;I)[Ljava/lang/String;",
        0x102,
        11,
    ),
    (CP, "getIntAt0", "(Ljava/lang/Object;I)I", 0x102, 12),
    (CP, "getLongAt0", "(Ljava/lang/Object;I)J", 0x102, 13),
    (CP, "getFloatAt0", "(Ljava/lang/Object;I)F", 0x102, 14),
    (CP, "getDoubleAt0", "(Ljava/lang/Object;I)D", 0x102, 15),
    (
        CP,
        "getStringAt0",
        "(Ljava/lang/Object;I)Ljava/lang/String;",
        0x102,
        16,
    ),
    (
        CP,
        "getUTF8At0",
        "(Ljava/lang/Object;I)Ljava/lang/String;",
        0x102,
        17,
    ),
    (CP, "getTagAt0", "(Ljava/lang/Object;I)B", 0x102, 18),
];

#[derive(Default)]
pub(super) struct Sources(BTreeMap<usize, Source>);
struct Source {
    data: Vec<u8>,
    offsets: Vec<u32>,
    targets: Vec<(usize, usize)>,
}
#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct Summary {
    pages: usize,
    classes: usize,
    entries: usize,
    bytes: usize,
    resolved: usize,
}

fn accessible(session: &ReplaySession<'_>, owner: usize, name: &str) -> Result<Option<usize>> {
    let c = session.catalog();
    let from = &c.nodes[owner];
    let loader = &from.key.loader;
    let ty = if name.starts_with('[') {
        JavaType::field(name)?
    } else {
        JavaType::Object(name.into())
    };
    let Ok(id) = class_id_for_type(c, session.universe(), loader, &ty) else {
        return Ok(None);
    };
    let base = match &ty {
        JavaType::Array { element, .. } => element.as_ref(),
        other => other,
    };
    let JavaType::Object(base) = base else {
        return Ok(Some(id));
    };
    let Some(target) = c.find(loader, base) else {
        return Ok(None);
    };
    let to = &c.nodes[target];
    if loader != &to.key.loader
        || module_source(c, owner)?.strip_prefix("jdk:")
            != module_source(c, target)?.strip_prefix("jdk:")
    {
        return Ok(None);
    }
    fn package(s: &str) -> &str {
        s.rsplit_once('/').map_or("", |p| p.0)
    }
    Ok((to.access & 1 != 0 || package(&from.key.name) == package(&to.key.name)).then_some(id))
}

fn relocate(start: u32, offset: u32, len: u32) -> Result<u32> {
    if offset == NONE {
        return Ok(NONE);
    }
    ensure!(
        offset < len && len <= i32::MAX as u32 && start <= i32::MAX as u32 - len,
        "Invalid constant pool range"
    );
    Ok(start + offset)
}

impl Sources {
    pub(super) fn capture(
        &mut self,
        session: &ReplaySession<'_>,
        id: usize,
        source: &ClassFile,
    ) -> Result<()> {
        let n = &session.catalog().nodes[id];
        if n.origin.generated.is_some() || n.access & 0x8000 != 0 {
            return Ok(());
        }
        ensure!(
            source.name == n.key.name
                && source.access == n.access
                && source.pool_offsets.first() == Some(&NONE),
            "Changed constant pool owner"
        );
        let mut targets = Vec::new();
        for (slot, &at) in source.pool_offsets.iter().enumerate() {
            if at != NONE && source.pool_bytes.get(at as usize) == Some(&7) {
                let name = source.constant_class(slot.try_into()?)?;
                if let Some(target) = accessible(session, id, &name)? {
                    targets.push((slot, target));
                }
            }
        }
        ensure!(
            self.0
                .insert(
                    id,
                    Source {
                        data: source.pool_bytes.clone(),
                        offsets: source.pool_offsets.clone(),
                        targets
                    }
                )
                .is_none(),
            "Duplicate constant pool owner"
        );
        Ok(())
    }

    // NCPP192 headers share a global directory. All byte and slot offsets
    // in a directory row are local to that owner's page. No cross-page fixups.
    pub(super) fn write(
        self,
        session: &ReplaySession<'_>,
        h: &Header,
        omitted: &BTreeSet<usize>,
        methods: &[Method],
        mut emit: impl FnMut(&str) -> Result<()>,
    ) -> Result<Summary> {
        let c = session.catalog();
        let cp = c.lookup("bootstrap", CP)?;
        let string = c.lookup("bootstrap", "java/lang/String")?;
        let throwable = c.lookup("bootstrap", "java/lang/Throwable")?;
        let array = class_id_for_type(
            c,
            session.universe(),
            "bootstrap",
            &JavaType::field("[Ljava/lang/String;")?,
        )?;
        let value = offset(session, string, "value", "[B")?;
        let coder = offset(session, string, "coder", "B")?;
        let oop = offset(session, cp, "constantPoolOop", "Ljava/lang/Object;")?;
        let cap = h.capacity;
        ensure!(
            [cp, string, throwable, array]
                .iter()
                .all(|id| !omitted.contains(id)),
            "Missing ConstantPool dependency"
        );
        let mut info = Summary::default();
        let mut directory = Vec::with_capacity(cap * 6);
        let mut out = format!(
            "BOOM_NCP_PAGE_SHIFT EQU {SHIFT}\nBOOM_NCP_CLASSES EQU {}\n.const\nALIGN 8\nPUBLIC {POOL}\n{POOL} LABEL DWORD\n",
            h.classes
        );
        for (page, first) in (0..h.classes).step_by(PAGE).enumerate() {
            let mut data = Vec::new();
            let mut entries = Vec::new();
            for id in first..h.classes.min(first + PAGE) {
                let start = u32::try_from(data.len())?;
                let pos = u32::try_from(entries.len() / 2)?;
                let Some(src) = self.0.get(&id).filter(|_| !omitted.contains(&id)) else {
                    directory.extend([pos, 0, 3, start, 0, 0]);
                    continue;
                };
                let len = u32::try_from(src.data.len())?;
                ensure!(
                    len > 0 && len <= i32::MAX as u32 - start,
                    "Oversized constant pool page"
                );
                directory.extend([pos, src.offsets.len().try_into()?, 1, start, len, 0]);
                info.classes += 1;
                data.extend_from_slice(&src.data);
                for &offset in &src.offsets {
                    entries.extend([relocate(start, offset, len)?, NONE]);
                }
                for &(slot, target) in &src.targets {
                    if !omitted.contains(&target) {
                        entries[2 * (pos as usize + slot) + 1] = target.try_into()?;
                        info.resolved += 1;
                    }
                }
            }
            let count = entries.len() / 2;
            ensure!(count <= 0x4000000, "Oversized constant pool index");
            info.entries += count;
            info.bytes += data.len();
            info.pages += 1;
            writeln!(out," DWORD 04E435050h,1,{cap},{count}
 QWORD OFFSET boom_java_class_pool,OFFSET boom_heap_ptr,OFFSET boom_constant_pool_directory,OFFSET boom_client_cp_entries_{page}
 QWORD OFFSET boom_layout{cp},OFFSET boom_t{array},0,OFFSET boom_layout{string}
 QWORD OFFSET boom_class{cp},0,OFFSET boom_java_string_intern_pool
 DWORD {value},{coder}
 QWORD 264
 DWORD 24,8,{oop},1
 QWORD OFFSET boom_client_cp_bytes_{page},{}
 QWORD OFFSET boom_class{},OFFSET boom_layout{},OFFSET boom_m{}
 QWORD OFFSET boom_t{throwable},OFFSET boom_runtime_type_map",data.len(),h.error,h.error,h.error_init)?;
            // A page containing only synthetic classes has no pool data.
            // Point its unused fields at non-null, out-of-range storage.
            if entries.is_empty() {
                entries.extend([NONE, NONE]);
            }
            data.resize(data.len().max(1).next_multiple_of(4), 0);
            let values: Vec<_> = data
                .chunks_exact(4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                .collect();
            let mut body = String::new();
            words(
                &mut body,
                &format!("boom_client_cp_entries_{page}"),
                &entries,
            )?;
            words(&mut body, &format!("boom_client_cp_bytes_{page}"), &values)?;
            emit(&body)?;
        }
        for id in h.classes..cap {
            directory.extend([0, 0, if omitted.contains(&id) { 3 } else { 2 }, 0, 0, 0]);
        }
        words(&mut out, "boom_constant_pool_directory", &directory)?;
        for (label, text) in [
            ("bounds", "Constant pool index out of bounds"),
            ("type", "Wrong type at constant pool index"),
        ] {
            let words: Vec<_> = text.encode_utf16().map(|u| u.to_string()).collect();
            writeln!(
                out,
                "ncp_{label}_message WORD {}\nNCP_{}_UNITS EQU {}",
                words.join(","),
                label.to_uppercase(),
                words.len()
            )?;
        }
        out.push_str(
            &include_str!("../../native/providers/normal_constant_pool.asm.inc")
                .replace("PUBLIC boom_normal_constant_pool_service", ""),
        );
        out.push('\n');
        for m in methods {
            out.push_str(&native_adapter(
                m.method,
                m.class_id,
                POOL,
                SERVICE,
                m.operation,
            ));
        }
        emit(&out)?;
        Ok(info)
    }
}

impl Summary {
    pub(super) fn verify(
        &self,
        classes: usize,
        defs: &BTreeSet<String>,
        refs: &BTreeSet<String>,
    ) -> Result<usize> {
        ensure!(
            self.pages == classes.div_ceil(PAGE)
                && self.classes > 0
                && self.classes <= classes
                && self.entries > self.classes
                && self.resolved <= self.entries
                && self.bytes > 0
                && defs.contains("boom_constant_pool_directory"),
            "Invalid constant pool summary"
        );
        for page in 0..self.pages {
            for name in [
                format!("boom_client_cp_entries_{page}"),
                format!("boom_client_cp_bytes_{page}"),
            ] {
                ensure!(
                    defs.contains(&name) && refs.contains(&name),
                    "Unbound constant pool page {page}"
                );
            }
        }
        Ok(self.pages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn constant_pool_holes_and_boundaries() -> Result<()> {
        assert_eq!(relocate(9, NONE, 5)?, NONE);
        assert_eq!(relocate(9, 0, 5)?, 9);
        assert_eq!(relocate(9, 4, 5)?, 13);
        assert!(relocate(9, 5, 5).is_err());
        assert!(relocate(i32::MAX as u32, 0, 2).is_err());
        assert_eq!(
            SPECS.map(|s| s.4),
            [0, 1, 2, 4, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18]
        );
        Ok(())
    }
}
