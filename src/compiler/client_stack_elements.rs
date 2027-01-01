//! Backtrace to StackTraceElement[] for the client. Capture debug attributes
//! during the original class scan. Only file and line offsets are new data:
//! method names, owners, flags and Code lengths already live in the walker.
use super::{
    batch_frames::FrameMethod,
    batch_metadata,
    classfile::{ClassFile, LineNumber},
    client_process::{CALLBACKS, Field, Spec, java},
    client_reflection::words,
    client_stack_frames::pack_text,
    original_replay::ReplaySession,
    symbolic::JavaType,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

pub(super) const OWNER: &str = "java/lang/StackTraceElement";
pub(super) const SPEC: Spec = (
    OWNER,
    "initStackTraceElements",
    "([Ljava/lang/StackTraceElement;Ljava/lang/Object;I)V",
    0x10a,
    0,
);
pub(super) const POOL: &str = "boom_client_stack_elements";
pub(super) const SERVICE: &str = "boom_stack_trace_elements_initialize";
pub(super) const NAMES: [usize; 2] = [44, 62];
const SOURCES: &str = "boom_client_source_rows";
const FILES: &str = "boom_client_source_files";
const LINES: &str = "boom_client_source_lines";
const CLASS: &str = "java/lang/Class";
const LOADER: &str = "java/lang/ClassLoader";
const MODULE: &str = "java/lang/Module";
const DESCRIPTOR: &str = "java/lang/module/ModuleDescriptor";
const VERSION: &str = "java/lang/module/ModuleDescriptor$Version";
const STRING: &str = "Ljava/lang/String;";

#[derive(Default)]
pub(super) struct Sources {
    files: Vec<u32>,
    names: BTreeMap<String, u32>,
    methods: Vec<(usize, u32, Vec<u32>)>,
}

// A class may contain multiple unsorted LineNumberTables. At an exact PC
// the first match wins. Between entries the last one at the lower PC wins.
fn intervals(source: &[LineNumber], length: usize) -> Result<Vec<u32>> {
    ensure!(length <= 65535, "Invalid Code length");
    if source.is_empty() {
        return Ok(Vec::new());
    }
    let mut sorted = source.to_vec();
    sorted.sort_by_key(|n| n.pc);
    let mut out = Vec::with_capacity(source.len());
    let mut i = 0;
    while i < sorted.len() {
        let first = &sorted[i];
        ensure!((first.pc as usize) < length, "Line outside Code");
        let pc = u32::from(first.pc);
        out.push(pc | (u32::from(first.line) << 16));
        i += 1;
        while i < sorted.len() && sorted[i].pc == first.pc {
            i += 1;
        }
        let last = sorted[i - 1].line;
        let next = sorted.get(i).map_or(length, |n| n.pc as usize);
        if last != first.line && (pc as usize) + 1 < next {
            out.push((pc + 1) | (u32::from(last) << 16));
        }
    }
    Ok(out)
}

impl Sources {
    fn file(&mut self, name: Option<&str>) -> Result<u32> {
        // Zero is the absent SourceFile, distinct from an explicitly empty name.
        if self.files.is_empty() {
            self.files.push(0);
        }
        let Some(name) = name else { return Ok(0) };
        if let Some(&i) = self.names.get(name) {
            return Ok(i);
        }
        let i = pack_text(&mut self.files, name)?;
        self.names.insert(name.to_owned(), i);
        Ok(i)
    }

    pub(super) fn capture(
        &mut self,
        class: &ClassFile,
        ids: &[usize],
        records: &[FrameMethod],
    ) -> Result<()> {
        let file = self.file(class.source_file.as_deref())?;
        ensure!(
            ids.len() == class.methods.len(),
            "Changed source method count"
        );
        for m in records {
            let i = ids
                .binary_search(&m.id)
                .map_err(|_| anyhow::anyhow!("Missing trace declaration {}", m.id))?;
            let raw = &class.methods[i];
            ensure!(
                raw.name == m.name
                    && raw.descriptor == m.descriptor
                    && raw.access == m.access
                    && raw.code.as_ref().map_or(0, |c| c.bytes.len()) == m.code_length,
                "Changed trace source {}",
                m.id
            );
            self.methods
                .push((m.id, file, intervals(&raw.line_numbers, m.code_length)?));
        }
        Ok(())
    }

    pub(super) fn emit(
        mut self,
        body: &mut String,
        s: &ReplaySession<'_>,
        types: &batch_metadata::Summary,
        frames: &[FrameMethod],
        ids: &[usize; CALLBACKS.len()],
    ) -> Result<String> {
        ensure!(
            !frames.is_empty() && frames.len() == self.methods.len(),
            "Trace source count changed"
        );
        self.methods.sort_unstable_by_key(|x| x.0);
        let mut rows = Vec::with_capacity(2 * frames.len() + 2);
        let mut lines = Vec::new();
        for ((uid, file, table), m) in self.methods.into_iter().zip(frames) {
            ensure!(
                uid == m.id && (file as usize) < self.files.len(),
                "Trace source order changed"
            );
            rows.extend([file, u32::try_from(lines.len())?]);
            lines.extend(table);
        }
        // End sentinel makes even the final method interval self-contained.
        ensure!(
            lines.len() < 0x2000_0000 && self.files.len() < 0x2000_0000,
            "Excessive trace attributes"
        );
        rows.extend([0, lines.len() as u32]);
        let mut out = String::new();
        words(&mut out, SOURCES, &rows)?;
        words(&mut out, FILES, &self.files)?;
        words(
            &mut out,
            LINES,
            if lines.is_empty() { &[0] } else { &lines },
        )?;
        let capacity = frames.last().context("Missing trace")?.id + 1;
        writeln!(
            body,
            "STE_COMPACT EQU 1\nSTE_METHOD_CAPACITY EQU {capacity}\nSTE_LINE_COUNT EQU {}\nSTE_FILE_WORDS EQU {}",
            lines.len(),
            self.files.len()
        )?;
        append(body, s, types, frames.len(), ids)?;
        Ok(out)
    }
}

fn append(
    out: &mut String,
    s: &ReplaySession<'_>,
    types: &batch_metadata::Summary,
    count: usize,
    ids: &[usize; CALLBACKS.len()],
) -> Result<()> {
    let c = s.catalog();
    let ste = java(c, OWNER)?;
    let array = s.universe().array_id(
        c,
        "bootstrap",
        &JavaType::field("[Ljava/lang/StackTraceElement;")?,
    )?;
    ensure!(
        !types.omitted_arrays.contains(&array) && !types.omitted_classes.contains(&ste),
        "Missing stack element types"
    );
    for (key, owner, name, desc, access) in [
        (
            "DECLARING_CLASS_OBJECT",
            OWNER,
            "declaringClassObject",
            "Ljava/lang/Class;",
            0x82,
        ),
        ("CLASS_LOADER_NAME", OWNER, "classLoaderName", STRING, 2),
        ("MODULE_NAME", OWNER, "moduleName", STRING, 2),
        ("MODULE_VERSION", OWNER, "moduleVersion", STRING, 2),
        ("DECLARING_CLASS", OWNER, "declaringClass", STRING, 2),
        ("METHOD_NAME", OWNER, "methodName", STRING, 2),
        ("FILE_NAME", OWNER, "fileName", STRING, 2),
        ("LINE_NUMBER", OWNER, "lineNumber", "I", 2),
        ("CLASS_MODULE", CLASS, "module", "Ljava/lang/Module;", 0x82),
        (
            "CLASS_LOADER",
            CLASS,
            "classLoader",
            "Ljava/lang/ClassLoader;",
            0x12,
        ),
        ("MODULE_NAME_FIELD", MODULE, "name", STRING, 0x12),
        (
            "MODULE_DESCRIPTOR",
            MODULE,
            "descriptor",
            "Ljava/lang/module/ModuleDescriptor;",
            0x12,
        ),
        (
            "DESCRIPTOR_VERSION",
            DESCRIPTOR,
            "version",
            "Ljava/lang/module/ModuleDescriptor$Version;",
            0x12,
        ),
        (
            "DESCRIPTOR_RAW_VERSION",
            DESCRIPTOR,
            "rawVersionString",
            STRING,
            0x12,
        ),
        ("VERSION_STRING", VERSION, "version", STRING, 0x12),
    ] {
        let offset = Field {
            owner,
            name,
            desc,
            access,
        }
        .offset(s)?;
        writeln!(out, "STE_{key} EQU {offset}")?;
    }
    let mut kernel = include_str!("../../native/providers/stack_trace_elements.asm.inc").to_owned();
    for (owner, key) in [
        (MODULE, "STE_MODULE_LAYOUT"),
        (DESCRIPTOR, "STE_DESCRIPTOR_LAYOUT"),
        (VERSION, "STE_VERSION_LAYOUT"),
    ] {
        let id = java(c, owner)?;
        ensure!(
            !types.omitted_classes.contains(&id) && kernel.matches(key).count() == 1,
            "Missing stack element layout {key}"
        );
        kernel = kernel.replace(key, &format!("boom_layout{id}"));
    }
    for (slot, (owner, key)) in NAMES.into_iter().zip([
        (CLASS, "STE_CLASS_NAME_CALLBACK"),
        (LOADER, "STE_LOADER_NAME_CALLBACK"),
    ]) {
        ensure!(
            CALLBACKS[slot] == (owner, "getName", "()Ljava/lang/String;", 1)
                && kernel.matches(key).count() == 1,
            "Changed stack element callback {key}"
        );
        kernel = kernel.replace(key, &format!("boom_m{}", ids[slot]));
    }
    writeln!(out,".const\nALIGN 8\nPUBLIC {POOL}\n{POOL} DWORD 050455453h,1,{count},128
 QWORD OFFSET boom_heap_ptr,OFFSET boom_trace_pool,OFFSET boom_java_class_pool,OFFSET boom_runtime_type_map
 QWORD OFFSET boom_java_vm_properties_pool,OFFSET {SOURCES},OFFSET boom_layout{ste},OFFSET boom_t{array},0,0")?;
    out.push_str(include_str!(
        "../../native/kernels/client_stack_elements.asm.inc"
    ));
    for line in kernel.lines() {
        if !line.starts_with("EXTERN ")
            && !line.starts_with("option ")
            && !line.starts_with("PUBLIC ")
        {
            writeln!(out, "{line}")?;
        }
    }
    Ok(())
}

pub(super) fn verify(defs: &BTreeSet<String>, refs: &BTreeSet<String>) -> Result<()> {
    for name in [POOL, SERVICE, SOURCES, FILES, LINES] {
        ensure!(
            defs.contains(name),
            "Missing client stack trace export {name}"
        );
    }
    for name in [
        SOURCES,
        FILES,
        LINES,
        "boom_client_access_methods",
        "boom_runtime_row",
        "boom_java_vm_properties_pool",
        "boom_trace_pool",
    ] {
        ensure!(
            refs.contains(name),
            "Missing client stack trace reference {name}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_line_pcs_keep_the_exact_and_following_lines() -> Result<()> {
        let raw = [
            (9, 70),
            (0, 16),
            (4, 24),
            (0, 17),
            (4, 25),
            (5, 36),
            (9, 80),
        ]
        .map(|(pc, line)| LineNumber { pc, line });
        let v = intervals(&raw, 10)?;
        let pairs: Vec<_> = v.iter().map(|&w| (w & 65535, w >> 16)).collect();
        assert_eq!(pairs, [(0, 16), (1, 17), (4, 24), (5, 36), (9, 70)]);
        assert!(intervals(&raw, 9).is_err());
        assert!(intervals(&raw, 0).is_err());
        assert!(intervals(&[], 0)?.is_empty());
        assert_eq!(
            intervals(
                &[LineNumber {
                    pc: 65534,
                    line: 65535
                }],
                65535
            )?,
            [0xffff_fffe]
        );
        Ok(())
    }

    #[test]
    fn absent_file_differs_from_empty_and_names_are_shared() -> Result<()> {
        let mut s = Sources::default();
        assert_eq!(s.file(None)?, 0);
        assert_eq!(s.file(Some(""))?, 1);
        assert_eq!(s.file(Some("a🚀"))?, 2);
        assert_eq!(s.file(Some("a🚀"))?, 2);
        assert_eq!(s.files, [0, 0, 3, 0xd83d0061, 0x0000de80]);
        assert!(s.file(Some(&"a".repeat(65536))).is_err());
        Ok(())
    }
}
