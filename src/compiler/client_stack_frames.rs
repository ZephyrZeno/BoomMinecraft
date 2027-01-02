//! StackFrameInfo metadata shares the physical order of the live TracePool.
//! The runtime checks the declaration against both the trace and the handle
//! class table. Its only persistent heap references use existing handle roots.
use super::{
    batch_catalog::Catalog,
    batch_frames::FrameMethod,
    batch_metadata,
    client_process::java,
    client_reflection::{offset, words},
    original_replay::ReplaySession,
    symbolic::JavaType,
};
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeMap, fmt::Write as _};

const FRAME: &str = "java/lang/StackFrameInfo";
const MEMBER: &str = "java/lang/invoke/MemberName";
const TOKEN: &str = "java/lang/invoke/ResolvedMethodName";
pub(super) const TRAVERSER: &str = "java/lang/StackStreamFactory$StackFrameTraverser";
pub(super) const ROWS: &str = "boom_client_frame_rows";
pub(super) const TEXT: &str = "boom_client_frame_text";

pub(super) struct Tables {
    pub traverser: usize,
    pub array: usize,
    pub walker_mask: String,
    pub kernel: String,
    pub rows: String,
    pub text: String,
}

#[derive(Default)]
struct Dictionary<'a> {
    index: BTreeMap<&'a str, u32>,
    words: Vec<u32>,
}

impl<'a> Dictionary<'a> {
    // Length in UTF-16 units followed by two units per DWORD. Names need
    // not be ASCII and no string is truncated at a zero byte.
    fn add(&mut self, text: &'a str) -> Result<u32> {
        if let Some(&at) = self.index.get(text) {
            return Ok(at);
        }
        ensure!(!text.is_empty(), "Invalid frame string");
        let at = pack_text(&mut self.words, text)?;
        self.index.insert(text, at);
        Ok(at)
    }
}

// Both method names and SourceFile values are length-prefixed UTF-16.
pub(super) fn pack_text(words: &mut Vec<u32>, text: &str) -> Result<u32> {
    let count = text.encode_utf16().count();
    ensure!(count <= 65535, "Invalid frame string");
    let at = u32::try_from(words.len())?;
    words.push(count as u32);
    let mut units = text.encode_utf16().map(u32::from);
    while let Some(low) = units.next() {
        words.push(low | (units.next().unwrap_or(0) << 16));
    }
    Ok(at)
}

fn member_flags(access: u16, name: &str, class_access: u16, trace: u32) -> u32 {
    let ctor = name == "<init>";
    let kind = if access & 8 != 0 {
        6 // REF_invokeStatic
    } else if ctor || access & 0x12 != 0 || class_access & 0x10 != 0 {
        7 // REF_invokeSpecial
    } else if class_access & 0x200 != 0 {
        9 // REF_invokeInterface
    } else {
        5 // REF_invokeVirtual
    };
    u32::from(access & 0x1dff)
        | (kind << 24)
        | (if ctor { 0x20000 } else { 0x10000 })
        | (if trace & 8 != 0 { 0x100000 } else { 0 })
}

fn metadata(c: &Catalog, frames: &[FrameMethod]) -> Result<(Vec<u32>, Vec<u32>)> {
    ensure!(
        (1..=1048576).contains(&frames.len())
            && frames.windows(2).all(|w| w[0].id < w[1].id)
            && c.methods <= 1048576
            && c.nodes.len() <= 1048576,
        "Invalid StackFrameInfo trace order or capacity"
    );
    let mut text = Dictionary::default();
    let mut rows = Vec::with_capacity(frames.len() * 6);
    for m in frames {
        let node = c
            .nodes
            .get(m.class_id)
            .context("Missing StackFrameInfo owner")?;
        let slot = node
            .method_ids
            .binary_search(&m.id)
            .map_err(|_| anyhow::anyhow!("Missing StackFrameInfo declaration {}", m.id))?;
        let decl = &node.methods[slot];
        ensure!(
            m.id < c.methods
                && node.id == m.class_id
                && m.loader == node.key.loader
                && m.class_name == node.key.name
                && m.source_id == node.origin.source_id
                && m.class_sha256 == node.origin.sha256
                && m.name == decl.name
                && m.descriptor == decl.descriptor
                && m.access == decl.access
                && m.flags < 256
                && (m.flags & 32 != 0) == (m.access & 0x100 != 0)
                && (m.flags & 32 != 0) == (m.code_length == 0)
                && (m.flags & 1 != 0) == (m.name == "<init>"),
            "Inconsistent StackFrameInfo declaration {}",
            m.id
        );
        rows.extend([
            m.id as u32,
            m.class_id as u32,
            u32::from(u16::try_from(m.code_length)?) | (m.flags << 16),
            member_flags(m.access, &m.name, node.access, m.flags),
            text.add(&m.name)?,
            text.add(&m.descriptor)?,
        ]);
    }
    ensure!(text.words.len() < 0x2000_0000, "Excessive frame text");
    Ok((rows, text.words))
}

// Only bridge methods from the replay session's validated metafactory pool
// are hidden. Proxies, method-handle forms and user-written lambda bodies
// retain their own policies. The shared trace and access flags stay intact.
fn hidden_lambda(s: &ReplaySession<'_>, m: &FrameMethod) -> Result<bool> {
    if m.flags & 4 == 0 || m.flags & 128 != 0 || !m.assembly_emitted {
        return Ok(false);
    }
    let Some(g) = s.lambdas.generated(m.class_id) else {
        return Ok(false);
    };
    let slot = g
        .entry
        .methods()
        .position(|id| id == m.id)
        .context("Unknown lambda frame method")?;
    ensure!(
        g.entry.class == m.class_id
            && g.ir.class_id == m.class_id
            && g.ir.origin.sha256 == m.class_sha256
            && m.source_id == "boom:lambda-v1"
            && matches!(m.flags, 4 | 5)
            && m.code_sha256.is_some()
            && g.ir
                .methods
                .get(slot)
                .is_some_and(|decl| decl.id == m.id && decl.code_sha256 == m.code_sha256)
            && g.raw
                .methods
                .get(slot)
                .and_then(|raw| raw.code.as_ref())
                .is_some_and(|code| code.bytes.len() == m.code_length),
        "Inconsistent lambda frame {}",
        m.id
    );
    Ok(true)
}

// Use the physical TracePool ordinal, since nominal IDs can have gaps.
fn walker_mask(selected: impl ExactSizeIterator<Item = Result<bool>>) -> Result<String> {
    let count = selected.len();
    ensure!((1..=1048576).contains(&count), "Invalid walker mask size");
    let mut bits = vec![0u32; count.div_ceil(32)];
    for (ordinal, hidden) in selected.enumerate() {
        if hidden? {
            bits[ordinal / 32] |= 1 << (ordinal % 32);
        }
    }
    let mut out = format!(
        "SW_CLIENT_LAMBDA_ROWS EQU {count}\n.const\nALIGN 4\nsw_client_lambda_bits LABEL DWORD\n"
    );
    for chunk in bits.chunks(12) {
        out.push_str(" DWORD ");
        for (i, word) in chunk.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write!(out, "{word}")?;
        }
        out.push('\n');
    }
    Ok(out)
}

fn layout(
    s: &ReplaySession<'_>,
    id: usize,
    bytes: usize,
    refs: usize,
    fields: &[(&str, &str, usize)],
) -> Result<()> {
    let layout = &s.layouts()[id];
    let object = layout
        .candidate
        .as_ref()
        .context("Missing stack frame layout")?;
    ensure!(
        layout.diagnostic.is_none()
            && object.class == id
            && layout.source_sha256 == s.catalog().nodes[id].origin.sha256
            && object.payload_bytes == bytes
            && object.reference_prefix == refs
            && object.fields.len() == fields.len(),
        "Changed stack frame layout {id}"
    );
    for &(name, desc, at) in fields {
        ensure!(
            offset(s, id, name, desc)? == at,
            "Changed stack frame field {name}"
        );
    }
    Ok(())
}

pub(super) fn build(
    s: &ReplaySession<'_>,
    types: &batch_metadata::Summary,
    frames: &[FrameMethod],
) -> Result<Tables> {
    let c = s.catalog();
    let traverser = java(c, TRAVERSER)?;
    let frame = java(c, FRAME)?;
    let member = java(c, MEMBER)?;
    let token = java(c, TOKEN)?;
    let array = s.universe().array_id(
        c,
        "bootstrap",
        &JavaType::field("[Ljava/lang/StackFrameInfo;")?,
    )?;
    ensure!(
        !types.omitted_arrays.contains(&array)
            && [traverser, frame, member, token]
                .iter()
                .all(|id| !types.omitted_classes.contains(id)),
        "Missing client stack frame types"
    );
    layout(
        s,
        frame,
        29,
        3,
        &[
            ("memberName", "Ljava/lang/Object;", 0),
            ("contScope", "Ljdk/internal/vm/ContinuationScope;", 8),
            ("ste", "Ljava/lang/StackTraceElement;", 16),
            ("bci", "I", 24),
            ("retainClassRef", "Z", 28),
        ],
    )?;
    layout(
        s,
        member,
        44,
        5,
        &[
            ("clazz", "Ljava/lang/Class;", 0),
            ("name", "Ljava/lang/String;", 8),
            ("type", "Ljava/lang/Object;", 16),
            ("method", "Ljava/lang/invoke/ResolvedMethodName;", 24),
            ("resolution", "Ljava/lang/Object;", 32),
            ("flags", "I", 40),
        ],
    )?;
    layout(s, token, 0, 0, &[])?;
    let (data, dict) = metadata(c, frames)?;
    let mut rows = String::new();
    let mut text = String::new();
    words(&mut rows, ROWS, &data)?;
    words(&mut text, TEXT, &dict)?;
    let kernel = render(
        frame,
        member,
        token,
        frames.len(),
        c.methods,
        c.nodes.len(),
        dict.len(),
    );
    Ok(Tables {
        traverser,
        array,
        walker_mask: walker_mask(frames.iter().map(|m| hidden_lambda(s, m)))?,
        kernel,
        rows,
        text,
    })
}

fn render(
    frame: usize,
    member: usize,
    token: usize,
    rows: usize,
    methods: usize,
    classes: usize,
    words: usize,
) -> String {
    let body = include_str!("../../native/kernels/client_stack_frames.asm.inc")
        .replace("@FRAME@", &frame.to_string())
        .replace("@MEMBER@", &member.to_string())
        .replace("@TOKEN@", &token.to_string());
    format!(
        "SW_ROW_COUNT EQU {rows}\nSW_METHOD_COUNT EQU {methods}\nSW_CLASS_COUNT EQU {classes}\nSW_TEXT_WORDS EQU {words}\n.code\n{body}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walker_bitmap_tracks_physical_ordinals_and_rejects_inconsistent_frames() -> Result<()> {
        let mask = walker_mask((0..65).map(|n| Ok(matches!(n, 0 | 31 | 32 | 64))))?;
        assert!(mask.starts_with("SW_CLIENT_LAMBDA_ROWS EQU 65\n"));
        assert!(mask.ends_with(" DWORD 2147483649,1,1\n"));
        assert!(walker_mask(std::iter::empty()).is_err());
        assert!(walker_mask(std::iter::once(Err(anyhow::anyhow!("bad frame")))).is_err());
        Ok(())
    }

    #[test]
    fn member_kinds_respect_static_private_final_interface_and_caller_flags() {
        for (access, name, owner, trace, expected) in [
            (1, "f", 1, 0, 0x05010001),
            (0x109, "native", 1, 32, 0x06010109),
            (1, "<init>", 1, 1, 0x07020001),
            (8, "<clinit>", 1, 0, 0x06010008),
            (1, "f", 0x11, 0, 0x07010001),
            (2, "f", 0x201, 0, 0x07010002),
            (1, "f", 0x201, 0, 0x09010001),
            (9, "g", 1, 8, 0x06110009),
        ] {
            assert_eq!(member_flags(access, name, owner, trace), expected);
        }
    }

    #[test]
    fn frame_dictionary_interns_utf16_and_checks_boundaries() -> Result<()> {
        let long = "a".repeat(65536);
        let mut d = Dictionary::default();
        assert_eq!(d.add("a🚀")?, 0);
        assert_eq!(d.add("()")?, 3);
        assert_eq!(d.add("a🚀")?, 0);
        assert_eq!(d.words, [3, 0xd83d0061, 0xde80, 2, 0x00290028]);
        assert!(d.add("").is_err() && d.add(&long).is_err());
        assert_eq!(d.add(&long[..65535])?, 5);
        Ok(())
    }

    #[test]
    fn stack_frame_uses_live_handle_roots_and_trace_dimensions() {
        let text = render(1, 2, 3, 4, 5, 6, 7);
        assert!(text.contains(
            "SW_ROW_COUNT EQU 4\nSW_METHOD_COUNT EQU 5\nSW_CLASS_COUNT EQU 6\nSW_TEXT_WORDS EQU 7"
        ));
        for symbol in [
            "boom_t1",
            "boom_t2",
            "boom_class3",
            "boom_layout3",
            ROWS,
            TEXT,
            "boom_client_handle_roots",
            "boom_client_handle_classes",
            "lock cmpxchg",
        ] {
            assert!(text.contains(symbol), "{symbol}");
        }
        assert!(!text.contains('@'));
    }
}
