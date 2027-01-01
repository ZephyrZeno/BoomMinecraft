//! Connect the client to the existing MASM standard-stream registration
//! service. Use this image's field widths and offsets, never a host VM layout.
use super::{
    batch_class_bootstrap::{Method, native_adapter},
    batch_compile::{Symbols, write_unit},
    client_graph,
    client_metadata::{AssemblyPass, Group},
    file_descriptors, hierarchy,
    original_replay::ReplaySession,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
};

pub(super) const GROUP: &str = "file-bootstrap";
const INPUT: &str = "java/io/FileInputStream";
const OUTPUT: &str = "java/io/FileOutputStream";
const DESCRIPTOR: &str = file_descriptors::OWNER;
const UTF16: &str = "java/lang/StringUTF16";
const POOL: &str = "boom_provider_file_bootstrap_pool";
const SERVICE: &str = "boom_provider_file_bootstrap_service";
pub(super) const SPECS: [(&str, &str, &str, u32); 6] = [
    (INPUT, "initIDs", "()V", 0),
    (OUTPUT, "initIDs", "()V", 1),
    (DESCRIPTOR, "initIDs", "()V", 2),
    (DESCRIPTOR, "getHandle", "(I)J", 3),
    (DESCRIPTOR, "getAppend", "(I)Z", 4),
    (UTF16, "isBigEndian", "()Z", 5),
];

fn offset(layout: &hierarchy::Layout, name: &str, descriptor: &str, access: u16) -> Result<usize> {
    let mut fields = layout
        .fields
        .iter()
        .filter(|f| f.member.owner == layout.class && f.member.name == name);
    let f = fields
        .next()
        .with_context(|| format!("Missing stream field {name}"))?;
    let size = hierarchy::storage_bytes(descriptor)?;
    let reference = descriptor.starts_with('L');
    let prefix = layout
        .reference_prefix
        .checked_mul(8)
        .context("Invalid stream reference prefix")?;
    ensure!(
        fields.next().is_none()
            && f.member.descriptor == descriptor
            && f.member.access == access
            && f.reference == reference
            && f.storage_bytes == size
            && f.offset % size == 0
            && prefix <= layout.payload_bytes
            && (f.offset < prefix) == reference
            && f.offset
                .checked_add(size)
                .is_some_and(|end| end <= layout.payload_bytes),
        "Invalid stream field layout for {name}"
    );
    Ok(f.offset)
}

fn tables(
    input: &hierarchy::Layout,
    output: &hierarchy::Layout,
    fd: &hierarchy::Layout,
) -> Result<String> {
    let mut s = format!(
        ".const\nALIGN 8\nPUBLIC {POOL}\n{POOL} DWORD 04F49464Eh,1\n QWORD OFFSET provider_file_input_pool,OFFSET provider_file_output_pool,OFFSET provider_file_descriptor_pool,0,0\n"
    );
    for (name, layout) in [("input", input), ("output", output)] {
        let at = offset(layout, "fd", "Ljava/io/FileDescriptor;", 0x12)?;
        let id = layout.class;
        writeln!(
            s,
            "ALIGN 8\nprovider_file_{name}_table DWORD 053465442h,1\n QWORD OFFSET boom_layout{id}\n DWORD {at},8\n QWORD 0\n.data\nALIGN 8\nprovider_file_{name}_pool DWORD 05346504Ch,1\n QWORD OFFSET provider_file_{name}_table,0,0\n.const"
        )?;
    }
    writeln!(
        s,
        "ALIGN 8\nprovider_file_descriptor_table DWORD 046445442h,1\n QWORD OFFSET boom_layout{}",
        fd.class
    )?;
    let mut used = BTreeSet::new();
    for (name, ty) in [("fd", "I"), ("handle", "J"), ("append", "Z")] {
        let at = offset(fd, name, ty, 2)?;
        let width = hierarchy::storage_bytes(ty)?;
        ensure!(
            (at..at + width).all(|b| used.insert(b)),
            "Overlapping descriptor fields"
        );
        writeln!(s, " DWORD {at},{width}")?;
    }
    s.push_str(" QWORD 0\n.data\nALIGN 8\nprovider_file_descriptor_pool DWORD 04644504Ch,1\n QWORD OFFSET provider_file_descriptor_table,0,0\n");
    Ok(s)
}

pub(super) fn build(session: &ReplaySession<'_>, assembly: &mut AssemblyPass<'_>) -> Result<Group> {
    let root = assembly.root;
    let catalog = session.catalog();
    let layout = |name: &str| -> Result<&hierarchy::Layout> {
        let id = catalog.lookup("bootstrap", name)?;
        let entry = &session.layouts()[id];
        let value = entry.candidate.as_ref().context("Missing stream layout")?;
        ensure!(
            entry.diagnostic.is_none()
                && value.class == id
                && entry.source_sha256 == catalog.nodes[id].origin.sha256,
            "Unverified stream layout"
        );
        Ok(value)
    };
    let mut body = tables(layout(INPUT)?, layout(OUTPUT)?, layout(DESCRIPTOR)?)?;
    // Symbols::module emits external declarations for the final client unit.
    for line in include_str!("../../native/providers/file_bootstrap.asm.inc").lines() {
        if !line.starts_with("EXTERN ") {
            writeln!(body, "{line}")?;
        }
    }
    let mut methods = Vec::new();
    for (owner, name, desc, operation) in SPECS {
        let class_id = catalog.lookup("bootstrap", owner)?;
        let node = &catalog.nodes[class_id];
        let class_flags = match owner {
            UTF16 => 0x10,
            DESCRIPTOR => 0x11,
            _ => 1,
        };
        ensure!(
            node.origin.source_id == "jdk:java.base"
                && node.origin.generated.is_none()
                && node.access & 0x611 == class_flags,
            "Invalid stream service class {owner}"
        );
        let mut slots = node
            .methods
            .iter()
            .enumerate()
            .filter(|(_, m)| m.name == name && m.descriptor == desc);
        let (slot, m) = slots
            .next()
            .with_context(|| format!("Missing {owner}.{name}{desc}"))?;
        ensure!(
            slots.next().is_none() && m.access == 0x10a,
            "Changed stream native {owner}.{name}"
        );
        let method = node.method_ids[slot];
        body.push_str(&native_adapter(method, class_id, POOL, SERVICE, operation));
        serde_json::to_writer(
            &mut methods,
            &Method {
                method,
                class_id,
                class_sha256: node.origin.sha256.clone(),
                name: name.into(),
                descriptor: desc.into(),
                access: m.access,
                operation,
                assembly_unit: 0,
            },
        )?;
        methods.push(b'\n');
    }
    let dir = root.join(GROUP);
    fs::create_dir(&dir)?;
    let unit = write_unit(&Symbols::new()?, &dir.join("0000.asm"), 0, &body, false)?;
    let index = client_graph::archive_file(&dir.join("index.zip"), "methods.jsonl", &methods)?;
    assembly.assemble(&dir, index, vec![unit])
}

pub(super) fn verify_symbols(
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    owners: &BTreeMap<String, usize>,
) -> Result<()> {
    let mut expected = BTreeSet::from([
        "boom_class_ensure32".into(),
        "boom_stream_fields_init".into(),
        "boom_fd_service".into(),
    ]);
    for owner in [INPUT, OUTPUT, DESCRIPTOR, UTF16] {
        expected.insert(format!("boom_class{}", owners[owner]));
        if owner != UTF16 {
            expected.insert(format!("boom_layout{}", owners[owner]));
        }
    }
    ensure!(
        refs == &expected
            && defs.contains(POOL)
            && defs.contains(SERVICE)
            && defs.len() == 2 + 2 * SPECS.len(),
        "Changed client stream imports or exports"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn field(owner: usize, name: &str, descriptor: &str, at: usize) -> hierarchy::FieldSlot {
        let reference = descriptor.starts_with('L');
        hierarchy::FieldSlot {
            member: hierarchy::Member {
                owner,
                index: 0,
                name: name.into(),
                descriptor: descriptor.into(),
                access: if reference { 0x12 } else { 2 },
            },
            offset: at,
            reference,
            storage_bytes: hierarchy::storage_bytes(descriptor).unwrap(),
        }
    }
    #[test]
    fn streams_use_their_own_reference_offsets_and_descriptor_widths() -> Result<()> {
        let stream = |class, at| hierarchy::Layout {
            class,
            payload_bytes: 24,
            reference_prefix: 3,
            fields: vec![field(class, "fd", "Ljava/io/FileDescriptor;", at)],
        };
        let mut fd = hierarchy::Layout {
            class: 5,
            payload_bytes: 24,
            reference_prefix: 1,
            fields: vec![
                field(5, "fd", "I", 16),
                field(5, "handle", "J", 8),
                field(5, "append", "Z", 21),
            ],
        };
        let data = tables(&stream(3, 8), &stream(4, 16), &fd)?;
        assert!(
            data.contains("boom_layout3\n DWORD 8,8") && data.contains("boom_layout4\n DWORD 16,8")
        );
        assert!(data.contains("boom_layout5\n DWORD 16,4\n DWORD 8,8\n DWORD 21,1"));
        assert!(tables(&stream(3, 24), &stream(4, 0), &fd).is_err());
        fd.fields[2].offset = 17;
        assert!(tables(&stream(3, 0), &stream(4, 0), &fd).is_err());
        fd.fields[2].offset = 0;
        assert!(tables(&stream(3, 0), &stream(4, 0), &fd).is_err());
        Ok(())
    }
}
