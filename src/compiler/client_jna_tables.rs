//! Relocate the shared assembly JNA services against this client image.
//! No Java identities or heap offsets are transferred from the server.
use super::{
    batch_catalog::Catalog,
    batch_metadata::descriptor_id,
    client_jimage as image,
    client_jna::{self as jna, Member, class},
    client_process::Field,
    original_replay::ReplaySession,
};
use anyhow::{Context, Result, ensure};
use std::fmt::Write as _;

// Measured Windows x64 ABI used by scripts/jna-init-ids-assembly.py.
// Name, descriptor slot, storage size and libffi tag. All alignments equal
// the size on this target. double and longdouble share the same descriptor.
const FFI: [(&str, usize, u8, u8); 13] = [
    ("void", 0, 1, 0),
    ("float", 1, 4, 2),
    ("double", 2, 8, 3),
    ("longdouble", 2, 8, 3),
    ("uint8", 3, 1, 5),
    ("sint8", 4, 1, 6),
    ("uint16", 5, 2, 7),
    ("sint16", 6, 2, 8),
    ("uint32", 7, 4, 9),
    ("sint32", 8, 4, 10),
    ("uint64", 9, 8, 11),
    ("sint64", 10, 8, 12),
    ("pointer", 11, 8, 14),
];

fn method(c: &Catalog, (owner, name, desc, access): Member) -> Result<(usize, usize)> {
    let cid = class(c, owner)?;
    let node = &c.nodes[cid];
    let mut found = node
        .methods
        .iter()
        .enumerate()
        .filter(|(_, m)| m.name == name && m.descriptor == desc);
    let (index, m) = found
        .next()
        .with_context(|| format!("Missing {owner}.{name}{desc}"))?;
    ensure!(
        found.next().is_none() && m.access == access,
        "Mismatched JNA dependency {owner}.{name}{desc}"
    );
    Ok((cid, node.method_ids[index]))
}

fn field((owner, name, desc, access): Member) -> Field {
    Field {
        owner,
        name,
        desc,
        access,
    }
}
fn cell(c: &Catalog, spec: Member) -> Result<String> {
    let f = field(spec);
    ensure!(f.access & 8 != 0, "Expected JNA static field");
    let (cid, index) = f.member(c)?;
    Ok(format!("OFFSET boom_s{cid}_{index}"))
}

fn fields(dst: &mut String, s: &ReplaySession<'_>, items: &[Member]) -> Result<()> {
    for &spec in items {
        let f = field(spec);
        let (cid, index) = f.member(s.catalog())?;
        let offset = f.offset(s)?;
        let width = super::hierarchy::storage_bytes(f.desc)?;
        writeln!(
            dst,
            " DWORD {cid},{offset},{width},{index}\n QWORD OFFSET boom_layout{cid}"
        )?;
    }
    Ok(())
}

fn core(dst: &mut String, s: &ReplaySession<'_>) -> Result<()> {
    let c = s.catalog();
    writeln!(dst, ".const\nALIGN 8\njna_core_classes LABEL BYTE")?;
    for (name, primitive) in jna::CORE {
        let cid = class(c, name)?;
        let (tag, slot) = if let Some(descriptor) = primitive {
            let tag = descriptor_id(c, s.universe(), "bootstrap", descriptor)?;
            let slot = cell(c, (name, "TYPE", "Ljava/lang/Class;", 0x19))?;
            (tag.to_string(), slot)
        } else {
            ("-1".into(), "0".into())
        };
        writeln!(
            dst,
            " DWORD {cid},{tag}\n QWORD OFFSET boom_class{cid},OFFSET boom_java_class_roots+{},{slot}",
            cid * 8
        )?;
    }
    writeln!(dst, "jna_core_methods LABEL BYTE")?;
    for spec in jna::CORE_METHODS {
        let (cid, id) = method(c, spec)?;
        writeln!(dst, " DWORD {id},{cid}\n QWORD OFFSET boom_m{id}")?;
    }
    writeln!(dst, "jna_core_fields LABEL BYTE")?;
    fields(dst, s, &jna::CORE_FIELDS)?;
    let digest = (0..jna::DLL_SHA.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&jna::DLL_SHA[i..i + 2], 16).map(|v| v.to_string()))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    writeln!(dst, "jna_file_digest BYTE {}", digest.join(","))?;
    let sizes = jna::SIZES.map(|(_, size)| size.to_string());
    writeln!(dst, "jna_abi_sizes BYTE {}", sizes.join(","))?;
    let version = "7.0.0"
        .encode_utf16()
        .map(|u| u.to_string())
        .collect::<Vec<_>>();
    writeln!(
        dst,
        "jna_abi_version_text WORD {}\nJNA_VERSION_UNITS EQU {}",
        version.join(","),
        version.len()
    )?;
    for (sym, name, desc) in [
        ("JNA_FROM_CLASS", "fromClass", "Ljava/lang/Class;"),
        ("JNA_IMPL_NAME", "name", "Ljava/lang/String;"),
        ("JNA_BUILTIN", "isBuiltin", "Z"),
    ] {
        let offset = field((image::IMPL, name, desc, 0x10)).offset(s)?;
        writeln!(dst, "{sym} EQU {offset}")?;
    }
    for (key, value) in [
        ("JNA_CALLER_ROOT", class(c, jna::OWNER)? * 8),
        ("JNA_FILE_BYTES", jna::DLL_SIZE),
        ("JNA_CLASS_COUNT", jna::CORE.len()),
        ("JNA_METHOD_COUNT", jna::CORE_METHODS.len()),
        ("JNA_FIELD_COUNT", jna::CORE_FIELDS.len()),
    ] {
        writeln!(dst, "{key} EQU {value}")?;
    }
    Ok(())
}

fn ffi_descriptors(dst: &mut String) -> Result<()> {
    writeln!(dst, "ALIGN 8\njna_id_ffi_types LABEL BYTE")?;
    let mut next = 0;
    for (_, slot, size, tag) in FFI {
        if slot == next {
            writeln!(dst, " QWORD {size}\n WORD {size},{tag}\n DWORD 0\n QWORD 0")?;
            next += 1;
        }
    }
    Ok(())
}

fn ids(dst: &mut String, s: &ReplaySession<'_>) -> Result<()> {
    let c = s.catalog();
    writeln!(dst, "ALIGN 8\njna_id_size_fields LABEL BYTE")?;
    for (name, _) in jna::SIZES {
        writeln!(dst, " QWORD {}", cell(c, (jna::OWNER, name, "I", 0x19))?)?;
    }
    writeln!(dst, "jna_id_classes LABEL BYTE")?;
    for name in jna::APP {
        let cid = class(c, name)?;
        writeln!(
            dst,
            " DWORD {cid},0\n QWORD OFFSET boom_class{cid},OFFSET boom_java_class_roots+{}",
            cid * 8
        )?;
    }
    writeln!(dst, "jna_id_methods LABEL BYTE")?;
    for spec in jna::APP_METHODS {
        let (cid, id) = method(c, spec)?;
        let access = spec.3;
        writeln!(dst, " DWORD {id},{cid},{access},0")?;
        if access & 0x400 != 0 {
            writeln!(dst, " QWORD 0")?;
        } else {
            writeln!(dst, " QWORD OFFSET boom_m{id}")?;
        }
    }
    writeln!(dst, "jna_id_fields LABEL BYTE")?;
    fields(dst, s, &jna::APP_FIELDS)?;
    ffi_descriptors(dst)?;
    writeln!(dst, "jna_id_pointer_fields LABEL BYTE")?;
    let ffi = class(c, jna::FFI_TYPES)?;
    for (name, slot, _, _) in FFI {
        let expected = format!("ffi_type_{name}");
        let mut found = c.nodes[ffi]
            .fields
            .iter()
            .enumerate()
            .filter(|(_, f)| f.name == expected);
        let (index, f) = found
            .next()
            .with_context(|| format!("Missing {expected}"))?;
        ensure!(
            found.next().is_none() && f.descriptor == "Lcom/sun/jna/Pointer;" && f.access == 0xa,
            "Invalid field {expected}"
        );
        writeln!(
            dst,
            " QWORD OFFSET boom_s{ffi}_{index},OFFSET jna_id_ffi_types+{}",
            slot * 24
        )?;
    }
    for (key, value) in [
        (
            "JID_PEER_OFFSET",
            field((jna::POINTER, "peer", "J", 4)).offset(s)?,
        ),
        ("JID_CLASS_COUNT", jna::APP.len()),
        ("JID_METHOD_COUNT", jna::APP_METHODS.len()),
        ("JID_FIELD_COUNT", jna::APP_FIELDS.len()),
        ("JID_POINTER_COUNT", FFI.len()),
    ] {
        writeln!(dst, "{key} EQU {value}")?;
    }
    Ok(())
}

pub(super) fn emit(s: &ReplaySession<'_>, chars: usize) -> Result<String> {
    let c = s.catalog();
    let mut out = String::new();
    for name in jna::IMPORTS {
        writeln!(out, "EXTERN {name}:PROC")?;
    }
    core(&mut out, s)?;
    ids(&mut out, s)?;
    writeln!(out, "PUBLIC {}", jna::MODULE)?;
    for source in [
        include_str!("../../native/providers/jna_payload.asm.inc"),
        include_str!("../../native/providers/jna_dispatch.asm.inc"),
        include_str!("../../native/providers/jna_abi.asm.inc"),
        include_str!("../../native/providers/jna_init_ids.asm.inc"),
    ] {
        image::append(&mut out, source);
    }
    let (ptr, ctor) = method(c, (jna::POINTER, "<init>", "(J)V", 1))?;
    let (_, get) = method(c, jna::SUPPORT[0])?;
    let (iae, error) = method(c, jna::SUPPORT[1])?;
    let imp = class(c, image::IMPL)?;
    let string = class(c, "java/lang/String")?;
    let throwable = class(c, "java/lang/Throwable")?;
    // The client shares the Win32 module pool with the JDK. All non-JNA
    // requests keep their original built-in load/unload path.
    for (alias, value) in [
        (
            "boom_native_library_with_jimage_service",
            image::LIBRARY.1.to_owned(),
        ),
        ("boom_native_library_pool", image::LIBRARY.0.to_owned()),
        ("NLL_STRING_LAYOUT", format!("boom_layout{string}")),
        ("NLL_STRING_CHARS", format!("boom_m{chars}")),
        ("NLL_IMPL_LAYOUT", format!("boom_layout{imp}")),
        ("NLL_THROWABLE_TYPE", format!("boom_t{throwable}")),
        ("JNA_GET_PROPERTY", format!("boom_m{get}")),
        ("JNA_IAE_CLASS", format!("boom_class{iae}")),
        ("JNA_IAE_LAYOUT", format!("boom_layout{iae}")),
        ("JNA_IAE_CTOR", format!("boom_m{error}")),
        ("JID_POINTER_LAYOUT", format!("boom_layout{ptr}")),
        ("JID_POINTER_CTOR", format!("boom_m{ctor}")),
    ] {
        ensure!(out.contains(alias), "Missing JNA binding {alias}");
        out = out.replace(alias, &value);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_ffi_descriptors_alias_only_double_and_longdouble() -> Result<()> {
        let mut out = String::new();
        ffi_descriptors(&mut out)?;
        let rows = out
            .split(" LABEL BYTE\n")
            .nth(1)
            .unwrap()
            .lines()
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 12 * 4);
        let mut unique = std::collections::BTreeSet::new();
        for (name, id, size, tag) in FFI {
            assert_eq!(unique.insert(id), name != "longdouble");
            let entry = &rows[4 * id..4 * id + 4];
            assert_eq!(entry[0], format!(" QWORD {size}"));
            assert_eq!(entry[1], format!(" WORD {size},{tag}"));
            assert_eq!(&entry[2..], [" DWORD 0", " QWORD 0"]);
        }
        assert_eq!(&FFI[2..4], &[("double", 2, 8, 3), ("longdouble", 2, 8, 3)]);
        assert_eq!(jna::SIZES.map(|(_, size)| size), [8, 4, 2, 8, 1, 8]);
        Ok(())
    }
}
