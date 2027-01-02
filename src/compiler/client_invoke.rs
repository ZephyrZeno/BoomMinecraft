//! Bind reflected, static, zero-argument reference calls to compiled bodies.
//! Selection is by declaring class and classfile slot. The assembly kernel also
//! verifies name, modifiers, parameter types and result mirror on every call.
use super::{
    batch_class_bootstrap::Method,
    batch_frames,
    client_graph::LinkInputs,
    client_reflection::{Spec, class_id_for_type, offset, words},
    original_replay::ReplaySession,
    symbolic::MethodType,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt::Write as _};

const DESC: &str =
    "(Ljava/lang/reflect/Method;Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;";
pub(super) const SPECS: [Spec; 2] = [
    (
        "jdk/internal/reflect/DirectMethodHandleAccessor$NativeAccessor",
        "invoke0",
        DESC,
        0x10a,
        0,
    ),
    (
        "jdk/internal/reflect/NativeMethodAccessorImpl",
        "invoke0",
        DESC,
        0x10a,
        1,
    ),
];
pub(super) const SERVICE: &str = "boom_provider_method_invoke_service";
const POOL: &str = "boom_client_invoke_pool";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    pub class_id: usize,
    pub slot: usize,
    pub method: usize,
    pub modifiers: u16,
    pub name: String,
    pub descriptor: String,
    pub result: usize,
}

pub(super) fn eligible(access: u16, descriptor: &str) -> bool {
    access & 0x508 == 8 && (descriptor.starts_with("()L") || descriptor.starts_with("()["))
}

pub(super) fn select(
    session: &ReplaySession<'_>,
    ready: &BTreeSet<usize>,
    omitted: &BTreeSet<usize>,
    sensitive: &BTreeSet<(usize, usize)>,
    link: &LinkInputs,
) -> Result<Vec<Target>> {
    let c = session.catalog();
    let mut rows = Vec::new();
    for &class_id in ready.difference(omitted) {
        let n = &c.nodes[class_id];
        for (slot, m) in n.methods.iter().enumerate() {
            if !eligible(m.access, &m.descriptor) || sensitive.contains(&(class_id, slot)) {
                continue;
            }
            let method = n.method_ids[slot];
            if !link.defines(&format!("boom_m{method}_body")) {
                continue;
            }
            let desc = MethodType::parse(&m.descriptor)?;
            let Ok(result) = class_id_for_type(c, session.universe(), &n.key.loader, &desc.result)
            else {
                continue;
            };
            if !omitted.contains(&result) {
                rows.push(Target {
                    class_id,
                    slot,
                    method,
                    modifiers: m.access,
                    name: m.name.clone(),
                    descriptor: m.descriptor.clone(),
                    result,
                });
            }
        }
    }
    ensure!(!rows.is_empty(), "No reflected static targets");
    Ok(rows)
}

pub(super) fn source(
    session: &ReplaySession<'_>,
    h: &super::client_reflection::Header,
    methods: &[Method],
    rows: &[Target],
) -> Result<String> {
    let c = session.catalog();
    let string = c.lookup("bootstrap", "java/lang/String")?;
    let throwable = c.lookup("bootstrap", "java/lang/Throwable")?;
    let cap = h.capacity;
    let mut fields = Vec::new();
    for (name, desc) in [
        ("clazz", "Ljava/lang/Class;"),
        ("slot", "I"),
        ("name", "Ljava/lang/String;"),
        ("returnType", "Ljava/lang/Class;"),
        ("parameterTypes", "[Ljava/lang/Class;"),
        ("modifiers", "I"),
    ] {
        fields.push(u32::try_from(offset(session, h.method, name, desc)?)?);
    }
    for (name, desc) in [("value", "[B"), ("coder", "B")] {
        fields.push(u32::try_from(offset(session, string, name, desc)?)?);
    }
    let mut out=format!(".const\nALIGN 8\nPUBLIC {POOL}\n{POOL} DWORD 04B56494Dh,1,{},{cap}
 QWORD OFFSET boom_heap_ptr,OFFSET boom_java_class_pool,OFFSET boom_runtime_type_map,OFFSET boom_layout{},OFFSET boom_layout{string}
 QWORD OFFSET boom_client_invoke_fields,OFFSET minvoke_records,OFFSET boom_client_invoke_ranges,OFFSET minvoke_selected
 QWORD OFFSET boom_t{throwable}
 DWORD {},0
 QWORD OFFSET boom_java_vm_properties_pool,0,0\n",rows.len(),h.method,h.class_array);
    words(&mut out, "boom_client_invoke_fields", &fields)?;
    let mut ranges = Vec::with_capacity(cap * 2);
    let mut cursor = 0;
    for id in 0..cap {
        let first = cursor;
        while cursor < rows.len() && rows[cursor].class_id == id {
            cursor += 1;
        }
        ranges.extend([u32::try_from(first)?, u32::try_from(cursor - first)?]);
    }
    ensure!(cursor == rows.len(), "Unordered reflected targets");
    words(&mut out, "boom_client_invoke_ranges", &ranges)?;
    out.push_str("ALIGN 8\nminvoke_selected LABEL QWORD\n");
    for t in rows {
        writeln!(
            out,
            " QWORD OFFSET boom_class{},OFFSET boom_m{},0,0",
            t.class_id, t.method
        )?;
    }
    out.push_str("minvoke_records LABEL BYTE\n");
    for (i, t) in rows.iter().enumerate() {
        writeln!(
            out,
            " DWORD {},{},{},{}\n QWORD OFFSET minvoke_name{i}\n DWORD {},{},{i},0\n QWORD 0",
            t.class_id,
            t.slot,
            t.method,
            t.modifiers,
            t.name.encode_utf16().count(),
            t.result
        )?;
    }
    for (i, t) in rows.iter().enumerate() {
        writeln!(out, "minvoke_name{i} LABEL WORD")?;
        for chunk in t.name.encode_utf16().collect::<Vec<_>>().chunks(16) {
            writeln!(
                out,
                " WORD {}",
                chunk
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            )?;
        }
    }
    let mut kernel = include_str!("../../native/providers/method_invoke_static.asm.inc")
        .replace("PUBLIC boom_provider_method_invoke_service", "");
    for (prefix, id, init) in [
        ("MINV_ITE", h.wrapper, h.wrapper_init),
        ("MINV_IAE", h.error, h.error_init),
    ] {
        for (name, symbol) in [
            ("CLASS", format!("boom_class{id}")),
            ("LAYOUT", format!("boom_layout{id}")),
            ("CTOR", format!("boom_m{init}")),
        ] {
            kernel = kernel.replace(&format!("{prefix}_{name}"), &symbol);
        }
    }
    out.push_str(&kernel);
    out.push('\n');
    for m in methods {
        out.push_str(&batch_frames::client_native_adapter(
            m.method,
            m.class_id,
            POOL,
            SERVICE,
            m.operation,
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn static_invoke_requires_reference_result_and_no_arguments() {
        assert!(eligible(9, "()[Lp/Choice;"));
        assert!(eligible(8, "()Ljava/lang/Object;"));
        assert!(eligible(0x18, "()[I"));
        for (access, desc) in [
            (1, "()[I"),
            (8, "(I)[I"),
            (8, "()I"),
            (0x108, "()[I"),
            (0x408, "()[I"),
        ] {
            assert!(!eligible(access, desc));
        }
    }
}
