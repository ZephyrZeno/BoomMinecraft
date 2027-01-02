//! java.lang.reflect.Array uses dynamic component Class mirrors. Keep the
//! reverse edge in the image so neither allocation nor indexing needs a
//! class-name search or a Java callback to discover the next array type.
use super::{
    batch_catalog::{Catalog, Header},
    batch_class_bootstrap::Method,
    batch_compile::{Symbols, write_unit},
    batch_frames, batch_metadata,
    client_bootstrap::native_declaration,
    client_graph::{self, LinkInputs},
    client_metadata::{AssemblyPass, Group},
    client_process::java,
    client_reflection::{BOXES, Spec, member, words},
    original_replay::ReplaySession,
    symbolic::JavaType,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
};

pub(super) const GROUP: &str = "reflection-arrays";
const OWNER: &str = "java/lang/reflect/Array";
const THROWABLE: &str = "java/lang/Throwable";
const ERRORS: [&str; 4] = [
    "java/lang/NullPointerException",
    "java/lang/NegativeArraySizeException",
    "java/lang/IllegalArgumentException",
    "java/lang/ArrayIndexOutOfBoundsException",
];
pub(super) fn support() -> impl Iterator<Item = &'static str> {
    std::iter::once(THROWABLE).chain(ERRORS).chain(BOXES)
}

// The argument vector uses one 64-bit slot per Java value, including long.
pub(super) const SPECS: [Spec; 7] = [
    (
        OWNER,
        "newArray",
        "(Ljava/lang/Class;I)Ljava/lang/Object;",
        0x10a,
        0,
    ),
    (
        OWNER,
        "multiNewArray",
        "(Ljava/lang/Class;[I)Ljava/lang/Object;",
        0x10a,
        1,
    ),
    (OWNER, "getLength", "(Ljava/lang/Object;)I", 0x109, 2),
    (
        OWNER,
        "get",
        "(Ljava/lang/Object;I)Ljava/lang/Object;",
        0x109,
        3,
    ),
    (OWNER, "getShort", "(Ljava/lang/Object;I)S", 0x109, 4),
    (OWNER, "getInt", "(Ljava/lang/Object;I)I", 0x109, 5),
    (OWNER, "getLong", "(Ljava/lang/Object;I)J", 0x109, 6),
];

fn boxes() -> impl Iterator<Item = (&'static str, String)> {
    BOXES
        .into_iter()
        .zip(batch_metadata::PRIMITIVES)
        .map(|(owner, prim)| (owner, format!("({prim})L{owner};")))
}
const COMPONENTS: &str = "boom_client_array_components";
const SERVICE: &str = "boom_client_array_create";
const MASK: u32 = 0xffffff;

pub(super) fn declarations(c: &Catalog) -> Result<Vec<Method>> {
    SPECS
        .iter()
        .map(|&s| native_declaration(c, 0x31, s))
        .collect()
}

// A rank of 255 is terminal. No array may have void as its component.
fn edges(capacity: usize, void: usize, pairs: &[(usize, usize, usize)]) -> Result<Vec<u32>> {
    ensure!(
        capacity <= MASK as usize && void < capacity,
        "Invalid array type domain"
    );
    let mut table = vec![0u32; capacity];
    table[void] = 255 << 24;
    for &(component, array, rank) in pairs {
        ensure!(
            component < capacity
                && array > 0
                && array < capacity
                && component != void
                && array != void
                && (1..=255).contains(&rank),
            "Invalid array component"
        );
        ensure!(
            table[component] & MASK == 0 && table[array] >> 24 == 0,
            "Ambiguous array edge"
        );
        table[component] |= array as u32;
        table[array] |= (rank as u32) << 24;
    }
    for &(component, _, rank) in pairs {
        ensure!(
            (table[component] >> 24) as usize + 1 == rank,
            "Array rank does not match component"
        );
    }
    Ok(table)
}

fn components(session: &ReplaySession<'_>, types: &batch_metadata::Summary) -> Result<Vec<u32>> {
    let c = session.catalog();
    let u = session.universe();
    let omitted: BTreeSet<_> = types
        .omitted_classes
        .iter()
        .chain(&types.omitted_arrays)
        .copied()
        .collect();
    let void = u.primitive_start()
        + batch_metadata::PRIMITIVES
            .iter()
            .position(|&p| p == "V")
            .context("Missing void type")?;
    let mut pairs = Vec::new();
    for row in &u.arrays {
        if omitted.contains(&row.id) {
            continue;
        }
        let component =
            batch_metadata::array_component(c, u, &row.defining_loader, &row.descriptor)?;
        ensure!(!omitted.contains(&component), "Unresolved array component");
        let rank = row.descriptor.bytes().take_while(|&b| b == b'[').count();
        pairs.push((component, row.id, rank));
    }
    edges(types.type_capacity, void, &pairs)
}

pub(super) fn build(
    session: &ReplaySession<'_>,
    types: &batch_metadata::Summary,
    assembly: &mut AssemblyPass<'_>,
) -> Result<Group> {
    let root = assembly.root;
    let c = session.catalog();
    let array = session
        .universe()
        .array_id(c, "bootstrap", &JavaType::field("[I")?)?;
    ensure!(!types.omitted_arrays.contains(&array), "Missing int[] type");
    let mut body = String::from(".const\nALIGN 8\ncar_errors LABEL QWORD\n");
    for name in ERRORS {
        let (id, init) = member(c, name, "<init>", "()V", 1)?;
        writeln!(
            body,
            " QWORD OFFSET boom_class{id},OFFSET boom_layout{id},OFFSET boom_m{init}"
        )?;
    }
    body.push_str("car_boxes LABEL QWORD\n");
    for (owner, desc) in boxes() {
        let (_, id) = member(c, owner, "valueOf", &desc, 9)?;
        writeln!(body, " QWORD OFFSET boom_m{id}")?;
    }
    body.push_str(
        &include_str!("../../native/kernels/client_arrays.asm.inc")
            .replace("@CAPACITY@", &types.type_capacity.to_string())
            .replace("@INT_ARRAY@", &array.to_string())
            .replace("@THROWABLE@", &java(c, THROWABLE)?.to_string()),
    );
    let mut data = Vec::new();
    for m in declarations(c)? {
        body.push_str(&batch_frames::client_native_adapter(
            m.method,
            m.class_id,
            COMPONENTS,
            SERVICE,
            m.operation,
        ));
        serde_json::to_writer(&mut data, &m)?;
        data.push(b'\n');
    }
    let dir = root.join(GROUP);
    fs::create_dir(&dir)?;
    let symbols = Symbols::new()?;
    let mut table = String::new();
    words(&mut table, COMPONENTS, &components(session, types)?)?;
    let units = vec![
        write_unit(&symbols, &dir.join("0000.asm"), 0, &body, false)?,
        write_unit(&symbols, &dir.join("0001.asm"), 1, &table, false)?,
    ];
    let index = client_graph::archive_file(&dir.join("index.zip"), "methods.jsonl", &data)?;
    assembly.assemble(&dir, index, units)
}

pub(super) fn verify(
    link: &LinkInputs,
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    owners: &BTreeMap<&str, Header>,
    units: usize,
) -> Result<()> {
    let mut exports = BTreeSet::from([SERVICE.to_owned(), COMPONENTS.to_owned()]);
    let mut imports = BTreeSet::from([
        "boom_heap_ptr".to_owned(),
        "boom_runtime_type_map".to_owned(),
        "boom_java_class_pool".to_owned(),
        "boom_batch_type_descriptors".to_owned(),
        "boom_trace_pool".to_owned(),
        "boom_java_check_deep_stack".to_owned(),
        format!("boom_t{}", owners[THROWABLE].class_id),
        format!("boom_class{}", owners[OWNER].class_id),
    ]);
    for (_, name, desc, access, _) in SPECS {
        let m = owners[OWNER]
            .methods
            .iter()
            .find(|m| m.name == name && m.descriptor == desc && m.access == access)
            .context("Missing Array native")?;
        imports.insert(format!("boom_trace_method{}", m.id));
        exports.insert(format!("boom_m{}", m.id));
        exports.insert(format!("boom_m{}_native", m.id));
    }
    for (owner, desc) in boxes() {
        let method = owners[owner]
            .methods
            .iter()
            .find(|m| m.name == "valueOf" && m.descriptor == desc && m.access == 9)
            .context("Missing array boxing method")?;
        ensure!(
            link.defines(&format!("boom_m{}_body", method.id)),
            "Missing array boxing body for {owner}"
        );
        imports.insert(format!("boom_m{}", method.id));
    }
    for name in ERRORS {
        let h = &owners[name];
        let ctor = h
            .methods
            .iter()
            .find(|m| m.name == "<init>" && m.descriptor == "()V" && m.access == 1)
            .context("Missing array exception constructor")?;
        ensure!(
            link.defines(&format!("boom_m{}_body", ctor.id)),
            "Missing array exception body"
        );
        imports.insert(format!("boom_m{}", ctor.id));
        imports.insert(format!("boom_class{}", h.class_id));
        imports.insert(format!("boom_layout{}", h.class_id));
    }
    ensure!(
        imports.iter().all(|s| link.defines(s)),
        "Incomplete reflective array metadata"
    );
    imports.extend(
        [
            COMPONENTS,
            "boom_trace_enter",
            "boom_trace_leave",
            "boom_class_ensure32",
            "boom_java_class_typeid",
            "boom_heap_contains",
            "boom_runtime_row",
            "boom_typed_multi_new",
            "boom_object_new",
            "boom_exception_set32",
        ]
        .map(str::to_owned),
    );
    ensure!(
        units == 2 && *defs == exports && *refs == imports,
        "Unexpected reflective array symbols"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn array_chain_is_order_independent_and_preserves_exact_component_ids() -> Result<()> {
        let rows = edges(8, 7, &[(2, 3, 2), (0, 2, 1), (1, 5, 1), (5, 6, 2)])?;
        assert_eq!(
            rows,
            [
                2, 5, 0x01000003, 0x02000000, 0, 0x01000006, 0x02000000, 0xff000000
            ]
        );
        Ok(())
    }
    #[test]
    fn reject_ambiguous_and_invalid_component_edges() {
        for pairs in [
            vec![(0, 2, 1), (0, 3, 1)],
            vec![(0, 2, 1), (1, 2, 1)],
            vec![(0, 2, 2)],
            vec![(0, 2, 256)],
            vec![(7, 2, 1)],
            vec![(1, 7, 1)],
            vec![(1, 1, 1)],
        ] {
            assert!(edges(8, 7, &pairs).is_err());
        }
    }
}
