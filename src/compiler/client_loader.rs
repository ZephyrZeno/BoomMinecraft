//! ClassLoader assertions and identity checks used by ParallelLoaders.
//! The reference service operates on the ordinary, nonmoving Java heap.
use super::{
    batch_class_bootstrap::Method,
    client_process::{Field, java},
    original_replay::ReplaySession,
    symbolic::JavaType,
};
use anyhow::{Context, Result, ensure};

pub(super) const LOADER: &str = "java/lang/ClassLoader";
pub(super) const DIRECTIVES: &str = "java/lang/AssertionStatusDirectives";
pub(super) const REFERENCE: &str = "java/lang/ref/Reference";
pub(super) const PHANTOM: &str = "java/lang/ref/PhantomReference";
pub(super) const FINAL: &str = "java/lang/ref/FinalReference";
pub(super) const ASSERTIONS: (&str, &str) = (
    "boom_class_loader_assertions_pool",
    "boom_class_loader_assertions",
);
pub(super) const REFERENTS: (&str, &str) = (
    "boom_provider_reference_referent_pool",
    "boom_provider_reference_referent_get",
);
pub(super) const REFERENT: Field = Field {
    owner: REFERENCE,
    name: "referent",
    desc: "Ljava/lang/Object;",
    access: 2,
};

pub(super) fn emit(s: &ReplaySession<'_>, methods: &[Method]) -> Result<String> {
    let c = s.catalog();
    let class = java(c, "java/lang/Class")?;
    let d = java(c, DIRECTIVES)?;
    ensure!(
        c.nodes[d].access == 0x20 && c.nodes[d].fields.len() == 5,
        "Unexpected ClassLoader assertion directives"
    );
    let field = |name, desc| {
        Field {
            owner: DIRECTIVES,
            name,
            desc,
            access: 0,
        }
        .offset(s)
    };
    let array = |desc| {
        s.universe()
            .array_id(c, "bootstrap", &JavaType::field(desc)?)
    };
    let string_array = array("[Ljava/lang/String;")?;
    let boolean_array = array("[Z")?;
    let retrieve = methods
        .iter()
        .find(|m| m.name == "retrieveDirectives")
        .context("Missing ClassLoader directive query")?
        .method;
    let (pool, _) = ASSERTIONS;
    let mut body = format!(
        "CLA_CLASS_ID EQU {class}\nCLA_CLASSES EQU {}\nCLA_CLASS_ENABLED EQU {}\nCLA_PACKAGES EQU {}\nCLA_PACKAGE_ENABLED EQU {}\nCLA_DEFAULT EQU {}\n\
        .data\nALIGN 8\nPUBLIC {pool}\n{pool} DWORD 050524E4Ch,1,0,1\n QWORD OFFSET boom_m{retrieve}_native,0\n",
        field("classes", "[Ljava/lang/String;")?,
        field("classEnabled", "[Z")?,
        field("packages", "[Ljava/lang/String;")?,
        field("packageEnabled", "[Z")?,
        field("deflt", "Z")?,
    );
    let assertions = include_str!("../../native/providers/class_loader_assertions.asm.inc")
        .replace("CLA_DIRECTIVES_CLASS", &format!("boom_class{d}"))
        .replace("CLA_LAYOUT", &format!("boom_layout{d}"))
        .replace("CLA_STRING_ARRAY", &format!("boom_t{string_array}"))
        .replace("CLA_BOOLEAN_ARRAY", &format!("boom_t{boolean_array}"))
        .replace("CLA_RETRIEVE", &format!("boom_m{retrieve}_native"));
    body.push_str(&assertions);
    let phantom = java(c, PHANTOM)?;
    let final_ref = java(c, FINAL)?;
    let (owner, _) = REFERENT.member(c)?;
    // The FMAP selects the physical referent slot for every subclass.
    // A fixed offset from Reference alone would corrupt subclass payloads.
    for id in [phantom, final_ref] {
        let n = &c.nodes[id];
        ensure!(
            n.superclass == Some(owner) && n.access == if id == phantom { 0x21 } else { 0x20 },
            "Changed reference hierarchy"
        );
    }
    let map = REFERENT.map_id(s)?;
    let (pool, _) = REFERENTS;
    body.push_str(&format!(
        "\n.const\nALIGN 8\nPUBLIC {pool}\n{pool} DWORD 054454752h,2\n QWORD OFFSET boom_heap_ptr,OFFSET boom_field_map{map}\n QWORD OFFSET boom_runtime_type_map,OFFSET boom_t{phantom},OFFSET boom_t{final_ref}\n"
    ));
    body.push_str(include_str!(
        "../../native/providers/reference_referent_get.asm.inc"
    ));
    body.push('\n');
    Ok(body)
}
