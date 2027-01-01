//! Exercise the published x64 entry with deliberately different layouts for
//! Method, Constructor and Field. No Java code runs in this test.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::Result;

#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn reflected_members_require_an_exact_declaration() -> Result<()> {
    let mut kernel = include_str!("../native/kernels/client_handles.asm.inc").to_owned();
    for (tag, value) in [
        ("CLASSES", 2),
        ("METHODS", 3),
        ("CAPACITY", 32),
        ("LOADER_COUNT", 3),
        ("PAGE_SHIFT", 4),
        ("PAGE_MASK", 15),
        ("CLASS_ARRAY", 13),
        ("STRING", 14),
        ("BYTE_ARRAY", 15),
        ("MEMBER", 11),
        ("TYPE", 18),
        ("CLASS", 0),
        ("TOKEN", 8),
        ("FLAGS", 16),
        ("NAME", 24),
        ("SIGNATURE", 32),
        ("RETURN", 0),
        ("PARAMS", 8),
        ("REFLECT_METHOD", 12),
        ("REFLECT_CLASS", 0),
        ("REFLECT_SLOT", 8),
        ("REFLECT_MODS", 12),
        ("REFLECT_NAME", 16),
        ("REFLECT_RETURN", 24),
        ("REFLECT_PARAMS", 32),
        ("REFLECT_FIELD", 20),
        ("FIELD_NAME", 0),
        ("FIELD_TYPE", 8),
        ("FIELD_SLOT", 16),
        ("FIELD_TRUSTED", 20),
        ("FIELD_MODS", 24),
        ("FIELD_OWNER", 32),
        ("FIELD_COUNT", 4),
        ("REFLECT_CTOR", 19),
        ("CTOR_CLASS", 8),
        ("CTOR_SLOT", 0),
        ("CTOR_MODS", 4),
        ("CTOR_PARAMS", 16),
        ("CODER", 8),
        ("VALUE", 0),
        ("HANDLE", 6),
        ("VAR_HANDLE", 7),
        ("THROWABLE", 5),
        ("RESOLVED", 3),
        ("LONG", 4),
        ("OBJECT_ARRAY", 16),
        ("LONG_VALUE", 0),
        ("VOID", 31),
    ] {
        kernel = kernel.replace(&format!("@{tag}@"), &value.to_string());
    }
    let fields = include_str!("../native/kernels/client_handle_fields.asm.inc");
    let fixture = include_str!("fixtures/client_member_init.asm");
    client_x64::run(
        "verify_member_init",
        &format!("{fields}\n{kernel}\n{fixture}"),
    )
}
