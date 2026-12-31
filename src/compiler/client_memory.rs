//! Native memory in the client VM. The JDK image is read-only and has a
//! separate lifetime. The writable owner handles plain scalar accesses and
//! bounded transfers. Heap objects and atomic accesses keep their normal ABI.
use super::client_jimage::{append, section};
use anyhow::{Result, ensure};
use std::collections::BTreeSet;

pub(super) const NATIVE: (&str, &str) = (
    "boom_provider_owned_unsafe_pool",
    "boom_provider_owned_unsafe_service",
);
pub(super) const TYPED: &str = "boom_java_unsafe_owned_domains";

pub(super) fn plain_scalar(op: u32) -> bool {
    matches!(op,1..=8|17..=24)
}

// Derive all four receiver gates from the runtime's exact heap field pool
// checks. A native allocation call validates the Unsafe receiver as well,
// preserving the service pool and the operation across the shared prefix.
pub(super) fn emit() -> Result<String> {
    let base = include_str!("../../native/runtime/java_unsafe_fields.asm").replace("\r\n", "\n");
    let valid = section(&base, "uf_pool_valid PROC\n", "uf_pool_valid ENDP")?
        .replace("uf_pool", "client_mem_pool")
        .replace(
            "client_mem_pool_valid PROC\n",
            "client_mem_pool_valid PROC PRIVATE\n",
        );
    let mem = section(
        &base,
        "boom_java_unsafe_memory PROC FRAME\n",
        "boom_java_unsafe_memory ENDP",
    )?;
    let delimiter = " mov rsi,QWORD PTR [r12+8]\n";
    ensure!(
        mem.matches(delimiter).count() == 1,
        "Changed Unsafe receiver boundary"
    );
    let prefix = mem
        .split_once('\n')
        .unwrap()
        .1
        .split_once(delimiter)
        .unwrap()
        .0;
    ensure!(
        prefix.matches(" sub rsp,56\n").count() == 1
            && prefix.matches(" .allocstack 56\n").count() == 1
            && base.contains("uf_widths BYTE 1,1,2,2,4,8,4,8,8\n"),
        "Changed Unsafe receiver frame"
    );
    let gate = |label: &str, bytes: usize| {
        prefix
            .replace(" sub rsp,56\n", &format!(" sub rsp,{bytes}\n"))
            .replace(" .allocstack 56\n", &format!(" .allocstack {bytes}\n"))
            .replace("um_", label)
            .replace("uf_pool_valid", "client_mem_pool_valid")
            .replace("uf_widths", "client_mem_widths")
    };
    let mut out = format!(
        ".const\nclient_mem_widths BYTE 1,1,2,2,4,8,4,8,8\n.code\n{valid}\nJUC_ARRAY_BASE_OFFSET EQU 0\n"
    );
    out.push_str("EXTERN GetTickCount64:PROC\nEXTERN Sleep:PROC\n");
    for (label, bytes, src) in [
        (
            "jur_",
            120,
            include_str!("../../native/providers/jimage_unsafe_read.asm.inc"),
        ),
        (
            "jup_",
            152,
            include_str!("../../native/providers/jimage_unsafe_copy.asm.inc"),
        ),
    ] {
        let marker = ";@ORIGINAL_RECEIVER_PREFIX@";
        ensure!(
            src.matches(marker).count() == 1,
            "Missing JIMAGE receiver check"
        );
        append(&mut out, &src.replace(marker, &gate(label, bytes)));
    }
    for kernel in [
        include_str!("../../native/kernels/jimage_unsafe_read64.asm.inc"),
        include_str!("../../native/kernels/jimage_unsafe_copy64.asm.inc"),
        include_str!("../../native/kernels/native_memory_owner64.asm.inc"),
        include_str!("../../native/kernels/primitive_heap_span64.asm.inc"),
        include_str!("../../native/kernels/client_memory.asm.inc"),
    ] {
        append(&mut out, kernel);
    }
    const NORMAL: &str = ";@NATIVE_RECEIVER_PREFIX@";
    const SCALAR: &str = ";@TYPED_RECEIVER_PREFIX@";
    let service = include_str!("../../native/providers/unsafe_owned_memory.asm.inc");
    ensure!(
        service.matches(NORMAL).count() == 1
            && service.matches(SCALAR).count() == 1
            && prefix.matches(" .endprolog\n").count() == 1,
        "Changed native memory service ABI"
    );
    let normal=gate("uom_",328).replace(" .endprolog\n",
        " .endprolog\n mov DWORD PTR [rsp+288],r9d\n mov QWORD PTR [rsp+296],r8\n lea r8,boom_java_unsafe_field_pool\n mov r9d,5\n");
    append(
        &mut out,
        &service
            .replace(NORMAL, normal.trim_end())
            .replace(SCALAR, gate("uot_", 328).trim_end()),
    );
    Ok(out)
}

pub(super) fn verify(defs: &BTreeSet<String>, refs: &BTreeSet<String>) -> Result<()> {
    for name in [
        NATIVE.0,
        NATIVE.1,
        TYPED,
        "boom_client_memory_open",
        "boom_client_memory_close",
        "boom_native_memory_init",
        "boom_native_memory_service",
        "boom_native_memory_close",
        "boom_provider_owned_unsafe_bind",
        "boom_provider_owned_unsafe_unbind",
        "boom_primitive_heap_span",
        "boom_owned_unsafe_counters",
        "boom_provider_jimage_copy_service",
        "boom_java_unsafe_jimage_memory",
        "boom_jimage_owned_scalar_read",
        "boom_jimage_owned_copy_to_bytes",
    ] {
        ensure!(defs.contains(name), "Missing client memory service {name}");
    }
    for name in [
        "boom_java_unsafe_field_pool",
        "boom_java_unsafe_memory",
        "boom_threads_id_address",
        "boom_provider_thread_registry",
        "VirtualAlloc",
        "VirtualFree",
        "GetLastError",
        "AcquireSRWLockExclusive",
        "ReleaseSRWLockExclusive",
        "GetTickCount64",
        "Sleep",
    ] {
        ensure!(
            refs.contains(name),
            "Missing client memory dependency {name}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_memory_keeps_all_receiver_and_fallback_paths() -> Result<()> {
        let asm = emit()?;
        assert_eq!(asm.matches("call client_mem_pool_valid").count(), 4);
        assert_eq!(asm.matches("call boom_runtime_row").count(), 4);
        assert_eq!(asm.matches(" sub rsp,328\n").count(), 2);
        assert!(!asm.contains(";@"));
        for instruction in [
            "call boom_jimage_owned_scalar_read",
            "call boom_jimage_owned_copy_to_bytes",
            "call boom_native_memory_service",
            "call boom_primitive_heap_span",
            "call boom_threads_id_address",
            "jmp boom_provider_jimage_copy_service",
            "jmp boom_java_unsafe_jimage_memory",
            "jmp boom_java_unsafe_memory",
        ] {
            assert!(asm.contains(instruction), "{instruction}");
        }
        Ok(())
    }

    #[test]
    fn only_plain_primitive_accesses_enter_the_writable_router() {
        let mut count = 0;
        for (name, _, _, op) in super::super::batch_unsafe_memory::specs() {
            let plain = (name.starts_with("get") || name.starts_with("put"))
                && !name.contains("Reference")
                && !name.contains("Volatile");
            assert_eq!(plain_scalar(op), plain, "{name}");
            count += usize::from(plain);
        }
        assert_eq!(count, 16);
    }
}
