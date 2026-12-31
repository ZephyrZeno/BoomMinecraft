//! Client binding for the locked JDK module image. The VM opens one image
//! before any Java thread can request it. Java queries can only look up this
//! owner, whose lifetime encloses every direct buffer and the worker threads.
use super::{
    client_process::{CALLBACKS, Field, java},
    original_replay::ReplaySession,
};
use crate::tools::{JavaIdentity, RuntimeFile};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

pub(super) const BUFFER: &str = "jdk/internal/jimage/NativeImageBuffer";
pub(super) const DIRECT: &str = "java/nio/DirectByteBuffer";
pub(super) const LIBRARIES: &str = "jdk/internal/loader/NativeLibraries";
pub(super) const IMPL: &str = "jdk/internal/loader/NativeLibraries$NativeLibraryImpl";
pub(super) const LINK_ERROR: &str = "java/lang/UnsatisfiedLinkError";
pub(super) const MAP: (&str, &str) = (
    "boom_provider_jimage_native_map_pool",
    "boom_provider_jimage_native_map_service",
);
pub(super) const NAME: (&str, &str) = (
    "boom_java_platform_properties_pool",
    "boom_provider_library_name_service",
);
pub(super) const LIBRARY: (&str, &str) = (
    "boom_jimage_library_pool",
    "boom_jimage_native_library_service",
);
pub(super) const COPY: (&str, &str) = (
    "boom_java_unsafe_field_pool",
    "boom_provider_jimage_copy_service",
);

// Other Win32 calls are shared with class-loader, module and file services.
pub(super) const IMPORTS: &[&str] = &[
    "GetFileSizeEx",
    "CreateFileMappingW",
    "MapViewOfFile",
    "UnmapViewOfFile",
    "VirtualAlloc",
    "VirtualFree",
    "FreeLibrary",
];

pub(super) fn home(runtime: &JavaIdentity) -> Result<&str> {
    ensure!(
        runtime.major == 21 && runtime.home.is_absolute(),
        "Invalid JDK 21 home"
    );
    runtime.home.to_str().context("Non-Unicode JDK home")
}

pub(super) fn modules(runtime: &JavaIdentity) -> Result<&RuntimeFile> {
    let path = std::path::Path::new(home(runtime)?)
        .join("lib")
        .join("modules");
    let mut matches = runtime
        .runtime_files
        .iter()
        .filter(|f| f.path.as_os_str() == path.as_os_str());
    let file = matches.next().context("Missing locked JDK lib/modules")?;
    ensure!(
        matches.next().is_none() && (28..=i32::MAX as u64).contains(&file.digest.size),
        "Ambiguous or unsupported module image"
    );
    Ok(file)
}

fn image_key(file: &RuntimeFile) -> Result<String> {
    let path = file.path.to_str().context("Non-Unicode module filename")?;
    let words: Vec<_> = path.encode_utf16().collect();
    ensure!(
        (1..=32767).contains(&words.len()) && !words.contains(&0),
        "Invalid module filename"
    );
    let mut text = format!(
        "\nCLIENT_JIMAGE_UNITS EQU {}\nCLIENT_JIMAGE_BYTES EQU {}\n.const\nALIGN 2\nclient_jimage_key LABEL WORD\n",
        words.len(),
        file.digest.size
    );
    for row in words.chunks(16) {
        writeln!(
            text,
            " WORD {}",
            row.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
        )?;
    }
    Ok(text)
}

// The COFF unit already declares shared imports. Only include the procedures
// from a kernel that this VM actually binds.
fn section<'a>(text: &'a str, start: &str, end: &str) -> Result<&'a str> {
    let pos = text.find(start).context("Missing JDK kernel section")?;
    let tail = &text[pos..];
    let n = tail.find(end).context("Missing JDK kernel end")? + end.len();
    ensure!(
        text.matches(start).count() == 1 && text.matches(end).count() == 1,
        "Ambiguous JDK kernel section"
    );
    Ok(&tail[..n])
}

fn append(dst: &mut String, code: &str) {
    for line in code.lines() {
        if !line.starts_with("EXTERN ")
            && !(line.starts_with("PUBLIC boom_") && !line.ends_with("_pool"))
        {
            dst.push_str(line);
            dst.push('\n');
        }
    }
}

// The same frame and UFMP validator as the typed heap-memory path, with
// local space for the bounded read/copy job. Only the five plain primitive
// reads may enter this path. A miss returns to the original typed handler.
fn memory() -> Result<String> {
    let base = include_str!("../../native/runtime/java_unsafe_fields.asm").replace("\r\n", "\n");
    let valid = section(&base, "uf_pool_valid PROC\n", "uf_pool_valid ENDP")?
        .replace("uf_pool", "jimg_pool")
        .replace("jimg_pool_valid PROC\n", "jimg_pool_valid PROC PRIVATE\n");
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
    let mut out = format!(
        ".const\njimg_widths BYTE 1,1,2,2,4,8,4,8,8\n.code\n{valid}\nJUC_ARRAY_BASE_OFFSET EQU 0\n"
    );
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
        let checker = prefix
            .replace(" sub rsp,56\n", &format!(" sub rsp,{bytes}\n"))
            .replace(" .allocstack 56\n", &format!(" .allocstack {bytes}\n"))
            .replace("um_", label)
            .replace("uf_pool_valid", "jimg_pool_valid")
            .replace("uf_widths", "jimg_widths");
        let marker = ";@ORIGINAL_RECEIVER_PREFIX@";
        ensure!(
            src.matches(marker).count() == 1,
            "Missing JIMAGE receiver check"
        );
        append(&mut out, &src.replace(marker, &checker));
    }
    for kernel in [
        include_str!("../../native/kernels/jimage_unsafe_read64.asm.inc"),
        include_str!("../../native/kernels/jimage_unsafe_copy64.asm.inc"),
    ] {
        append(&mut out, kernel);
    }
    Ok(out)
}

// Specialize the shared library lifecycle for a single compiled-in module.
// The loader still runs the original class initializer, uses a real image
// handle and publishes the handle only after the attached-thread and owner
// checks. No native address is looked up in the installed JDK.
fn library() -> Result<String> {
    let mut out = String::new();
    let builtin = include_str!("../../native/providers/builtin_module_context.asm.inc");
    append(
        &mut out,
        section(
            builtin,
            "boom_builtin_module_check PROC",
            "boom_builtin_module_check ENDP",
        )?,
    );
    let extra =
        include_str!("../../native/providers/native_library_jimage.asm.inc").replace("\r\n", "\n");
    let helpers = section(&extra, "jlib_source_name PROC", "jlib_on_close ENDP")?;
    // Compare the full .dll suffix too: foreign library names must not
    // match the jimage builtin simply because they have the same length.
    let suffix = " cmp ecx,6\n jae jls_matched_unit\n";
    ensure!(
        helpers.matches(suffix).count() == 1,
        "Changed builtin library name check"
    );
    append(&mut out, &helpers.replace(suffix, ""));
    let lifecycle = include_str!("../../native/providers/native_library_lifecycle.asm.inc");
    let mut service = section(
        lifecycle,
        "lib_close_module PROC",
        "boom_native_library_service ENDP",
    )?
    .to_string();
    for (old, new, n) in [
        ("boom_native_library_service", LIBRARY.1, 2),
        ("cmp DWORD PTR [rdi+8],2", "cmp DWORD PTR [rdi+8],1", 1),
        ("mov ecx,2", "mov ecx,1", 1),
        ("mov r8d,3", "mov r8d,6", 2),
        ("mov r8d,7", "mov r8d,10", 1),
        ("call lib_source_name", "call jlib_source_name", 3),
        ("call lib_new_module_name", "call jlib_new_module_name", 1),
        (
            "call lib_raise_bad_version",
            "call jlib_raise_bad_version",
            1,
        ),
    ] {
        ensure!(
            service.matches(old).count() == n,
            "Changed source module lifecycle: {old}"
        );
        service = service.replace(old, new);
    }
    append(&mut out, &service);
    Ok(out)
}

pub(super) fn emit(
    s: &ReplaySession<'_>,
    runtime: &JavaIdentity,
    ids: &[usize; CALLBACKS.len()],
) -> Result<String> {
    let c = s.catalog();
    let string = java(c, "java/lang/String")?;
    let direct = java(c, DIRECT)?;
    let imp = java(c, IMPL)?;
    let error = java(c, super::client_modules::ERRORS[1])?;
    let internal = java(c, super::client_modules::ERRORS[3])?;
    let unsat = java(c, LINK_ERROR)?;
    let throwable = java(c, "java/lang/Throwable")?;
    let field = |owner, name, desc, access| {
        Field {
            owner,
            name,
            desc,
            access,
        }
        .offset(s)
    };
    ensure!(
        c.nodes[direct].access == 0x20
            && c.nodes[imp].access == 0x20
            && s.layouts()[direct].candidate.is_some(),
        "Changed JDK direct buffer or library implementation"
    );
    let mut out = image_key(modules(runtime)?)?;
    for api in IMPORTS
        .iter()
        .copied()
        .chain(["WaitOnAddress", "WakeByAddressAll"])
    {
        writeln!(out, "EXTERN {api}:PROC")?;
    }
    for (name, value) in [
        (
            "JLIB_STRING_VALUE",
            field("java/lang/String", "value", "[B", 0x12)?,
        ),
        (
            "JLIB_STRING_CODER",
            field("java/lang/String", "coder", "B", 0x12)?,
        ),
        ("NLL_HANDLE_OFFSET", field(IMPL, "handle", "J", 0)?),
        ("NLL_VERSION_OFFSET", field(IMPL, "jniVersion", "I", 0)?),
    ] {
        writeln!(out, "{name} EQU {value}")?;
    }
    append(
        &mut out,
        include_str!("../../native/kernels/jimage_owner64.asm.inc"),
    );
    append(
        &mut out,
        include_str!("../../native/providers/jimage_native_map.asm.inc"),
    );
    append(
        &mut out,
        include_str!("../../native/providers/library_name_normal.asm.inc"),
    );
    append(
        &mut out,
        include_str!("../../native/providers/client_jimage_library.asm.inc"),
    );
    out.push_str(&library()?);
    out.push_str(&memory()?);
    append(
        &mut out,
        include_str!("../../native/kernels/client_jimage.asm.inc"),
    );
    // Expand before Symbols scans the unit so it can declare the exact
    // procedure and data imports, including the non-public Java constructor.
    for (alias, name) in [
        ("JMAP_DIRECT_CLASS", format!("boom_class{direct}")),
        ("JMAP_DIRECT_LAYOUT", format!("boom_layout{direct}")),
        ("JMAP_DIRECT_CTOR", format!("boom_m{}", ids[25])),
        ("JMAP_STRING_LAYOUT", format!("boom_layout{string}")),
        ("JMAP_STRING_CHARS", format!("boom_m{}", ids[17])),
        ("MLN_STRING_LAYOUT", format!("boom_layout{string}")),
        ("MLN_LENGTH", format!("boom_m{}", ids[16])),
        ("MLN_CHARS", format!("boom_m{}", ids[17])),
        ("MLN_ERROR_CLASS", format!("boom_class{error}")),
        ("MLN_ERROR_LAYOUT", format!("boom_layout{error}")),
        ("MLN_ERROR_CTOR", format!("boom_m{}", ids[21])),
        ("MLN_THROWABLE_TYPE", format!("boom_t{throwable}")),
        ("NLL_STRING_LAYOUT", format!("boom_layout{string}")),
        ("NLL_IMPL_CLASS", format!("boom_class{imp}")),
        ("NLL_IMPL_LAYOUT", format!("boom_layout{imp}")),
        ("NLL_INTERNAL_CLASS", format!("boom_class{internal}")),
        ("NLL_INTERNAL_LAYOUT", format!("boom_layout{internal}")),
        ("NLL_INTERNAL_CTOR", format!("boom_m{}", ids[23])),
        ("NLL_UNSAT_CLASS", format!("boom_class{unsat}")),
        ("NLL_UNSAT_LAYOUT", format!("boom_layout{unsat}")),
        ("NLL_UNSAT_CTOR", format!("boom_m{}", ids[26])),
        ("NLL_THROWABLE_TYPE", format!("boom_t{throwable}")),
        (
            "JLIB_THREAD",
            format!("boom_t{}", java(c, "java/lang/Thread")?),
        ),
        (
            "JLIB_VIRTUAL",
            format!("boom_t{}", java(c, "java/lang/BaseVirtualThread")?),
        ),
    ] {
        ensure!(out.contains(alias), "Missing module image binding {alias}");
        out = out.replace(alias, &name);
    }
    Ok(out)
}

pub(super) fn verify(
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    owners: &BTreeMap<String, usize>,
    ids: &[usize; CALLBACKS.len()],
) -> Result<()> {
    for sym in [
        MAP.0,
        MAP.1,
        LIBRARY.0,
        LIBRARY.1,
        NAME.1,
        COPY.1,
        "boom_client_jimage_open",
        "boom_client_jimage_close",
        "boom_java_unsafe_jimage_memory",
        "boom_jimage_owned_scalar_read",
        "boom_jimage_owned_copy_to_bytes",
    ] {
        ensure!(defs.contains(sym), "Missing module image symbol {sym}");
    }
    for sym in IMPORTS.iter().copied().chain([
        NAME.0,
        COPY.0,
        "boom_java_unsafe_memory",
        "boom_threads_current",
        "boom_object_new",
    ]) {
        ensure!(refs.contains(sym), "Missing module image import {sym}");
    }
    for owner in [DIRECT, IMPL, LINK_ERROR] {
        let id = owners.get(owner).context("Missing module image class")?;
        ensure!(
            refs.contains(&format!("boom_layout{id}")) && refs.contains(&format!("boom_class{id}")),
            "Missing module image layout or class {owner}"
        );
    }
    for slot in [16, 17, 21, 23, 25, 26] {
        ensure!(
            refs.contains(&format!("boom_m{}", ids[slot])),
            "Missing module image upcall {slot}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files;
    #[test]
    fn image_inputs_bind_the_only_locked_modules_under_java_home() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = dir.path().join("JDK 😃");
        let file = RuntimeFile {
            path: home.join("lib").join("modules"),
            digest: files::digest_bytes(&[1; 28]),
        };
        let mut j = JavaIdentity {
            executable: home.join("bin/java.exe"),
            home,
            major: 21,
            version: "21".into(),
            runtime_files: vec![file.clone()],
        };
        let key = image_key(modules(&j)?)?;
        assert!(key.is_ascii() && key.replace("\n WORD ", ",").contains("55357,56835"));
        j.runtime_files.push(file);
        assert!(modules(&j).is_err());
        j.runtime_files.pop();
        j.runtime_files[0].digest.size = 27;
        assert!(modules(&j).is_err());
        j.runtime_files[0].digest.size = 28;
        j.home = dir.path().join("other");
        assert!(modules(&j).is_err());
        Ok(())
    }
    #[test]
    fn binding_keeps_the_receiver_gate_and_uses_the_owned_range() -> Result<()> {
        let asm = memory()?;
        assert_eq!(asm.matches("call jimg_pool_valid").count(), 2);
        assert_eq!(asm.matches("call boom_runtime_row").count(), 2);
        assert!(
            asm.contains("call boom_jimage_owned_scalar_read")
                && asm.contains("call boom_jimage_owned_copy_to_bytes")
        );
        assert!(asm.contains("jmp boom_java_unsafe_memory") && !asm.contains("@ORIGINAL"));
        let service = library()?;
        assert!(service.contains("call boom_jimage_native_map_ready"));
        assert!(
            service.contains("call GetModuleHandleExW") && service.contains("call FreeLibrary")
        );
        assert!(!service.contains("call LoadLibrary") && !service.contains("call GetProcAddress"));
        Ok(())
    }
}
