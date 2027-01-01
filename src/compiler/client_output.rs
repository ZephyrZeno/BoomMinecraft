//! Link output to the same descriptor registry and close/drain protocol as
//! FileInputStream and RandomAccessFile. Only the original out/err cells
//! authorize standard handles. All regular writes borrow a registered slot.
use super::{
    client_files::{BOUNDS, FD, NULL},
    client_jimage::append,
    client_perf::OOM,
    client_process::{CALLBACKS, Field, Spec, java},
    client_winpaths::{self as paths, THROWABLE},
    original_replay::ReplaySession,
};
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeSet, fmt::Write as _};

pub(super) const OWNER: &str = "java/io/FileOutputStream";
pub(super) const SERVICE: (&str, &str) = (
    "boom_provider_file_output_standard_pool",
    "boom_provider_file_output_standard_service",
);
pub(super) const SPECS: [Spec; 3] = [
    (OWNER, "write", "(IZ)V", 0x102, 0),
    (OWNER, "writeBytes", "([BIIZ)V", 0x102, 1),
    (OWNER, "open0", "(Ljava/lang/String;Z)V", 0x102, 2),
];
const ERRORS: [(&str, &str, usize); 4] = [
    ("IOE", paths::ERROR, 18),
    ("NPE", NULL, 20),
    ("BOUNDS", BOUNDS, 63),
    ("OOM", OOM, 35),
];
const STANDARD: &str = include_str!("../../native/providers/file_output_standard.asm.inc");
const OWNED: &str = include_str!("../../native/providers/file_output_regular.asm.inc");
const DISPATCH: &str = include_str!("../../native/providers/file_output_dispatch.asm.inc");

fn splice(text: &mut String, before: &str, after: &str) -> Result<()> {
    let at = text
        .find(before)
        .with_context(|| format!("Missing output integration point {before}"))?;
    let end = at + before.len();
    ensure!(
        !text[end..].contains(before),
        "Ambiguous output integration point {before}"
    );
    text.replace_range(at..end, after);
    Ok(())
}

// Retain the input reader's original path behavior. For output, reject NUL
// before CreateFileW could truncate a different file at the prefix. Reuse
// the final job word for append, published together with the owned handle.
fn shared(text: &mut String) -> Result<()> {
    splice(
        text,
        "fir_path PROC PRIVATE FRAME\n",
        "fir_path PROC PRIVATE\n xor r8d,r8d\n jmp fir_path_checked\nfir_path ENDP\nfir_path_checked PROC PRIVATE FRAME\n",
    )?;
    splice(
        text,
        " test rsi,rsi\n jz fir_path_null\n",
        " mov DWORD PTR [rsp+56],r8d\n test rsi,rsi\n jz fir_path_null\n",
    )?;
    splice(
        text,
        "fir_path_length_ready:\n",
        "fir_path_length_ready:\n cmp DWORD PTR [rsp+56],0\n je fir_path_allow_prefix\n cmp rcx,rsi\n je fir_path_allow_prefix\n mov r13d,123\n jmp fir_path_done\nfir_path_allow_prefix:\n",
    )?;
    splice(
        text,
        " pop rbx\n ret\nfir_path ENDP\n",
        " pop rbx\n ret\nfir_path_checked ENDP\n",
    )?;
    splice(
        text,
        " call rfio_publish\n",
        " mov BYTE PTR [rsp+168],0\n call rfio_publish\n",
    )?;
    splice(
        text,
        " mov BYTE PTR [r8+FIR_FD_APPEND],0\n lock inc QWORD PTR [boom_file_input_live_handles]\n",
        " movzx ecx,BYTE PTR [rbx+88]\n mov BYTE PTR [r8+FIR_FD_APPEND],cl\n lock inc QWORD PTR [boom_file_input_live_handles]\n",
    )?;
    append(text, OWNED);
    Ok(())
}

fn writes() -> Result<String> {
    let mut text = STANDARD.replace("\r\n", "\n");
    // The standard helper already validates the receiver, byte slice, handle
    // identity and partial progress. Route nonstandard descriptors through
    // the registry only, never directly to WriteFile.
    splice(
        &mut text,
        " cmp rsi,QWORD PTR [FOS_STD_ERR]\n jne fos_std_unsupported\n",
        " cmp rsi,QWORD PTR [FOS_STD_ERR]\n je fos_std_identity\n mov r12,rsi\n mov edi,2\n jmp fos_std_done\n",
    )?;
    splice(
        &mut text,
        " cmp r15d,1\n ja fos_bad\n",
        " cmp r15d,2\n ja fos_bad\n",
    )?;
    splice(
        &mut text,
        " test r15d,r15d\n jnz fos_array\n",
        " cmp r15d,2\n je fos_open_owned\n test r15d,r15d\n jnz fos_array\n",
    )?;
    splice(
        &mut text,
        " cmp edx,1\n je fos_closed\n",
        " cmp edx,1\n je fos_closed\n cmp edx,2\n je fos_write_owned\n",
    )?;
    splice(
        &mut text,
        " jz fos_write_failed\n",
        " jz fos_write_failed\nfos_check_progress:\n",
    )?;
    splice(
        &mut text,
        "\nfos_write_failed:\n",
        &format!("\n{DISPATCH}\nfos_write_failed:\n"),
    )?;
    Ok(text)
}

fn standard_fields(s: &ReplaySession<'_>) -> Result<[String; 2]> {
    let field = |name| -> Result<String> {
        let (owner, slot) = Field {
            owner: FD,
            name,
            desc: "Ljava/io/FileDescriptor;",
            access: 0x19,
        }
        .member(s.catalog())?;
        Ok(format!("boom_s{owner}_{slot}"))
    };
    Ok([field("out")?, field("err")?])
}

pub(super) fn connect(
    out: &mut String,
    s: &ReplaySession<'_>,
    ids: &[usize; CALLBACKS.len()],
) -> Result<()> {
    shared(out)?;
    let c = s.catalog();
    let (pool, _) = SERVICE;
    let at = Field {
        owner: OWNER,
        name: "fd",
        desc: "Ljava/io/FileDescriptor;",
        access: 0x12,
    }
    .offset(s)?;
    writeln!(out, "FOS_STREAM_FD EQU {at}\nPUBLIC {pool}")?;
    out.push_str(&paths::string_pool(pool));
    let [stdout, stderr] = standard_fields(s)?;
    let mut text = writes()?
        .replace(
            "FOS_STREAM_LAYOUT",
            &format!("boom_layout{}", java(c, OWNER)?),
        )
        .replace("FOS_FD_LAYOUT", &format!("boom_layout{}", java(c, FD)?))
        .replace("FOS_FD_INT", "FIR_FD_INT")
        .replace("FOS_FD_HANDLE", "FIR_FD_HANDLE")
        .replace("FOS_FD_APPEND", "FIR_FD_APPEND")
        .replace(
            "FOS_THROWABLE_TYPE",
            &format!("boom_t{}", java(c, THROWABLE)?),
        )
        .replace("FOS_STD_OUT", &stdout)
        .replace("FOS_STD_ERR", &stderr);
    for (key, name, slot) in ERRORS {
        ensure!(
            CALLBACKS[slot] == (name, "<init>", "(Ljava/lang/String;)V", 1),
            "Unexpected output exception constructor {name}"
        );
        let id = java(c, name)?;
        for (suffix, symbol) in [
            ("CLASS", format!("boom_class{id}")),
            ("LAYOUT", format!("boom_layout{id}")),
            ("CTOR", format!("boom_m{}", ids[slot])),
        ] {
            let tag = format!("FOS_{key}_{suffix}");
            ensure!(
                text.matches(&tag).count() == 1,
                "Missing output operand {tag}"
            );
            text = text.replace(&tag, &symbol);
        }
    }
    append(out, &text);
    Ok(())
}

pub(super) fn verify(
    link: &super::client_graph::LinkInputs,
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    fd: &super::batch_catalog::Header,
    ids: &[usize; CALLBACKS.len()],
) -> Result<()> {
    for name in [
        "boom_file_output_open_owned",
        "boom_file_output_write_owned",
        "boom_file_output_standard_counters",
    ] {
        ensure!(defs.contains(name), "Missing output service {name}");
    }
    for name in ["out", "err"] {
        let mut items = fd.fields.iter().enumerate().filter(|(_, f)| f.name == name);
        let (i, f) = items.next().context("Missing standard descriptor")?;
        let sym = format!("boom_s{}_{}", fd.class_id, i);
        ensure!(
            items.next().is_none()
                && f.access == 0x19
                && f.descriptor == "Ljava/io/FileDescriptor;"
                && link.defines(&sym)
                && refs.contains(&sym),
            "Missing descriptor root {name}"
        );
    }
    for (key, _, slot) in ERRORS {
        ensure!(
            refs.contains(&format!("boom_m{}", ids[slot])),
            "Missing output callback {key}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn input_and_output_share_the_registry_but_check_paths_before_truncation() -> Result<()> {
        let mut src = String::new();
        append(
            &mut src,
            include_str!("../../native/providers/file_input_readonly.asm.inc"),
        );
        append(
            &mut src,
            include_str!("../../native/providers/raf_io_shared.asm.inc"),
        );
        shared(&mut src)?;
        assert!(src.contains("fir_path PROC PRIVATE\n xor r8d,r8d\n jmp fir_path_checked"));
        assert!(src.contains("mov r13d,123\n jmp fir_path_done\nfir_path_allow_prefix:"));
        assert!(src.contains("mov BYTE PTR [rsp+168],0\n call rfio_publish"));
        assert!(src.contains("movzx ecx,BYTE PTR [rbx+88]\n mov BYTE PTR [r8+FIR_FD_APPEND],cl"));
        let open = src
            .split_once("boom_file_output_open_owned PROC FRAME")
            .unwrap()
            .1;
        assert!(
            open.find(" call fir_path_checked").unwrap() < open.find(" call CreateFileW").unwrap()
        );
        assert!(shared(&mut src).is_err());
        Ok(())
    }
    #[test]
    fn regular_and_standard_writes_share_progress_and_cleanup() -> Result<()> {
        let text = writes()?;
        assert_eq!(text.matches(" call WriteFile\n").count(), 1);
        assert_eq!(
            text.matches(" call boom_file_output_write_owned\n").count(),
            1
        );
        assert!(text.contains(" cmp edx,2\n je fos_write_owned"));
        assert!(text.contains(" jz fos_check_progress"));
        assert!(text.contains(" jz fos_write_failed\nfos_check_progress:"));
        assert!(text.contains(" cmp r13,QWORD PTR [FOS_STD_ERR]\n je fos_unsupported"));
        assert_eq!(text.matches(" call HeapFree\n").count(), 1);
        let mut bad = "aa".to_owned();
        assert!(splice(&mut bad, "a", "b").is_err());
        Ok(())
    }
}
