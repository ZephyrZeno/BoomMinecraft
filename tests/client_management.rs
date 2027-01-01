//! Built-in client library names, pin accounting and shutdown order.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::Result;
use std::fmt::Write as _;

#[path = "fixtures/client_x64.rs"]
mod client_x64;

fn section<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let first = source.find(start).unwrap();
    let rest = &source[first..];
    &rest[..rest.find(end).unwrap() + end.len()]
}

#[test]
fn client_libraries_match_full_names_and_release_independent_pins() -> Result<()> {
    let raw =
        include_str!("../native/providers/client_jimage_library.asm.inc").replace("\r\n", "\n");
    let library = raw.as_str();
    let lifecycle = include_str!("../native/providers/native_library_lifecycle.asm.inc");
    let owner = include_str!("../native/kernels/client_jimage.asm.inc");
    let mut assembly = String::from(
        "JLIB_STRING_CODER EQU 8\nJLIB_STRING_VALUE EQU 0\nCLIENT_JIMAGE_MAP_ID EQU 77\nEXTERN FreeLibrary:PROC\nEXTERN GetLastError:PROC\nEXTERN GetModuleHandleExW:PROC\n.const\n",
    );
    for part in [
        section(library, "jlib_name WORD", "($ - client_library_names) / 16"),
        section(library, ".data\nALIGN 8\nboom_native_library_pins", ".code"),
        section(library, "lib_source_name PROC", "lib_new_module_name ENDP"),
        section(lifecycle, "lib_close_module PROC", "lib_close_module ENDP"),
        section(
            owner,
            "boom_client_jimage_close PROC",
            "boom_client_jimage_close ENDP",
        ),
    ] {
        writeln!(assembly, "{part}")?;
    }
    let mut cases = String::new();
    for (index, (name, suffix, expected)) in [
        ("jimage", 0, 1),
        ("jimage.dll", 4, 1),
        ("management", 0, 2),
        ("management.dll", 4, 2),
        ("management_ext", 0, 3),
        ("management_ext.dll", 4, 3),
        ("jimage.dll", 0, 0),
        ("management", 4, 0),
        ("management_ext", 4, 0),
        ("management.dlx", 4, 0),
        ("management_ext.dl", 4, 0),
        ("Management", 0, 0),
        ("management\0x", 0, 0),
        ("other", 0, 0),
    ]
    .into_iter()
    .enumerate()
    {
        for coder in [0, 1] {
            let bytes: Vec<u8> = if coder == 0 {
                name.as_bytes().to_vec()
            } else {
                name.encode_utf16().flat_map(u16::to_le_bytes).collect()
            };
            let key = format!("case_{index}_{coder}");
            let payload = bytes
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(",");
            writeln!(
                assembly,
                ".data\nALIGN 8\n QWORD 0,{},264\n{key}_data BYTE {payload}\nALIGN 8\n{key} QWORD OFFSET {key}_data,{coder}",
                bytes.len()
            )?;
            writeln!(
                cases,
                " lea rcx,ctx\n lea rdx,{key}\n mov r8d,{suffix}\n call lib_source_name\n cmp eax,{expected}\n jne failed"
            )?;
        }
    }
    let fixture = include_str!("fixtures/client_management.asm").replace("@CASES@", &cases);
    client_x64::run("verify_client_libraries", &format!("{assembly}\n{fixture}"))
}

#[test]
fn thread_monitor_queries_validate_the_receiver_and_vm_state() -> Result<()> {
    // Exercise the shipped table with its real capabilities, then with
    // selectable monitors so support alone cannot satisfy an enabled query.
    for supported in [0u32, 0x4e] {
        let provider = include_str!("../native/providers/management.asm.inc")
            .lines()
            .filter(|line| {
                !line.starts_with("EXTERN ") || line.starts_with("EXTERN GetCurrentProcessId:")
            })
            .collect::<Vec<_>>()
            .join("\n")
            .replace(
                "0544D474Dh,1,020040000h,0",
                &format!("0544D474Dh,1,020040000h,{supported}"),
            );
        let mut cases = String::new();
        for active in [0u32, 2, 4, 8, 12, 64, 0x4e] {
            for (op, mask) in [(7, 2), (8, 12), (9, 64)] {
                let inconsistent = active & mask & !supported != 0;
                let value = u32::from(!inconsistent && active & mask != 0);
                let status = if inconsistent { 20 } else { 0 };
                writeln!(
                    cases,
                    " mov DWORD PTR [mgmt_enabled],{active}\n mov DWORD PTR [ctx],0\n mov r9d,{op}\n call query_monitor\n cmp rax,{value}\n jne failed\n cmp DWORD PTR [ctx],{status}\n jne failed"
                )?;
            }
        }
        let fixture = include_str!("fixtures/client_monitors.asm").replace("@CASES@", &cases);
        client_x64::run("verify_thread_monitors", &format!("{provider}\n{fixture}"))?;
    }
    Ok(())
}
