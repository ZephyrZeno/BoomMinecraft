//! The binary startup channel must not consume or publish game log bytes.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::{Context, Result};
use std::{fs, os::windows::process::CommandExt, process::Command};
#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn diagnostic_receipt_is_private_and_never_overwrites_an_existing_file() -> Result<()> {
    let entry = include_str!("../native/kernels/client_entry.asm.inc").replace("\r\n", "\n");
    let (_, body) = entry
        .split_once("boom_start PROC FRAME\n")
        .context("startup")?;
    let (open, _) = body
        .split_once(" call GetCurrentThreadId\n")
        .context("report open")?;
    let (_, tail) = entry
        .split_once("\nemit_report:\n")
        .context("report submit")?;
    let (write, _) = tail
        .split_once("write_report ENDP")
        .context("report exit")?;
    let source = format!(
        r#"
EXTERN GetStdHandle:PROC
EXTERN CreateFileW:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
EXTERN CloseHandle:PROC
.data
report_name WORD 114,46,98,105,110,0
report_file QWORD -1
line BYTE 0,255,66,79,79,77
receipt BYTE 2168 DUP(0)
.code
PUBLIC test_report
test_report PROC FRAME
{open}
 mov DWORD PTR [receipt],04D4F4F42h
 mov BYTE PTR [receipt+2167],121
 mov ecx,-11
 call GetStdHandle
 mov rcx,rax
 lea rdx,line
 mov r8d,6
 lea r9,[rsp+48]
 mov QWORD PTR [rsp+32],0
 call WriteFile
 mov ecx,-12
 call GetStdHandle
 mov rcx,rax
 lea rdx,line+2
 mov r8d,4
 lea r9,[rsp+48]
 mov QWORD PTR [rsp+32],0
 call WriteFile
{write}
test_report ENDP
END
"#
    );
    client_x64::check("test_report", &source, |dir, run| {
        assert_eq!(run.status.code(), Some(0));
        assert_eq!(run.stdout, b"\x00\xffBOOM");
        assert_eq!(run.stderr, b"BOOM");
        let report = dir.join("r.bin");
        let bytes = fs::read(&report)?;
        assert_eq!(bytes.len(), 2168);
        assert_eq!(&bytes[..4], b"BOOM");
        assert_eq!(bytes[2167], 121);
        fs::write(&report, b"keep")?;
        let second = Command::new(dir.join("init.exe"))
            .current_dir(dir)
            .creation_flags(0x08000000)
            .output()?;
        assert_eq!(second.status.code(), Some(95));
        assert!(second.stdout.is_empty() && second.stderr.is_empty());
        assert_eq!(fs::read(report)?, b"keep");
        Ok(())
    })
}

#[test]
fn terminal_exit_drains_more_frames_than_fit_in_the_receipt() -> Result<()> {
    let entry = include_str!("../native/kernels/client_entry.asm.inc").replace("\r\n", "\n");
    let begin = entry
        .find(" mov DWORD PTR [rsp+32],@CALL_DEPTH@")
        .context("drain limit")?;
    let block = entry[begin..].replace("@CALL_DEPTH@", "1024");
    let (drain, _) = block.split_once("trace_error:").context("drain end")?;
    let runtime = include_str!("../native/runtime/frames.asm")
        .trim_end()
        .strip_suffix("END")
        .context("frame runtime")?;
    // Use the actual TLS chain. Exactly the limit must release its outer
    // lease. One more node must stop the bounded loop with the lease live.
    for (count, remaining) in [(1024, 0), (1025, 1)] {
        let expected_head = if remaining == 0 {
            "xor r10d,r10d"
        } else {
            "lea r10,nodes"
        };
        let source = format!(
            r#"
{runtime}
.data
ALIGN 8
boom_trace_pool DWORD 05452504Ch,3,0,-1,1,0
 QWORD OFFSET method_row,0,0
method_row DWORD 1,0
 QWORD OFFSET method_row
 DWORD 1,1
 QWORD 0
ctx QWORD 4 DUP(0)
trace_ctx QWORD 4 DUP(0)
.data?
nodes BYTE {count} * 48 DUP(?)
.code
EXTERN ExitProcess:PROC
PUBLIC test_drain
test_drain PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 lea rsi,nodes
fill_trace:
 inc DWORD PTR [ctx+12]
 lea rcx,boom_trace_pool
 mov rdx,rsi
 lea r8,method_row
 lea r9,ctx
 call boom_trace_enter
 test eax,eax
 jnz failed
 add rsi,48
 cmp DWORD PTR [ctx+12],{count}
 jb fill_trace
{drain}
trace_error:
 mov eax,1
 jmp check_result
trace_empty:
 xor eax,eax
check_result:
 cmp eax,{remaining}
 jne failed
 cmp QWORD PTR [boom_trace_pool+32],{remaining}
 jne failed
 cmp DWORD PTR [nodes+48],0
 jne failed
 lea rcx,boom_trace_pool
 lea rdx,trace_ctx
 call boom_trace_head
 {expected_head}
 cmp rax,r10
 jne failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,1
 call ExitProcess
test_drain ENDP
END
"#
        );
        client_x64::run("test_drain", &source)?;
    }
    Ok(())
}
