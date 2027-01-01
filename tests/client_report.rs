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
