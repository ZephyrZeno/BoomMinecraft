//! Development-only original-method replay; launch preparation can invoke this CLI.
use anyhow::{Result, ensure};
use boom_minecraft::{
    compiler::original_replay::{self, ReplaySession, Request},
    lock::InputLock,
};
use clap::Parser;
use std::{
    fs,
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
};

const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

#[derive(Parser)]
#[command(about = "Recompile exact original method requests without running guest code")]
struct Cli {
    #[arg(long)]
    lock: PathBuf,
    #[arg(long)]
    jdk_base: PathBuf,
    #[arg(long)]
    ir: PathBuf,
    #[arg(long, required_unless_present = "stream", conflicts_with = "stream")]
    requests: Option<PathBuf>,
    /// Accept one bounded JSON array per line from launch preparation until EOF.
    #[arg(long)]
    stream: bool,
    #[arg(long)]
    output: PathBuf,
    #[arg(long, default_value_t = 4)]
    workers: usize,
}

fn read_batch(reader: &mut impl BufRead) -> Result<Option<Vec<Request>>> {
    let mut bytes = Vec::new();
    let n = reader
        .take((MAX_REQUEST_BYTES + 2) as u64)
        .read_until(b'\n', &mut bytes)?;
    if n == 0 {
        return Ok(None);
    }
    ensure!(
        bytes.pop() == Some(b'\n'),
        "Truncated or oversized replay input"
    );
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    ensure!(
        bytes.len() <= MAX_REQUEST_BYTES,
        "Replay request JSON exceeds bound"
    );
    Ok(Some(serde_json::from_slice(&bytes)?))
}

fn receipt(report: &original_replay::Report, output: &Path) -> Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "{}",
        serde_json::json!({"requests": report.requests, "assembly_emitted": report.assembly_emitted,
        "failed_methods": report.failed_methods, "report": output.join("report.json"), "runtime_admission_complete": false})
    )?;
    stdout.flush()?;
    Ok(())
}

fn main() -> Result<()> {
    let args = Cli::parse();
    let inputs: InputLock = serde_json::from_slice(&fs::read(&args.lock)?)?;
    if let Some(request) = args.requests {
        ensure!(
            fs::metadata(&request)?.len() <= MAX_REQUEST_BYTES as u64,
            "Replay request JSON exceeds bound"
        );
        let requests: Vec<Request> = serde_json::from_slice(&fs::read(request)?)?;
        let report = original_replay::replay(
            &inputs,
            &args.jdk_base,
            &args.ir,
            &requests,
            &args.output,
            args.workers,
        )?;
        return receipt(&report, &args.output);
    }

    // Keep one immutable catalog per launch and assign every batch a fresh
    // output directory. Stdin carries no paths or commands.
    let mut input = io::stdin().lock();
    let Some(mut requests) = read_batch(&mut input)? else {
        return Ok(());
    };
    fs::create_dir(&args.output)?;
    let mut replay = ReplaySession::open(&inputs, &args.jdk_base, &args.ir, args.workers)?;
    for batch in 0_usize.. {
        let dir = args.output.join(format!("batch-{batch:04}"));
        let report = replay.compile(&requests, &dir)?;
        receipt(&report, &dir)?;
        let Some(next) = read_batch(&mut input)? else {
            break;
        };
        requests = next;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batches_require_complete_independent_lines() {
        let mut lines = &b"[]\r\n[]\n"[..];
        assert!(read_batch(&mut lines).unwrap().unwrap().is_empty());
        assert!(read_batch(&mut lines).unwrap().unwrap().is_empty());
        assert!(read_batch(&mut lines).unwrap().is_none());
        for bad in ["[]", "\n", "[] []\n", "{\"output\":\"path\"}\n"] {
            assert!(read_batch(&mut bad.as_bytes()).is_err());
        }
    }

    #[test]
    fn bounded_reader_stops_at_the_byte_limit() {
        let exact = format!("[]{}\r\n", " ".repeat(MAX_REQUEST_BYTES - 2));
        assert!(read_batch(&mut exact.as_bytes()).unwrap().is_some());
        let huge = format!("[]{}\n", " ".repeat(MAX_REQUEST_BYTES));
        assert!(read_batch(&mut huge.as_bytes()).is_err());
    }

    #[test]
    fn stream_and_file_are_mutually_exclusive() {
        let args = [
            "replay",
            "--lock",
            "l",
            "--jdk-base",
            "j",
            "--ir",
            "i",
            "--output",
            "o",
        ];
        let parse = |extra: &[&str]| Cli::try_parse_from(args.iter().chain(extra));
        assert!(parse(&["--stream"]).unwrap().stream);
        assert!(parse(&["--requests", "r"]).unwrap().requests.is_some());
        assert!(parse(&[]).is_err());
        assert!(parse(&["--stream", "--requests", "r"]).is_err());
    }
}
