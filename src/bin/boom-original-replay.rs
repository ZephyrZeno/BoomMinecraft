//! Development-only original-method replay; launch preparation can invoke this CLI.
use anyhow::{Result, ensure};
use boom_minecraft::{compiler::original_replay, lock::InputLock};
use clap::Parser;
use std::{fs, path::PathBuf};

#[derive(Parser)]
#[command(about = "Recompile exact original method requests without running guest code")]
struct Cli {
    #[arg(long)]
    lock: PathBuf,
    #[arg(long)]
    jdk_base: PathBuf,
    #[arg(long)]
    ir: PathBuf,
    #[arg(long)]
    requests: PathBuf,
    #[arg(long)]
    output: PathBuf,
    #[arg(long, default_value_t = 4)]
    workers: usize,
}
fn main() -> Result<()> {
    let args = Cli::parse();
    ensure!(
        fs::metadata(&args.requests)?.len() <= 4 * 1024 * 1024,
        "Replay request JSON exceeds bound"
    );
    let requests: Vec<original_replay::Request> =
        serde_json::from_slice(&fs::read(args.requests)?)?;
    let inputs: InputLock = serde_json::from_slice(&fs::read(args.lock)?)?;
    let report = original_replay::replay(
        &inputs,
        &args.jdk_base,
        &args.ir,
        &requests,
        &args.output,
        args.workers,
    )?;
    println!(
        "{}",
        serde_json::json!({"requests": report.requests, "assembly_emitted": report.assembly_emitted,
        "failed_methods": report.failed_methods, "report": args.output.join("report.json"), "runtime_admission_complete": false})
    );
    Ok(())
}
