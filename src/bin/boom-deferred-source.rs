//! Developer-only finite original-JAR Source projection. No game execution.
use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;

#[derive(Parser)]
struct Arguments {
    #[arg(long)]
    request: PathBuf,
}
fn main() -> Result<()> {
    let result = boom_minecraft::compiler::deferred_source::prepare(&Arguments::parse().request)?;
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}
