//! Build-time intake and assembly emission for captured Java Classfiles.
//! This executable never runs guest Java; runtime admission remains separate.

use anyhow::{Context, Result, ensure};
use boom_minecraft::compiler::derived_emit::{self, LinkPlan};
use boom_minecraft::derived_source::{
    self, Artifact, CapturedInput, Definition, Ledger, ParentScope, Template,
};
use clap::{Parser, Subcommand};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Parser)]
#[command(about = "Translate captured Java source without executing guest code")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Analyze {
        request: PathBuf,
        parent: PathBuf,
        output: PathBuf,
    },
    AnalyzeNamed {
        request: PathBuf,
        parent: PathBuf,
        name_source: PathBuf,
        output: PathBuf,
    },
    /// Decode an ordinary generated Class with a separate native-domain proof.
    AnalyzeGenerated {
        request: PathBuf,
        parent: PathBuf,
        definition_source: PathBuf,
        output: PathBuf,
    },
    Reserve {
        template: PathBuf,
        ledger: PathBuf,
        output: PathBuf,
    },
    Emit {
        template: PathBuf,
        reservation: PathBuf,
        link_plan: PathBuf,
        output: PathBuf,
    },
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    // ParentScope contains a reference to its opaque seal. The library hashes
    // that seal with its separate streaming limit, rather than parsing it here.
    ensure!(
        fs::metadata(path)?.len() <= 32 * 1024 * 1024,
        "Compiler request JSON exceeds limit"
    );
    serde_json::from_slice(&fs::read(path)?)
        .with_context(|| format!("Read compiler request {}", path.display()))
}

fn execute(command: Command) -> Result<(PathBuf, Value)> {
    Ok(match command {
        Command::Analyze {
            request,
            parent,
            output,
        } => {
            let input: CapturedInput = read_json(&request)?;
            let parent: ParentScope = read_json(&parent)?;
            (
                output,
                serde_json::to_value(derived_source::analyze_captured(&input, &parent)?)?,
            )
        }
        Command::AnalyzeNamed {
            request,
            parent,
            name_source,
            output,
        } => {
            let input: CapturedInput = read_json(&request)?;
            let parent: ParentScope = read_json(&parent)?;
            let name_source: Artifact = read_json(&name_source)?;
            (
                output,
                serde_json::to_value(derived_source::analyze_captured_named(
                    &input,
                    &parent,
                    &name_source,
                )?)?,
            )
        }
        Command::AnalyzeGenerated {
            request,
            parent,
            definition_source,
            output,
        } => {
            let input: CapturedInput = read_json(&request)?;
            let parent: ParentScope = read_json(&parent)?;
            let proof: Artifact = read_json(&definition_source)?;
            (
                output,
                serde_json::to_value(derived_source::analyze_named_generated(
                    &input, &parent, &proof,
                )?)?,
            )
        }
        Command::Reserve {
            template,
            ledger,
            output,
        } => {
            let template: Template = read_json(&template)?;
            let ledger: Ledger = read_json(&ledger)?;
            let (ledger, definition) = derived_source::reserve_definition(&ledger, &template)?;
            (
                output,
                serde_json::json!({"ledger": ledger, "definition": definition,
                "assembly_emitted": false, "runtime_admission_complete": false}),
            )
        }
        Command::Emit {
            template,
            reservation,
            link_plan,
            output,
        } => {
            let template: Template = read_json(&template)?;
            let reservation: Value = read_json(&reservation)?;
            let definition: Definition = serde_json::from_value(reservation["definition"].clone())?;
            let plan: LinkPlan = read_json(&link_plan)?;
            (
                output,
                serde_json::to_value(derived_emit::emit(&template, &definition, &plan)?)?,
            )
        }
    })
}

fn main() -> Result<()> {
    let (output, value) = execute(Cli::parse().command)?;
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&output)
        .with_context(|| format!("Create fresh compiler output {}", output.display()))?;
    serde_json::to_writer_pretty(&mut file, &value)?;
    file.write_all(b"\n")?;
    Ok(())
}
