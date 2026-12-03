//! Automatic build-tool preparation for the assembly Vulkan backend.
//! Shader preparation never admits a Java adapter, GPU execution, or a game.
use crate::files;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub const BACKEND: &str = "own-assembly-vulkan";
const PYTHON: &str = "D:/Dev/Python312/python.exe";
const GLSLANG: &str = "D:/Dev/VulkanTools/glslang-16.6.0/bin/glslang.exe";
static RECEIPT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Serialize)]
pub struct PreparationPlan {
    pub graphics_backend: &'static str,
    pub status: &'static str,
    pub missing_requirements: Vec<String>,
    pub project_root: PathBuf,
    pub client_lock: PathBuf,
    pub source_subset: PathBuf,
    pub builder: PathBuf,
    pub python: PathBuf,
    pub compiler: PathBuf,
    pub cache_root: PathBuf,
    pub original_java_adapter_ready: bool,
    pub game_graph_ready: bool,
}

#[derive(Default, Deserialize)]
struct ConfiguredTools {
    python: Option<PathBuf>,
    glslang_validator: Option<PathBuf>,
}

fn is_project_root(path: &Path) -> bool {
    path.join("Cargo.toml").is_file()
        && path.join("src/startup.rs").is_file()
        && path.join("scripts").is_dir()
}

fn locate_project(executable: &Path, build_root: &Path) -> Result<PathBuf> {
    for path in executable.ancestors().skip(1) {
        if is_project_root(path) {
            return path.canonicalize().context("Cannot resolve project root");
        }
    }
    ensure!(
        is_project_root(build_root),
        "Cannot locate the BoomMinecraft project sources for automatic Vulkan preparation"
    );
    build_root
        .canonicalize()
        .context("Cannot resolve build project root")
}

pub fn project_root() -> Result<PathBuf> {
    locate_project(
        &std::env::current_exe().context("Cannot locate the launcher backend")?,
        Path::new(env!("CARGO_MANIFEST_DIR")),
    )
}

fn root_path(root: &Path, path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        root.join(path)
    }
}

pub(crate) fn plan(
    root: &Path,
    client_lock: &Path,
    client_verified: bool,
) -> Result<PreparationPlan> {
    let config = root.join(".boom/toolchain.json");
    let tools = if config.try_exists()? {
        let raw = fs::read(&config).context("Cannot read project .boom/toolchain.json")?;
        let raw = raw.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&raw);
        serde_json::from_slice::<ConfiguredTools>(raw)
            .context("Invalid python/glslang_validator paths in project .boom/toolchain.json")?
    } else {
        ConfiguredTools::default()
    };
    let python = root_path(root, tools.python.unwrap_or_else(|| PYTHON.into()));
    let compiler = root_path(
        root,
        tools.glslang_validator.unwrap_or_else(|| GLSLANG.into()),
    );
    let client_lock = root_path(root, client_lock.to_owned());
    let source_subset = root.join("native-config/client-vulkan-source-domain.json");
    let builder = root.join("scripts/vulkan-startup-cache.py");
    let mut missing = Vec::new();
    if !client_verified {
        missing.push(format!(
            "verified Minecraft client input lock: {}",
            client_lock.display()
        ));
    }
    for (name, path) in [
        ("Python build tool", &python),
        ("glslang shader compiler", &compiler),
        ("Vulkan shader startup builder", &builder),
        ("original client Vulkan source domain", &source_subset),
    ] {
        if !path.is_file() {
            missing.push(format!("{name}: {}", path.display()));
        }
    }
    Ok(PreparationPlan {
        graphics_backend: BACKEND,
        status: if missing.is_empty() {
            "ready_to_prepare"
        } else {
            "missing_requirements"
        },
        missing_requirements: missing,
        project_root: root.to_owned(),
        client_lock,
        source_subset,
        builder,
        python,
        compiler,
        cache_root: root.join(".boom/cache/vulkan-ui"),
        original_java_adapter_ready: false,
        game_graph_ready: false,
    })
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArtifactDigest {
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    pub path: PathBuf,
    pub digest: ArtifactDigest,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RejectedCache {
    pub index: ArtifactRef,
    pub reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheIndex {
    schema: String,
    cache_key: String,
    manifest: ArtifactRef,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreparationReceipt {
    pub schema: String,
    pub verified: bool,
    pub graphics_backend: String,
    pub status: String,
    pub cache_key: String,
    pub manifest: ArtifactRef,
    pub compiler_invocations_this_launch: u32,
    pub shader_modules: u32,
    pub original_inputs_replayed: bool,
    pub all_module_hashes_and_interfaces_checked: bool,
    pub cache_index: ArtifactRef,
    pub rejected_cache: Option<RejectedCache>,
    pub inputs: Vec<ArtifactRef>,
    pub inputs_before_after_equal: bool,
    pub shader_math_coordinate_profile: String,
    pub coordinate_pipeline_admitted: bool,
    pub full_game_ready: bool,
    #[serde(rename = "original_Java_adapter")]
    pub original_java_adapter: bool,
    #[serde(rename = "GPU_executed")]
    pub gpu_executed: bool,
    pub game_executed: bool,
}

struct Invocation {
    executable: PathBuf,
    arguments: Vec<OsString>,
    project_root: PathBuf,
    receipt: PathBuf,
}

struct ProcessResult {
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn execute(invocation: &Invocation) -> Result<ProcessResult> {
    let mut command = Command::new(&invocation.executable);
    command
        .args(&invocation.arguments)
        .current_dir(&invocation.project_root)
        .env("PYTHONUTF8", "1")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let output = command
        .output()
        .context("Cannot start the automatic Vulkan shader preparation tool")?;
    Ok(ProcessResult {
        success: output.status.success(),
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

fn checked_artifact(reference: &ArtifactRef) -> Result<PathBuf> {
    files::validate_hash(&reference.digest.sha256, 64)?;
    ensure!(
        reference.path.is_absolute(),
        "Vulkan artifact path must be absolute"
    );
    let path = reference.path.canonicalize()?;
    let actual = files::digest(&path)?;
    ensure!(
        actual.size == reference.digest.size && actual.sha256 == reference.digest.sha256,
        "Prepared Vulkan artifact content changed: {}",
        reference.path.display()
    );
    Ok(path)
}

fn read_receipt(
    plan: &PreparationPlan,
    invocation: &Invocation,
    stdout: &[u8],
) -> Result<PreparationReceipt> {
    let line = std::str::from_utf8(stdout)
        .context("Vulkan shader builder stdout must be UTF-8 JSON")?
        .trim();
    ensure!(
        !line.is_empty() && !line.contains(['\r', '\n']),
        "Vulkan shader builder must return one JSON receipt line"
    );
    let printed: serde_json::Value =
        serde_json::from_str(line).context("Invalid Vulkan shader preparation receipt")?;
    let saved: serde_json::Value = serde_json::from_slice(
        &fs::read(&invocation.receipt)
            .context("Vulkan shader builder did not publish its receipt")?,
    )
    .context("Invalid saved Vulkan shader preparation receipt")?;
    ensure!(
        saved == printed,
        "Vulkan shader stdout and saved receipt differ"
    );
    let receipt: PreparationReceipt = serde_json::from_value(saved)?;
    ensure!(
        receipt.schema == "vulkan_startup_shader_cache_v1"
            && receipt.verified
            && receipt.graphics_backend == BACKEND
            && receipt.shader_modules == 14
            && receipt.original_inputs_replayed
            && receipt.all_module_hashes_and_interfaces_checked
            && receipt.inputs_before_after_equal
            && receipt.shader_math_coordinate_profile == "original-unchanged"
            && !receipt.coordinate_pipeline_admitted
            && !receipt.full_game_ready
            && !receipt.original_java_adapter
            && !receipt.gpu_executed
            && !receipt.game_executed,
        "Vulkan shader receipt exceeds the shader preparation contract"
    );
    ensure!(
        matches!(
            (
                receipt.status.as_str(),
                receipt.compiler_invocations_this_launch
            ),
            ("built", 28) | ("hit", 0)
        ),
        "Vulkan shader receipt has an invalid cache status or compiler count"
    );
    files::validate_hash(&receipt.cache_key, 64)?;
    let root = plan.project_root.canonicalize()?;
    let cache_root = plan.cache_root.canonicalize()?;
    let manifest_path = checked_artifact(&receipt.manifest)?;
    let index_path = checked_artifact(&receipt.cache_index)?;
    ensure!(
        cache_root.starts_with(root)
            && manifest_path.starts_with(&cache_root)
            && index_path.starts_with(&cache_root),
        "Vulkan shader manifest/index is outside the project shader cache"
    );
    let index: CacheIndex = serde_json::from_slice(&fs::read(index_path)?)?;
    ensure!(
        index.schema == receipt.schema
            && index.cache_key == receipt.cache_key
            && index.manifest == receipt.manifest,
        "Vulkan shader cache index does not bind this receipt's key and manifest"
    );
    let mut inputs = BTreeSet::new();
    for input in &receipt.inputs {
        let path = checked_artifact(input)?;
        ensure!(
            inputs.insert(path.to_string_lossy().to_lowercase()),
            "Duplicate Vulkan shader input identity"
        );
    }
    for required in [
        &plan.client_lock,
        &plan.source_subset,
        &plan.compiler,
        &plan.builder,
    ] {
        ensure!(
            inputs.contains(&required.canonicalize()?.to_string_lossy().to_lowercase()),
            "Vulkan shader receipt is missing a required launch input: {}",
            required.display()
        );
    }
    if let Some(rejected) = &receipt.rejected_cache {
        // The index is replaced after repair. Its rejected digest is historical
        // evidence, not a claim that those bytes still exist at the same path.
        files::validate_hash(&rejected.index.digest.sha256, 64)?;
        ensure!(
            receipt.status == "built"
                && rejected.index.path == receipt.cache_index.path
                && !rejected.reason.is_empty()
                && rejected.reason.len() <= 128,
            "Invalid rejected Vulkan shader cache evidence"
        );
    }
    Ok(receipt)
}

fn prepare_with(
    plan: &PreparationPlan,
    runner: impl FnOnce(&Invocation) -> Result<ProcessResult>,
) -> Result<PreparationReceipt> {
    ensure!(
        plan.missing_requirements.is_empty(),
        "Vulkan shader preparation is missing: {}",
        plan.missing_requirements.join("; ")
    );
    let directory = plan.project_root.join(".boom/startup");
    fs::create_dir_all(&directory)?;
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let serial = RECEIPT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let receipt = directory.join(format!(
        "vulkan-{stamp}-{}-{serial}.json",
        std::process::id()
    ));
    ensure!(
        !receipt.try_exists()?,
        "Vulkan shader receipt must be fresh"
    );
    let mut arguments = vec![plan.builder.as_os_str().to_owned()];
    for (flag, value) in [
        ("--client-lock", &plan.client_lock),
        ("--source-subset", &plan.source_subset),
        ("--compiler", &plan.compiler),
        ("--cache-root", &plan.cache_root),
        ("--receipt", &receipt),
    ] {
        arguments.extend([flag.into(), value.as_os_str().to_owned()]);
    }
    let invocation = Invocation {
        executable: plan.python.clone(),
        arguments,
        project_root: plan.project_root.clone(),
        receipt,
    };
    let result = runner(&invocation)?;
    ensure!(
        result.success,
        "Automatic Vulkan shader preparation failed: {}",
        String::from_utf8_lossy(&result.stderr)
            .chars()
            .take(8192)
            .collect::<String>()
    );
    read_receipt(plan, &invocation, &result.stdout)
}

pub(crate) fn prepare(plan: &PreparationPlan) -> Result<PreparationReceipt> {
    prepare_with(plan, execute)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, PreparationPlan) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("project with spaces 测试");
        for name in [
            "Cargo.toml",
            "src/startup.rs",
            "scripts/vulkan-startup-cache.py",
            "native-config/client-vulkan-source-domain.json",
            "tools/python build.exe",
            "tools/glslang compiler.exe",
            ".boom/locks/client.json",
        ] {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"test fixture").unwrap();
        }
        fs::write(
            root.join(".boom/toolchain.json"),
            br#"{"java":"unrelated","python":"tools/python build.exe","glslang_validator":"tools/glslang compiler.exe"}"#,
        )
        .unwrap();
        let plan = plan(&root, Path::new(".boom/locks/client.json"), true).unwrap();
        assert!(plan.missing_requirements.is_empty());
        (temp, plan)
    }

    fn receipt(plan: &PreparationPlan) -> serde_json::Value {
        let path = plan.cache_root.join("test entry/manifest.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"shader manifest test bytes").unwrap();
        let digest = files::digest(&path).unwrap();
        let manifest =
            serde_json::json!({"path":path,"digest":{"size":digest.size,"sha256":digest.sha256}});
        let index_path = path.parent().unwrap().join("index.json");
        fs::write(&index_path, serde_json::to_vec(&serde_json::json!({
            "schema":"vulkan_startup_shader_cache_v1", "cache_key":"a".repeat(64), "manifest":manifest
        })).unwrap()).unwrap();
        let index_digest = files::digest(&index_path).unwrap();
        let inputs = [
            &plan.client_lock,
            &plan.source_subset,
            &plan.compiler,
            &plan.builder,
        ]
        .map(|path| {
            let d = files::digest(path).unwrap();
            serde_json::json!({"path":path,"digest":{"size":d.size,"sha256":d.sha256}})
        });
        serde_json::json!({
            "schema":"vulkan_startup_shader_cache_v1","verified":true,
            "graphics_backend":BACKEND,"status":"built","cache_key":"a".repeat(64),
            "manifest":manifest,
            "compiler_invocations_this_launch":28,"shader_modules":14,
            "original_inputs_replayed":true,"all_module_hashes_and_interfaces_checked":true,
            "cache_index":{"path":index_path,"digest":{"size":index_digest.size,"sha256":index_digest.sha256}},
            "rejected_cache":null,"inputs":inputs,"inputs_before_after_equal":true,
            "shader_math_coordinate_profile":"original-unchanged","coordinate_pipeline_admitted":false,
            "full_game_ready":false,"original_Java_adapter":false,"GPU_executed":false,"game_executed":false
        })
    }

    fn result(invocation: &Invocation, value: &serde_json::Value) -> ProcessResult {
        fs::write(
            &invocation.receipt,
            serde_json::to_vec_pretty(value).unwrap(),
        )
        .unwrap();
        ProcessResult {
            success: true,
            stdout: serde_json::to_vec(value).unwrap(),
            stderr: Vec::new(),
        }
    }

    #[test]
    fn project_and_configured_tools_resolve_without_the_callers_directory() {
        let (_temp, plan) = fixture();
        assert!(plan.python.is_absolute() && plan.compiler.is_absolute());
        assert_eq!(
            plan.python,
            plan.project_root.join("tools/python build.exe")
        );
        assert_eq!(
            plan.cache_root,
            plan.project_root.join(".boom/cache/vulkan-ui")
        );
        assert_eq!(
            locate_project(
                &plan.project_root.join("dist/application/boom.exe"),
                Path::new("unrelated build root")
            )
            .unwrap(),
            plan.project_root.canonicalize().unwrap()
        );
    }

    #[test]
    fn missing_inputs_or_explicit_missing_tool_never_start_a_child() {
        let (_temp, ready) = fixture();
        fs::write(
            ready.project_root.join(".boom/toolchain.json"),
            br#"{"python":"tools/missing-python.exe","glslang_validator":"tools/glslang compiler.exe"}"#,
        )
        .unwrap();
        let missing = plan(&ready.project_root, &ready.client_lock, false).unwrap();
        assert!(
            missing
                .missing_requirements
                .iter()
                .any(|s| s.contains("missing-python.exe"))
        );
        assert!(
            missing
                .missing_requirements
                .iter()
                .any(|s| s.contains("verified Minecraft"))
        );
        assert!(prepare_with(&missing, |_| panic!("missing preparation must not spawn")).is_err());
        assert!(!missing.project_root.join(".boom/startup").exists());
    }

    #[test]
    fn automatic_request_keeps_unicode_arguments_and_the_closed_game_boundary() {
        let (_temp, plan) = fixture();
        let value = receipt(&plan);
        let ready = prepare_with(&plan, |invocation| {
            assert_eq!(invocation.executable, plan.python);
            assert_eq!(invocation.project_root, plan.project_root);
            assert_eq!(invocation.arguments[0], plan.builder.as_os_str());
            assert_eq!(invocation.arguments.len(), 11);
            for path in invocation.arguments.iter().skip(2).step_by(2) {
                assert!(Path::new(path).is_absolute());
            }
            assert!(
                invocation
                    .receipt
                    .starts_with(plan.project_root.join(".boom/startup"))
            );
            Ok(result(invocation, &value))
        })
        .unwrap();
        assert_eq!(ready.shader_modules, 14);
        assert!(!ready.full_game_ready && !ready.original_java_adapter && !ready.gpu_executed);
    }

    #[test]
    fn failed_builder_or_different_saved_receipt_is_rejected() {
        let (_temp, plan) = fixture();
        let value = receipt(&plan);
        assert!(
            prepare_with(&plan, |_| Ok(ProcessResult {
                success: false,
                stdout: Vec::new(),
                stderr: b"compiler failed".to_vec(),
            }))
            .unwrap_err()
            .to_string()
            .contains("compiler failed")
        );
        assert!(
            prepare_with(&plan, |invocation| {
                let mut output = result(invocation, &value);
                output.stdout = b"{}".to_vec();
                Ok(output)
            })
            .unwrap_err()
            .to_string()
            .contains("saved receipt differ")
        );
    }

    #[test]
    fn corrupted_manifest_and_extra_stdout_are_rejected() {
        let (_temp, plan) = fixture();
        let value = receipt(&plan);
        fs::write(value["manifest"]["path"].as_str().unwrap(), b"changed").unwrap();
        assert!(
            prepare_with(&plan, |invocation| Ok(result(invocation, &value)))
                .unwrap_err()
                .to_string()
                .contains("artifact content changed")
        );
        let value = receipt(&plan);
        assert!(
            prepare_with(&plan, |invocation| {
                let mut output = result(invocation, &value);
                output.stdout.extend_from_slice(b"\n{}");
                Ok(output)
            })
            .is_err()
        );
    }

    #[test]
    fn cache_accounting_and_runtime_success_claims_are_not_interchangeable() {
        let (_temp, plan) = fixture();
        for (key, wrong) in [
            ("status", serde_json::json!("hit")),
            ("shader_modules", serde_json::json!(13)),
            ("original_inputs_replayed", serde_json::json!(false)),
            (
                "all_module_hashes_and_interfaces_checked",
                serde_json::json!(false),
            ),
            ("inputs_before_after_equal", serde_json::json!(false)),
            ("coordinate_pipeline_admitted", serde_json::json!(true)),
            ("game_executed", serde_json::json!(true)),
            ("full_game_ready", serde_json::json!(true)),
            ("original_Java_adapter", serde_json::json!(true)),
            ("GPU_executed", serde_json::json!(true)),
        ] {
            let mut value = receipt(&plan);
            value[key] = wrong;
            assert!(prepare_with(&plan, |invocation| Ok(result(invocation, &value))).is_err());
        }
        let mut hit = receipt(&plan);
        hit["status"] = "hit".into();
        hit["compiler_invocations_this_launch"] = 0.into();
        assert_eq!(
            prepare_with(&plan, |invocation| Ok(result(invocation, &hit)))
                .unwrap()
                .status,
            "hit"
        );
    }
}
