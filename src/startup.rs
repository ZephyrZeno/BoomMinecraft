//! Player-facing launch entry. Development compiler commands are never UI actions.
use crate::{
    compiler::classfile::ClassFile,
    files, graphics_startup,
    lock::{InputLock, Side},
    metadata::VersionMetadata,
};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::{
    fs,
    io::{Cursor, Read},
    path::{Path, PathBuf},
};
use zip::ZipArchive;

const MAIN_DESCRIPTOR: &str = "([Ljava/lang/String;)V";

#[derive(Debug, Serialize)]
pub struct ClientJarEntry {
    pub class: String,
    pub method: &'static str,
    pub descriptor: &'static str,
    pub input_fingerprint: String,
    pub jar_sha256: String,
    pub class_sha256: String,
    pub bytecode_sha256: String,
    pub bytecode_bytes: usize,
}

#[derive(Debug, Serialize)]
pub struct StartupPlan {
    pub schema: u32,
    pub game_version: &'static str,
    pub backend: &'static str,
    pub graphics_backend: &'static str,
    pub graphics_preparation: graphics_startup::PreparationPlan,
    pub game_directory: PathBuf,
    pub memory_mib: u32,
    pub stages: [&'static str; 5],
    pub full_game_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_client_jar_entry: Option<ClientJarEntry>,
    #[serde(skip)]
    relocated: Option<InputLock>,
    pub missing_capabilities: Vec<&'static str>,
}

pub fn plan(game_directory: &Path, memory_mib: u32) -> Result<StartupPlan> {
    let root = graphics_startup::project_root()?;
    plan_with_lock(
        &root,
        game_directory,
        memory_mib,
        &root.join(".boom/locks/client.json"),
    )
}

fn plan_with_lock(
    root: &Path,
    game_directory: &Path,
    memory_mib: u32,
    lock: &Path,
) -> Result<StartupPlan> {
    ensure!(
        (512..=32768).contains(&memory_mib),
        "Game memory must be 512..=32768 MiB"
    );
    let (verified_client_jar_entry, relocated) = if lock.try_exists()? {
        let mut input = InputLock::read(lock)?;
        ensure!(input.side == Side::Client, "Expected a client input lock");
        let moved = relocate_client_cache(root, &mut input)?;
        let entry = client_jar_entry(&input)?;
        (Some(entry), moved.then_some(input))
    } else {
        (None, None)
    };
    let graphics_preparation =
        graphics_startup::plan(root, lock, verified_client_jar_entry.is_some())?;
    Ok(StartupPlan {
        schema: 1,
        game_version: crate::GAME_VERSION,
        backend: "own-assembly",
        graphics_backend: graphics_startup::BACKEND,
        graphics_preparation,
        game_directory: std::path::absolute(game_directory)?,
        memory_mib,
        stages: [
            "preflight",
            "verify_or_prepare_inputs",
            "translate_and_compile_cache",
            "link_game",
            "start_game",
        ],
        full_game_ready: false,
        verified_client_jar_entry,
        relocated,
        missing_capabilities: vec![
            "complete_class_access_loading_and_general_arrays",
            "java_complete_string_conversion_and_reflection",
            "complete_class_linking_and_initialization",
            "java_throwable_and_handlers",
            "java_safepoints_and_stack_maps",
            "jdk_provider_program_integration_and_jni",
            "lwjgl_graphics_audio",
            "original_Java_to_Vulkan_call_adapters",
            "linked_Vulkan_client_game_graph",
            "complete_application_linker",
        ],
    })
}

/// Path locations are excluded from the lock identity. Only relocate the standard
/// project cache. Leave the user's toolchain and explicit external inputs alone.
fn relocate_client_cache(root: &Path, input: &mut InputLock) -> Result<bool> {
    let metadata = &input.file("version-metadata")?.path;
    let suffix = Path::new(".boom/cache/metadata").join(format!("{}.json", crate::GAME_VERSION));
    if !metadata.is_absolute() || !metadata.ends_with(&suffix) || metadata.try_exists()? {
        return Ok(false);
    }
    let old = metadata
        .ancestors()
        .nth(2)
        .context("Missing cache root")?
        .to_owned();
    let cache = files::absolute(&root.join(".boom/cache"))?;
    if old == cache {
        return Ok(false);
    }
    for path in input
        .files
        .iter_mut()
        .map(|file| &mut file.path)
        .chain(input.assets_root.iter_mut())
        .chain(input.natives_directory.iter_mut())
    {
        if let Ok(relative) = path.strip_prefix(&old) {
            ensure!(
                relative
                    .components()
                    .all(|p| matches!(p, std::path::Component::Normal(_))),
                "Invalid relative client cache path"
            );
            *path = cache.join(relative);
        }
    }
    ensure!(
        input.identity()? == input.fingerprint,
        "Changed client input identity"
    );
    Ok(true)
}

/// The Vulkan builder consumes a file, so publish a stable copy only during play.
/// Keep the original lock byte-for-byte intact for older build receipts.
fn publish_client_lock(root: &Path, input: &InputLock) -> Result<PathBuf> {
    input.verify()?;
    let bytes = serde_json::to_vec(input)?;
    let key = files::digest_bytes(&bytes).sha256;
    let path = root
        .join(".boom/cache/launch-inputs")
        .join(format!("client-{key}.json"));
    if !path.try_exists()? {
        files::write_atomic(&path, &bytes)?;
    }
    ensure!(fs::read(&path)? == bytes, "Changed cached client lock");
    Ok(path)
}

fn client_jar_entry(input: &InputLock) -> Result<ClientJarEntry> {
    let metadata = input.file("version-metadata")?;
    let raw = fs::read(&metadata.path).context("Cannot read local version metadata")?;
    ensure!(
        metadata.digest.sha1 == crate::METADATA_SHA1
            && files::digest_bytes(&raw) == metadata.digest,
        "Version metadata differs from pinned Minecraft 1.21.1"
    );
    let version: VersionMetadata = serde_json::from_slice(&raw)?;
    version.validate()?;
    ensure!(
        input.main_class == version.main_class,
        "Client lock entry differs from vanilla metadata"
    );

    let game = input.file("client-game")?;
    let download = version
        .downloads
        .get("client")
        .context("Missing vanilla client download")?;
    ensure!(
        game.role == "client-game"
            && input
                .classpath
                .iter()
                .filter(|id| id.as_str() == "client-game")
                .count()
                == 1
            && game.digest.sha1 == download.sha1
            && game.digest.size == download.size,
        "Official client JAR differs from input lock"
    );
    let jar = fs::read(&game.path).context("Cannot read local client JAR")?;
    ensure!(
        files::digest_bytes(&jar) == game.digest,
        "Locked client JAR content changed"
    );
    let mut archive = ZipArchive::new(Cursor::new(jar))?;
    let name = version.main_class.replace('.', "/");
    let mut class = Vec::new();
    archive
        .by_name(&format!("{name}.class"))?
        .read_to_end(&mut class)?;
    let parsed = ClassFile::parse(&class)?;
    ensure!(
        parsed.name == name,
        "Client main class name differs from its JAR entry"
    );
    let method = parsed.method("main", Some(MAIN_DESCRIPTOR))?;
    ensure!(
        method.access & 0x0009 == 0x0009 && method.access & 0x0500 == 0,
        "Client main must be a public static Java method"
    );
    let code = &method
        .code
        .as_ref()
        .context("Client main has no bytecode")?
        .bytes;
    Ok(ClientJarEntry {
        class: version.main_class,
        method: "main",
        descriptor: MAIN_DESCRIPTOR,
        input_fingerprint: input.fingerprint.clone(),
        jar_sha256: game.digest.sha256.clone(),
        class_sha256: files::digest_bytes(&class).sha256,
        bytecode_sha256: files::digest_bytes(code).sha256,
        bytecode_bytes: code.len(),
    })
}

pub fn play(game_directory: &Path, memory_mib: u32, _auth_file: Option<&Path>) -> Result<()> {
    play_with_root(
        &graphics_startup::project_root()?,
        game_directory,
        memory_mib,
    )
}

/// Development-only extension of play. No login session or alternate client entry.
pub fn diagnose_initializers(game_directory: &Path, memory_mib: u32, rebuilds: u8) -> Result<()> {
    play_client(
        &graphics_startup::project_root()?,
        game_directory,
        memory_mib,
        Some(rebuilds),
    )
}

fn play_with_root(root: &Path, game_directory: &Path, memory_mib: u32) -> Result<()> {
    play_client(root, game_directory, memory_mib, None)
}

fn play_client(
    root: &Path,
    game_directory: &Path,
    memory_mib: u32,
    mut checks: Option<u8>,
) -> Result<()> {
    let mut plan = plan_with_lock(
        root,
        game_directory,
        memory_mib,
        &root.join(".boom/locks/client.json"),
    )?;
    let graphics_status = if plan.graphics_preparation.missing_requirements.is_empty() {
        if let Some(input) = plan.relocated.as_ref() {
            plan.graphics_preparation.client_lock = publish_client_lock(root, input)?;
        }
        let receipt = graphics_startup::prepare(&plan.graphics_preparation)?;
        format!(
            "Vulkan 着色器缓存已自动准备（{}）；原版 Vulkan 调用适配和客户端游戏图仍未完成。",
            receipt.status
        )
    } else {
        format!(
            "Vulkan 自动准备缺少：{}。",
            plan.graphics_preparation.missing_requirements.join("；")
        )
    };
    let entry_status = if let Some(entry) = &plan.verified_client_jar_entry {
        let input = match plan.relocated.take() {
            Some(input) => input,
            None => InputLock::read(&plan.graphics_preparation.client_lock)?,
        };
        let mut retry = crate::compiler::client_entry::Retry::default();
        loop {
            match crate::compiler::client_entry::prepare(
                root,
                &input,
                entry,
                checks.is_some(),
                &mut retry,
            )? {
                Some(deps) => {
                    let Some(status) = crate::compiler::client_image::launch(
                        root,
                        &deps.launch,
                        &input,
                        memory_mib,
                        checks.is_some_and(|n| n > 0),
                    )?
                    else {
                        if let Some(n) = &mut checks {
                            *n = n.saturating_sub(1);
                        }
                        continue;
                    };
                    retry.finish()?;
                    let count = deps.roots;
                    let action = if deps.hit {
                        "已核验并复用"
                    } else {
                        "已生成"
                    };
                    break format!(
                        "客户端 Main 类{action} {count} 个汇编目标文件，另有 {} 个依赖方法已汇编，{} 个原生方法和 {} 个调用入口已生成汇编适配。{} 个方法需要 Vulkan 适配，{} 个外部符号待解析。{status}",
                        deps.methods, deps.natives, deps.calls, deps.vulkan, deps.remaining
                    );
                }
                None => break "客户端编译索引尚未准备。".to_owned(),
            }
        }
    } else {
        String::new()
    };
    // A diagnostic stop (including a return from Main) cannot authorize
    // starting the full application or falling back to a Java runtime.
    if !plan.full_game_ready {
        bail!(
            "当前开发构建尚不能启动完整 Minecraft 1.21.1。{entry_status}{graphics_status}缺少完整 String 转换与反射、动态类加载和通用数组执行、完整类链接与初始化、完整异常处理、GC 安全点与栈映射、标准库/JNI、图形音频和完整应用链接支持。启动检查已停止；没有切换到 JVM，也没有修改游戏存档。"
        );
    }
    bail!("No complete assembly game image is available")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn player_launch_never_falls_back_to_java_or_creates_game_data() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("game with spaces");
        let plan = plan_with_lock(
            dir.path(),
            &target,
            4096,
            &dir.path().join(".boom/locks/client.json"),
        )
        .unwrap();
        assert!(!plan.full_game_ready);
        assert_eq!(plan.backend, "own-assembly");
        assert_eq!(plan.graphics_backend, "own-assembly-vulkan");
        assert_eq!(plan.graphics_preparation.status, "missing_requirements");
        assert!(!plan.missing_capabilities.is_empty());
        assert!(play_with_root(dir.path(), &target, 4096).is_err());
        assert!(!target.exists());
        assert!(!dir.path().join(".boom/startup").exists());
    }
    #[test]
    fn invalid_memory_is_rejected_before_any_launch_work() {
        assert!(plan(Path::new("unused"), 0).is_err());
        assert!(plan(Path::new("unused"), 65536).is_err());
    }

    fn movable_client(cache: &Path) -> InputLock {
        use crate::{lock::LockedFile, metadata::Target, tools::JavaIdentity};
        let locked = |id: &str, path: PathBuf| LockedFile {
            id: id.into(),
            role: id.into(),
            path,
            digest: files::digest_bytes(b"original"),
        };
        let mut input = InputLock {
            schema: 1,
            tool_version: "test".into(),
            game_version: crate::GAME_VERSION.into(),
            side: Side::Client,
            target: Target::windows_x64(),
            java: JavaIdentity {
                executable: "shared/bin/java.exe".into(),
                home: "shared".into(),
                major: crate::JAVA_MAJOR,
                version: "21".into(),
                runtime_files: vec![],
            },
            files: vec![
                locked("version-metadata", cache.join("metadata/1.21.1.json")),
                locked("client-game", cache.join("downloads/client")),
                locked(
                    "external",
                    cache.parent().unwrap().join("other/library.jar"),
                ),
            ],
            classpath: vec!["client-game".into()],
            main_class: "net.minecraft.client.main.Main".into(),
            assets_root: Some(cache.join("assets")),
            natives_directory: Some(cache.join("natives/client")),
            fingerprint: String::new(),
        };
        input.fingerprint = input.identity().unwrap();
        input
    }

    #[test]
    fn moved_client_uses_the_local_cache_without_touching_tools_or_lock_identity() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("moved project");
        let old = temp.path().join("old/.boom/cache");
        fs::create_dir_all(root.join(".boom/cache")).unwrap();
        let cache = files::absolute(&root.join(".boom/cache")).unwrap();
        let mut input = movable_client(&old);
        let original = input.clone();
        assert!(relocate_client_cache(&root, &mut input).unwrap());
        assert_eq!(
            input.file("version-metadata").unwrap().path,
            cache.join("metadata/1.21.1.json")
        );
        assert_eq!(
            input.file("client-game").unwrap().path,
            cache.join("downloads/client")
        );
        assert_eq!(input.assets_root, Some(cache.join("assets")));
        assert_eq!(input.natives_directory, Some(cache.join("natives/client")));
        assert_eq!(input.identity().unwrap(), original.fingerprint);
        assert_eq!(input.java.executable, original.java.executable);
        assert_eq!(input.files[2].path, original.files[2].path);
        assert!(!relocate_client_cache(&root, &mut input).unwrap());
        assert!(!cache.join("launch-inputs").exists());
    }

    #[test]
    fn client_cache_move_does_not_hide_existing_inputs_or_allow_parent_segments() {
        let temp = tempfile::tempdir().unwrap();
        let old = temp.path().join("old/.boom/cache");
        let mut input = movable_client(&old);
        fs::create_dir_all(old.join("metadata")).unwrap();
        fs::write(&input.files[0].path, b"changed").unwrap();
        assert!(!relocate_client_cache(temp.path(), &mut input).unwrap());
        assert!(client_jar_entry(&input).is_err());
        fs::create_dir_all(temp.path().join(".boom/cache")).unwrap();
        let mut invalid = movable_client(&temp.path().join("other/.boom/cache"));
        invalid.files[1].path = invalid.files[1].path.join("../../escape");
        assert!(relocate_client_cache(temp.path(), &mut invalid).is_err());
    }

    #[test]
    fn missing_and_corrupt_client_locks_are_distinguished_before_creating_game_data() {
        let temp = tempfile::tempdir().unwrap();
        let lock = temp.path().join("client.json");
        let game = temp.path().join("game");
        assert!(
            plan_with_lock(temp.path(), &game, 4096, &lock)
                .unwrap()
                .verified_client_jar_entry
                .is_none()
        );
        fs::write(&lock, b"{}").unwrap();
        assert!(plan_with_lock(temp.path(), &game, 4096, &lock).is_err());
        assert!(!game.exists());
    }
}
