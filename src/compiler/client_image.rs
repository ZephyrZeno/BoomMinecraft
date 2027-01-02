//! Link the verified client graph for a no-account startup diagnostic.
//! Missing Java providers get distinct non-returning *stops*. They stay
//! unresolved for application linking, even when the diagnostic PE runs.
use super::{
    client_entry::{CHECKS, Initializer, Initializers, LaunchInputs},
    client_hidden,
};
use crate::{
    assembly_cache,
    files::{self, FileDigest},
    jdk,
    lock::InputLock,
    tools,
};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fmt::Write,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const ENTRY: &str = include_str!("../../native/kernels/client_entry.asm.inc");
const RECIPE: &str = include_str!("../../native-config/assembly-runtime-build.json");
const REPORT_NAME: &str = "boom-startup.bin";
const FIRST_CHECK: u32 = 19;
const LAST_CHECK: u32 = FIRST_CHECK + CHECKS.len() as u32 - 1;
const REPORT_BYTES: usize = 48 + 128 * 16 + 16 * 4 + 8;

struct Runtime {
    dll: PathBuf,
    lib: PathBuf,
    dll_digest: FileDigest,
    lib_digest: FileDigest,
    exports: BTreeSet<String>,
}

impl Runtime {
    fn load(root: &Path) -> Result<Self> {
        let exe = std::env::current_exe()?;
        let packaged = exe
            .parent()
            .context("Missing compiler directory")?
            .join("native/runtime");
        let dir = if packaged.join("build.json").try_exists()? {
            packaged
        } else {
            root.join("dist/launcher/native/runtime")
        };
        let manifest = dir.join("build.json");
        jdk::plain_chain(&manifest)?;
        let data: Value = serde_json::from_slice(&fs::read(&manifest)?)?;
        let recipe: Value = serde_json::from_str(RECIPE)?;
        ensure!(
            data["scope"] == "declared_pure_MASM_runtime_build_only"
                && data["linked"] == true
                && data["executed"] == false
                && data["plan"]["recipe"] == recipe,
            "Different packaged MASM runtime"
        );
        let verify = |key: &str, file: &str| -> Result<(PathBuf, FileDigest)> {
            // Use only the adjacent files, never a path supplied by a manifest.
            let path = dir.join(file);
            jdk::plain_chain(&path)?;
            let digest = files::digest(&path)?;
            let expected = &data[key]["digest"];
            ensure!(
                expected["size"] == digest.size && expected["sha256"] == digest.sha256,
                "Changed packaged runtime file {file}"
            );
            Ok((path, digest))
        };
        let (dll, dll_digest) = verify("runtime", "boom-runtime.dll")?;
        let (lib, lib_digest) = verify("import_library", "boom-runtime.lib")?;
        let exports = serde_json::from_value(recipe["exports"].clone())?;
        Ok(Self {
            dll,
            lib,
            dll_digest,
            lib_digest,
            exports,
        })
    }
}

fn method_id(name: &str) -> Option<usize> {
    let id = name.strip_prefix("boom_m")?;
    let id = id.strip_suffix("_body").unwrap_or(id);
    id.parse::<usize>().ok().filter(|n| n.to_string() == id)
}

fn site(name: &str) -> bool {
    if method_id(name).is_some() {
        return true;
    }
    let Some(rest) = name
        .strip_prefix("boom_batch_call_")
        .or_else(|| name.strip_prefix("boom_batch_missing_class_"))
    else {
        return false;
    };
    let mut fields = rest.split('_');
    [u32::MAX, 65535, 255].iter().all(|max| {
        fields.next().is_some_and(|part| {
            part.parse::<u32>()
                .is_ok_and(|v| v <= *max && v.to_string() == part)
        })
    }) && fields.next().is_none()
}

fn unresolved(imports: &BTreeSet<String>, exports: &BTreeSet<String>) -> Result<Vec<String>> {
    let mut missing = vec![];
    for name in imports {
        if matches!(
            name.as_str(),
            "WaitOnAddress"
                | "WakeByAddressAll"
                | "GetLastError"
                | "AcquireSRWLockExclusive"
                | "ReleaseSRWLockExclusive"
                | "AcquireSRWLockShared"
                | "ReleaseSRWLockShared"
                | "GetSystemTimeAsFileTime"
                | "TlsAlloc"
                | "TlsFree"
                | "TlsGetValue"
                | "TlsSetValue"
                | "Sleep"
                | "GetTickCount64"
                | "GetModuleHandleExW"
                | "GetProcAddress"
                | "__imp_CreateFileW"
                | super::client_process::SEED_IMPORT
                | "GetCurrentThreadId"
                | "GetCurrentThreadStackLimits"
        ) || super::client_winpaths::IMPORTS.contains(&name.as_str())
            || super::client_process::ENV_IMPORTS.contains(&name.as_str())
            || super::client_process::ZONE_IMPORTS.contains(&name.as_str())
            || super::client_inet::IMPORTS.contains(&name.as_str())
            || super::client_jimage::IMPORTS.contains(&name.as_str())
            || super::client_jna::IMPORTS.contains(&name.as_str())
            || super::client_files::IMPORTS.contains(&name.as_str())
            || super::client_os_management::IMPORTS.contains(&name.as_str())
            || super::client_perf::IMPORTS.contains(&name.as_str())
            || super::client_zip::IMPORTS.contains(&name.as_str())
            || exports.contains(name.strip_prefix("__imp_").unwrap_or(name))
        {
            continue;
        }
        ensure!(site(name), "Unexpected client runtime reference {name}");
        missing.push(name.clone());
    }
    Ok(missing)
}

fn arguments(input: &InputLock, dir: &Path) -> Result<Vec<String>> {
    let assets = input
        .assets_root
        .as_deref()
        .context("Missing client assets")?;
    let index = input
        .file("asset-index")?
        .path
        .file_stem()
        .and_then(|x| x.to_str())
        .context("Invalid asset index")?;
    Ok(vec![
        "--version".into(),
        crate::GAME_VERSION.into(),
        "--gameDir".into(),
        dir.to_str().context("Invalid diagnostic path")?.into(),
        "--assetsDir".into(),
        assets.to_str().context("Invalid assets path")?.into(),
        "--assetIndex".into(),
        index.into(),
    ])
}

fn source(
    inputs: &LaunchInputs,
    missing: &[String],
    args: &[String],
    heap_mib: u32,
) -> Result<String> {
    ensure!(
        (1..=1024).contains(&heap_mib) && (1..=64).contains(&args.len()),
        "Invalid diagnostic configuration"
    );
    let mut strings = String::new();
    let mut copies = String::new();
    for (index, value) in args.iter().enumerate() {
        let words: Vec<u16> = value.encode_utf16().collect();
        ensure!(
            (1..=65535).contains(&words.len()) && !words.contains(&0),
            "Invalid client argument"
        );
        writeln!(strings, "parameter{index} LABEL WORD")?;
        for chunk in words.chunks(16) {
            writeln!(
                strings,
                " WORD {}",
                chunk
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            )?;
        }
        writeln!(
            copies,
            " lea rcx,ctx\n lea rdx,boom_java_vm_properties_pool\n lea r8,parameter{index}\n mov r9d,{}\n call boom_java_property_copy\n check_java\n test rax,rax\n jz host_error\n mov rdx,arg\n mov QWORD PTR [rdx+{}],rax",
            words.len(),
            index * 8
        )?;
    }
    let mut classes = String::new();
    let mut init = String::new();
    for (index, id) in inputs.early.iter().enumerate() {
        writeln!(classes, "EXTERN boom_class{id}:BYTE")?;
        writeln!(
            init,
            " mov DWORD PTR [receipt+8],{}\n lea rcx,boom_class{id}\n lea rdx,ctx\n call boom_class_ensure32\n check_java\n test eax,eax\n jnz host_error",
            index + 6
        )?;
    }
    let mut routes = String::new();
    if let Some(targets) = inputs.initializers {
        let mut seen_classes = BTreeSet::new();
        let mut seen_methods = BTreeSet::new();
        let mut selectors = BTreeSet::from(["M"]);
        writeln!(classes, "BOOM_INIT_CHECKS EQU 1")?;
        for (index, (spec, target)) in CHECKS.iter().zip(targets).enumerate() {
            let key = spec.selector;
            ensure!(
                seen_classes.insert(target.class)
                    && seen_methods.insert(target.method)
                    && key.len() == 1
                    && key.as_bytes()[0].is_ascii_uppercase()
                    && selectors.insert(key),
                "Duplicate or invalid diagnostic target"
            );
            let stage = FIRST_CHECK + index as u32;
            writeln!(classes, "EXTERN boom_class{}:BYTE", target.class)?;
            writeln!(
                routes,
                " cmp al,'{key}'\n jne next_check_{key}\n mov DWORD PTR [receipt+8],{stage}\n lea rcx,boom_class{}\n jmp check_initializer\nnext_check_{key}:",
                target.class
            )?;
        }
    }
    let mut body = ENTRY
        .replace("@EARLY_CLASSES@", &classes)
        .replace("@INIT_ROUTES@", &routes)
        .replace("@EARLY_INIT@", &init)
        .replace("@STRINGS@", &strings)
        .replace(
            "@REPORT_NAME@",
            &REPORT_NAME
                .encode_utf16()
                .map(|u| u.to_string())
                .collect::<Vec<_>>()
                .join(","),
        )
        .replace("@COPIES@", &copies)
        .replace(
            "@CALL_DEPTH@",
            &super::numeric::CLIENT_CALL_DEPTH.to_string(),
        )
        .replace("@HEAP@", &(heap_mib * 1048576).to_string())
        .replace("@PHASE1@", &inputs.phases[0].to_string())
        .replace("@PHASE2@", &inputs.phases[1].to_string())
        .replace("@PHASE3@", &inputs.phases[2].to_string())
        .replace("@ARRAY@", &inputs.string_array.to_string())
        .replace("@ARGC@", &args.len().to_string())
        .replace("@MAIN@", &inputs.main.to_string());
    let mut definition = None;
    let mut proxy_definition = None;
    if let Some((plan, sources)) = &inputs.forms {
        let symbol = format!("boom_m{}", plan.native.1);
        let index = missing
            .iter()
            .position(|s| *s == symbol)
            .context("Missing ClassLoader definition boundary")?;
        writeln!(body, "HF_STOP EQU {}", index + 1)?;
        if plan.proxies.native.1 != 0 {
            let symbol = format!("boom_m{}", plan.proxies.native.1);
            let slot = missing
                .iter()
                .position(|s| *s == symbol)
                .context("Missing named proxy definition boundary")?;
            ensure!(slot != index, "Overlapping class definition boundaries");
            writeln!(body, "PF_STOP EQU {}", slot + 1)?;
            proxy_definition = Some(slot);
            if !plan.proxies.entries.is_empty() {
                body = body.replace("emit_report:", "emit_report:\n call pf_status\n");
            }
        }
        body.push_str(&plan.kernel(sources)?);
        use super::client_hidden::{MAGIC, MAX_CLASS, TRAILER};
        let extra = format!(
            "exception_type DWORD 0,0\nhf_report DWORD 0{:08X}h,0\n DWORD {} DUP(0)\nhf_capture BYTE {} DUP(0)",
            u32::from_le_bytes(MAGIC),
            (TRAILER - 8) / 4,
            MAX_CLASS
        );
        body = body.replace("exception_type DWORD 0,0", &extra).replace(
            "mov r8d,2168",
            &format!(
                "mov r8d,DWORD PTR [hf_report+4]\n add r8d,{}",
                REPORT_BYTES + TRAILER
            ),
        );
        definition = Some(index);
    }
    for (i, name) in missing.iter().enumerate() {
        if definition == Some(i) || proxy_definition == Some(i) {
            let target = if definition == Some(i) {
                "hf_define"
            } else {
                "pf_define"
            };
            writeln!(
                body,
                "PUBLIC {name}\n{name} PROC\n jmp {target}\n{name} ENDP"
            )?;
            continue;
        }
        ensure!(site(name), "Non-Java diagnostic site");
        writeln!(
            body,
            "PUBLIC {name}\n{name} PROC\n mov r10d,{}\n jmp boom_unresolved\n{name} ENDP",
            i + 1
        )?;
    }
    body.push_str("END\n");
    Ok(body)
}

fn hidden(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    cmd.stdin(Stdio::null());
}

fn input_path(rsp: &mut String, path: &Path, digest: &FileDigest) -> Result<()> {
    jdk::plain_chain(path)?;
    let text = path.to_str().context("Invalid client link path")?;
    ensure!(
        path.is_absolute() && !text.contains(['\r', '\n', '"']) && files::digest(path)? == *digest,
        "Changed or invalid client link input {}",
        path.display()
    );
    writeln!(rsp, "\"{text}\"")?;
    Ok(())
}

fn assemble_entry(dir: &Path, inputs: &LaunchInputs, body: &str, missing: &[String]) -> Result<()> {
    let src = dir.join("entry.asm");
    let obj = dir.join("entry.obj");
    fs::write(&src, body)?;
    let result = assembly_cache::assemble(&src, &obj, &dir.join("entry.log"), None)?;
    ensure!(
        result.success
            && result.cache.assembly_sha256 == files::digest_bytes(body.as_bytes()).sha256,
        "Cannot assemble the diagnostic entry, assembler exit {:?}",
        result.exit_code
    );
    let (defs, refs) = assembly_cache::coff_symbols(&fs::read(&obj)?)?;
    let mut expected: BTreeSet<_> = missing.iter().cloned().collect();
    expected.insert("boom_start".to_owned());
    let mut imports: BTreeSet<String> = [
        "boom_client_jimage_open",
        "boom_client_jimage_close",
        "boom_client_memory_open",
        "boom_client_memory_close",
        "boom_builtin_net_platform_close",
        "boom_builtin_net_pool",
        super::client_resolver::DRAIN,
        super::client_resolver::RESOURCES,
        "boom_windows_directory_drain",
        "boom_random_access_file_io_drain",
        "boom_heap_create",
        "boom_heap_ptr",
        "boom_heap_contains",
        "boom_runtime_row",
        "boom_runtime_type_map",
        "boom_java_string_literals_bind_heap",
        "boom_java_property_copy",
        "boom_java_vm_properties_pool",
        "boom_trace_pool",
        "boom_trace_head",
        "boom_trace_leave",
        "boom_typed_multi_new",
        "boom_client_thread_pool",
        "boom_client_thread_roots",
        super::client_process::INIT_POOL,
        "boom_vm_thread_bootstrap",
        "boom_provider_signal_open",
        "boom_provider_signal_close",
        "boom_provider_signal_pool",
        "boom_client_workers_open",
        "boom_client_workers_close",
        "boom_provider_thread_registry",
        "boom_provider_thread_bind",
        "boom_threads_detach",
        "boom_threads_destroy",
        "GetCurrentThreadId",
        "WriteFile",
        "CreateFileW",
        "CloseHandle",
        "ExitProcess",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if let Some((plan, _)) = &inputs.forms {
        imports.extend(plan.imports());
    }
    imports.insert("boom_class_ensure32".to_owned());
    for id in inputs.early {
        ensure!(
            imports.insert(format!("boom_class{id}")),
            "Repeated bootstrap initialization"
        );
    }
    if let Some(targets) = inputs.initializers {
        imports.insert("GetEnvironmentVariableA".to_owned());
        for t in targets {
            ensure!(
                imports.insert(format!("boom_class{}", t.class)),
                "Repeated diagnostic initializer"
            );
        }
    }
    imports.insert(format!("boom_t{}", inputs.string_array));
    for id in inputs.phases.iter().chain([&inputs.main]) {
        ensure!(
            imports.insert(format!("boom_m{id}")),
            "Repeated client startup method"
        );
    }
    ensure!(
        defs == expected && refs == imports && defs.is_disjoint(&refs),
        "Changed diagnostic entry points"
    );
    Ok(())
}

#[derive(Serialize)]
struct Linker {
    tool: &'static str,
    digest: FileDigest,
}

// LLD writes the final PE without the large temporary allocation of link.exe.
// Use only the linker pinned by the launcher build. A standalone compiler or
// a relocated package without that tool retains the existing MSVC route.
fn client_linker(msvc: Command, lld: Option<(&Path, &str)>) -> Result<(Command, Linker)> {
    if let Some((path, expected)) = lld {
        ensure!(
            path.is_absolute() && path.ends_with("rust-lld.exe"),
            "Invalid packaged client linker"
        );
        if path.try_exists()? {
            jdk::plain_chain(path)?;
            let digest = files::digest(path)?;
            ensure!(digest.sha256 == expected, "Changed packaged client linker");
            let mut cmd = Command::new(path);
            cmd.args(["-flavor", "link", "/threads:2"]);
            // Use the same MSVC and Windows SDK library search paths.
            for (key, value) in msvc.get_envs() {
                if let Some(value) = value {
                    cmd.env(key, value);
                } else {
                    cmd.env_remove(key);
                }
            }
            return Ok((
                cmd,
                Linker {
                    tool: "rust-lld.exe",
                    digest,
                },
            ));
        }
    }
    let digest = files::digest(Path::new(msvc.get_program()))?;
    Ok((
        msvc,
        Linker {
            tool: "link.exe",
            digest,
        },
    ))
}

fn link(
    dir: &Path,
    inputs: &LaunchInputs,
    runtime: &Runtime,
    body: &str,
    missing: &[String],
) -> Result<(PathBuf, Linker)> {
    assemble_entry(dir, inputs, body, missing)?;
    let mut rsp = "entry.obj\n".to_owned();
    for (path, digest) in &inputs.objects {
        ensure!(
            path.extension().is_some_and(|ext| ext == "obj"),
            "Unexpected client object extension"
        );
        input_path(&mut rsp, path, digest)?;
    }
    input_path(&mut rsp, &runtime.lib, &runtime.lib_digest)?;
    rsp.push_str(
        "kernel32.lib\nadvapi32.lib\nws2_32.lib\nsynchronization.lib\nbcrypt.lib\niphlpapi.lib\n",
    );
    fs::write(
        dir.join("objects.rsp"),
        "\u{feff}"
            .encode_utf16()
            .chain(rsp.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    )?;
    let dll = dir.join("boom-runtime.dll");
    fs::copy(&runtime.dll, &dll)?;
    ensure!(
        files::digest(&dll)? == runtime.dll_digest,
        "Changed client runtime"
    );
    let lld = option_env!("BOOM_CLIENT_LLD")
        .map(Path::new)
        .zip(option_env!("BOOM_CLIENT_LLD_SHA256"));
    let (mut cmd, linker) = client_linker(tools::msvc_command("link.exe")?, lld)?;
    hidden(&mut cmd);
    let result = cmd
        .current_dir(dir)
        .env_remove("LINK")
        .env_remove("_LINK_")
        .env("TEMP", dir)
        .env("TMP", dir)
        .args([
            "/NOLOGO",
            "/NODEFAULTLIB",
            "/SUBSYSTEM:CONSOLE",
            "/ENTRY:boom_start",
            "/MACHINE:X64",
            "/INCREMENTAL:NO",
            "/OPT:NOREF",
            "/STACK:16777216,1048576",
            "/ERRORREPORT:NONE",
            "/OUT:client.exe",
            "@objects.rsp",
        ])
        .output()?;
    if !result.status.success() {
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        bail!(
            "Client diagnostic link failed: {}",
            msg.chars().take(900).collect::<String>()
        );
    }
    let exe = dir.join("client.exe");
    jdk::plain_chain(&exe)?;
    ensure!(
        files::digest(Path::new(cmd.get_program()))? == linker.digest,
        "Client linker changed during linking"
    );
    Ok((exe, linker))
}

#[derive(Debug, Serialize)]
struct Frame {
    method: u32,
    pc: u32,
    class: u32,
}

#[derive(Debug, Serialize)]
struct Workers {
    state: &'static str,
    started: u32,
    entered: u32,
    returned: u32,
    exits: u32,
    exited: u32,
    joined: u32,
    reference_waits: u32,
    park_waits: u32,
    object_waits: u32,
    stops_issued: u32,
    stops_consumed: u32,
    kind: u32,
    method: u32,
    pc: u32,
    error: u32,
}

fn decode_workers(words: [u32; 16], stage: u32, cleanup: u32) -> Result<Workers> {
    let [
        state,
        started,
        entered,
        returned,
        exits,
        exited,
        joined,
        reference_waits,
        park_waits,
        object_waits,
        stops_issued,
        stops_consumed,
        kind,
        method,
        pc,
        error,
    ] = words;
    let label = match state {
        0 if words == [0; 16] && !matches!(stage, 1..=5 | 16 | FIRST_CHECK..=LAST_CHECK) => {
            "unopened"
        }
        1 if matches!(stage, 1..=5 | FIRST_CHECK..=LAST_CHECK) && matches!(cleanup, 1 | 4 | 5) => {
            "open"
        }
        2 if matches!(stage, 1..=5 | FIRST_CHECK..=LAST_CHECK)
            && matches!(cleanup, 0 | 2 | 3 | 4 | 7..=13) =>
        {
            ensure!(
                [entered, exits, exited, joined]
                    .iter()
                    .all(|n| *n == started)
                    && returned <= started
                    && stops_issued == stops_consumed
                    && [kind, method, pc, error] == [0; 4],
                "Inconsistent worker counters"
            );
            "closed"
        }
        3 if error != 0
            && (stage == 16
                || matches!(stage, 1..=5 | FIRST_CHECK..=LAST_CHECK)
                    && matches!(cleanup, 4 | 6)) =>
        {
            "failed"
        }
        _ => anyhow::bail!("Invalid worker lifecycle"),
    };
    Ok(Workers {
        state: label,
        started,
        entered,
        returned,
        exits,
        exited,
        joined,
        reference_waits,
        park_waits,
        object_waits,
        stops_issued,
        stops_consumed,
        kind,
        method,
        pc,
        error,
    })
}

#[derive(Debug, Serialize)]
struct Stop {
    stage: &'static str,
    exit: i32,
    missing: Option<String>,
    kind: u32,
    pc: u32,
    method: u32,
    pending: bool,
    exception_type: Option<u32>,
    phase2: i32,
    primordial_attached: bool,
    dispatcher_opened: bool,
    dispatcher_joined: bool,
    registry_destroyed: bool,
    cleanup_error: Option<&'static str>,
    workers: Workers,
    stdout_bytes: u64,
    stderr_bytes: u64,
    frames: Vec<Frame>,
}

fn decode(data: &[u8], exit: i32, missing: &[String]) -> Result<Stop> {
    ensure!(
        data.len() == REPORT_BYTES,
        "Invalid startup report length for process exit {exit}"
    );
    let mut d = data
        .chunks_exact(4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()));
    let head: [u32; 12] = std::array::from_fn(|_| d.next().unwrap());
    let [
        magic,
        version,
        stage,
        rc,
        site,
        kind,
        pc,
        method,
        pending,
        phase2,
        lifecycle,
        cleanup,
    ] = head;
    ensure!(
        magic == 0x4D4F4F42 && version == 5 && rc == exit as u32 && pending <= 1,
        "Invalid startup report header"
    );
    let stage_name = if stage == 14 {
        "primordial_thread"
    } else if stage == 15 {
        "signal_dispatcher"
    } else if stage == 16 {
        "worker_services"
    } else if stage == 17 {
        "module_image"
    } else if stage == 18 {
        "native_memory"
    } else if (FIRST_CHECK..=LAST_CHECK).contains(&stage) {
        CHECKS[(stage - FIRST_CHECK) as usize].name
    } else if stage >= 6 {
        *super::client_lookup::EARLY
            .get((stage - 6) as usize)
            .context("Invalid bootstrap class stage")?
    } else {
        *[
            "heap",
            "System.initPhase1",
            "System.initPhase2",
            "System.initPhase3",
            "String[]",
            "Main.main",
        ]
        .get(stage as usize)
        .context("Invalid client stage")?
    };
    let cleanup_error = match cleanup {
        0 => None,
        1 => Some("foreign_thread"),
        2 => Some("dispatcher_shutdown"),
        3 => Some("registry_shutdown"),
        4 => Some("secondary_stop"),
        5 => Some("trace_unwind"),
        6 => Some("worker_shutdown"),
        7 => Some("module_image_shutdown"),
        8 => Some("native_memory_shutdown"),
        9 => Some("native_memory_and_module_image_shutdown"),
        10 => Some("file_shutdown"),
        11 => Some("file_and_module_image_shutdown"),
        12 => Some("file_and_native_memory_shutdown"),
        13 => Some("file_memory_and_module_image_shutdown"),
        16 => Some("network_shutdown"),
        23 => Some("network_and_module_image_shutdown"),
        24 => Some("network_and_native_memory_shutdown"),
        25 => Some("network_memory_and_module_image_shutdown"),
        26 => Some("network_and_file_shutdown"),
        27 => Some("network_file_and_module_image_shutdown"),
        28 => Some("network_file_and_native_memory_shutdown"),
        29 => Some("network_file_memory_and_module_image_shutdown"),
        _ => anyhow::bail!("Invalid cleanup status"),
    };
    // The network close follows the existing resource cleanup. Its failure
    // bit cannot mask worker, file, memory or module shutdown failures.
    let owners = cleanup & !16;
    let started = match stage {
        1..=5 | 16 | FIRST_CHECK..=LAST_CHECK => 3,
        15 => 1,
        _ => 0,
    };
    ensure!(
        lifecycle & 3 == started
            && match owners {
                0 | 7 => matches!(lifecycle, 0 | 9 | 15),
                8 | 9 => !matches!(stage, 0 | 17) && matches!(lifecycle, 0 | 9 | 15),
                10..=13 =>
                    matches!(stage, 1..=16 | FIRST_CHECK..=LAST_CHECK)
                        && matches!(lifecycle, 0 | 9 | 15),
                1 => matches!(lifecycle, 1 | 3),
                2 => lifecycle == 3,
                3 => matches!(lifecycle, 1 | 7),
                4 => matches!(lifecycle, 0 | 1 | 3 | 7 | 9 | 15),
                5 => matches!(lifecycle, 1 | 3),
                6 => lifecycle == 3,
                _ => false,
            },
        "Inconsistent thread lifecycle"
    );
    ensure!(
        (rc == 86) == (site != 0)
            && (phase2 == 0 || stage == 2)
            && (!matches!(stage, 16..=18) || rc == 88)
            && match rc {
                86 => stage != 0,
                87 => stage != 0 && (kind != 0 || pending != 0),
                88 => stage == 0 || stage == 4 || stage >= 6,
                89 => stage == 5 && kind == 0 && pending == 0 && cleanup == 0,
                90 => stage == 2 && phase2 != 0 && kind == 0 && pending == 0,
                91 =>
                    matches!(stage, FIRST_CHECK..=LAST_CHECK)
                        && kind == 0
                        && pending == 0
                        && cleanup == 0,
                _ => false,
            },
        "Inconsistent startup diagnostic"
    );
    let missing = if site == 0 {
        None
    } else {
        Some(
            missing
                .get(site as usize - 1)
                .context("Invalid diagnostic symbol index")?
                .clone(),
        )
    };
    let mut frames = vec![];
    let mut end = false;
    for _ in 0..128 {
        let [method, pc, class, used]: [u32; 4] = std::array::from_fn(|_| d.next().unwrap());
        if used == 0 {
            ensure!(method == 0 && pc == 0 && class == 0, "Nonzero empty frame");
            end = true;
        } else {
            ensure!(used == 1 && !end, "Invalid startup stack");
            frames.push(Frame { method, pc, class });
        }
    }
    ensure!(
        rc != 91 || frames.is_empty(),
        "Unexpected frames after class initialization"
    );
    let workers = decode_workers(std::array::from_fn(|_| d.next().unwrap()), stage, owners)?;
    let [known, id]: [u32; 2] = std::array::from_fn(|_| d.next().unwrap());
    let exception_type = match (known, id) {
        (0, 0) => None,
        (1, id) if kind == 16 && pending == 1 => Some(id),
        _ => bail!("Inconsistent startup exception type"),
    };
    Ok(Stop {
        stdout_bytes: 0,
        stderr_bytes: 0,
        exception_type,
        stage: stage_name,
        exit,
        missing,
        kind,
        pc,
        method,
        pending: pending != 0,
        phase2: phase2 as i32,
        primordial_attached: lifecycle & 1 != 0,
        dispatcher_opened: lifecycle & 2 != 0,
        dispatcher_joined: lifecycle & 4 != 0,
        registry_destroyed: lifecycle & 8 != 0,
        cleanup_error,
        workers,
        frames,
    })
}

fn run(dir: &Path, exe: &Path, missing: &[String], selector: &str) -> Result<(Stop, Vec<u8>)> {
    // The game's standard streams must be real, distinct Windows handles.
    // Keep their contents private to the diagnostic and publish lengths only.
    let stdout = tempfile::tempfile_in(dir)?;
    let stderr = tempfile::tempfile_in(dir)?;
    let report = dir.join(REPORT_NAME);
    ensure!(
        !report.try_exists()?,
        "Startup report path already occupied"
    );
    let mut cmd = Command::new(exe);
    hidden(&mut cmd);
    let mut child = cmd
        .current_dir(dir)
        .env("BOOM_DIAGNOSTIC_ENTRY", selector)
        .env("TEMP", dir)
        .env("TMP", dir)
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .spawn()?;
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if start.elapsed() > Duration::from_secs(45) {
            child.kill()?;
            child.wait()?;
            bail!("Assembly startup diagnostic timed out");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let rc = status.code().context("Interrupted assembly client")?;
    ensure!(rc != 95, "Cannot write the private assembly startup report");
    jdk::plain_chain(&report)?;
    let mut bytes = vec![];
    fs::File::open(&report)
        .with_context(|| format!("Missing assembly startup report for exit {rc}"))?
        .take(
            (REPORT_BYTES + super::client_hidden::TRAILER + super::client_hidden::MAX_CLASS + 1)
                as u64,
        )
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() >= REPORT_BYTES, "Truncated startup report");
    let payload = bytes.split_off(REPORT_BYTES);
    let mut stop = decode(&bytes, rc, missing)?;
    stop.stdout_bytes = stdout.metadata()?.len();
    stop.stderr_bytes = stderr.metadata()?.len();
    Ok((stop, payload))
}

fn can_capture(stop: &Stop, plan: &super::client_hidden::Plan, trailer: &[u8]) -> bool {
    let payload = trailer
        .get(super::client_hidden::TRAILER..)
        .unwrap_or_default();
    let proxy = super::client_proxy::tagged(payload);
    let native = if proxy {
        plan.proxies.native.1
    } else {
        plan.native.1
    };
    let route: &[(usize, usize)] = if proxy {
        &plan.proxies.chain
    } else if super::client_species::tagged(payload) {
        &plan.species.chain
    } else if super::client_service_lambda::tagged(payload) {
        &plan.service_chain
    } else if super::client_injected::tagged(payload) {
        &plan.bind_chain
    } else {
        &plan.chain
    };
    stop.exit == 86
        && native != 0
        && stop.missing == Some(format!("boom_m{native}"))
        && stop.cleanup_error.is_none()
        && stop.frames.len() >= route.len()
        && route
            .iter()
            .zip(&stop.frames)
            .all(|(&(owner, method), f)| (f.class as usize, f.method as usize) == (owner, method))
}

fn validate_route(selector: &str, stop: &Stop) -> Result<()> {
    ensure!(
        if selector == "M" {
            stop.exit != 91 && !CHECKS.iter().any(|c| c.name == stop.stage)
        } else {
            CHECKS
                .iter()
                .any(|c| c.selector == selector && c.name == stop.stage)
        },
        "Inconsistent client diagnostic entry"
    );
    Ok(())
}

// Different runs of the same timer initializer can generate several distinct
// argument conversion forms. Bound both total work and consecutive runs
// without a new definition, even when another native is reached first.
// Main is never replayed and every child uses the same linked slot map.
const TIMER_REPLAYS: usize = 9;
const TIMER_REPEATS: usize = 3;

fn initializer_checks(
    targets: Initializers,
    rebuild: bool,
    pending: &mut client_hidden::Pending,
    plan: &client_hidden::Plan,
    sources: &client_hidden::Sources,
    mut child: impl FnMut(&str) -> Result<(Stop, Vec<u8>)>,
) -> Result<(Vec<Value>, Vec<Value>)> {
    let mut check = |selector: &str,
                     target: Initializer,
                     pending: &mut client_hidden::Pending|
     -> Result<_> {
        let (result, bytes) = child(selector)?;
        validate_route(selector, &result)?;
        let observation =
            pending.observe(&bytes, plan, sources, can_capture(&result, plan, &bytes))?;
        let (matched, initialized) = observation.masks();
        eprintln!(
            "BoomAOT: {}.<clinit> exit {}, matched {matched}, initialized {initialized}, requested {} bytes, queued {}",
            result.stage,
            result.exit,
            observation.requested.as_ref().map_or(0, |f| f.size),
            observation.queued
        );
        let record = json!({"target":target,"isolated":true,"main_invoked":false,
            "completed":result.exit==91,"hidden_forms":observation,"stop":result});
        // A run may use existing forms and reach a different missing native
        // before another run needs a new conversion. Never replay a failed
        // definition, a failed shutdown, or a completed initializer this way.
        let alternate = result.exit == 86
            && result.cleanup_error.is_none()
            && observation.requested.is_none()
            && result
                .missing
                .as_deref()
                .and_then(method_id)
                .is_some_and(|id| id != plan.native.1 && id != plan.proxies.native.1)
            && observation.initialized_form(plan);
        Ok((record, observation, alternate, result.exit == 91))
    };
    let mut primary = Vec::with_capacity(targets.len());
    let mut replays = Vec::new();
    for (spec, target) in CHECKS.iter().zip(targets) {
        let selector = spec.selector;
        let (record, first, alternate, complete) = check(selector, target, pending)?;
        primary.push(record);
        if selector != "T" || complete {
            continue;
        }
        // The later owners share generated forms with one another. Probe
        // them only after a clean primary timer run in this image.
        if !rebuild || !(first.queued || alternate) {
            break;
        }
        let forms =
            first.proxy.is_none() && first.lookup_class.is_none() && first.species.is_none();
        let mut accepted: Vec<_> = first.requested.into_iter().collect();
        let mut repeats = 0;
        for _ in 0..TIMER_REPLAYS {
            if !pending.has_capacity(plan) {
                break;
            }
            let (record, next, alternate, _) = check(selector, target, pending)?;
            replays.push(record);
            if next.queued {
                // Only plain method-handle forms are independent of proxy
                // names and lookup hosts. Keep a route change as the last sample.
                if !forms
                    || next.proxy.is_some()
                    || next.lookup_class.is_some()
                    || next.species.is_some()
                {
                    break;
                }
                accepted.push(next.requested.context("Missing queued definition")?);
                repeats = 0;
            } else if (forms && alternate)
                || next
                    .requested
                    .as_ref()
                    .is_some_and(|r| accepted.contains(r))
            {
                repeats += 1;
                if repeats == TIMER_REPEATS {
                    break;
                }
            } else {
                break;
            }
        }
        break;
    }
    Ok((primary, replays))
}

pub(crate) fn launch(
    root: &Path,
    inputs: &LaunchInputs,
    input: &InputLock,
    memory_mib: u32,
    rebuild_checks: bool,
) -> Result<Option<String>> {
    let root = files::absolute(root)?;
    let runtime = Runtime::load(&root)?;
    let missing = unresolved(&inputs.imports, &runtime.exports)?;
    let folder = root.join(".boom/startup");
    fs::create_dir_all(&folder)?;
    jdk::plain_chain(&folder)?;
    // The diagnostic PE is large. Keep only its evidence across launches.
    // Isolate the working directory and --gameDir from all player saves.
    let work = tempfile::Builder::new()
        .prefix("client-")
        .tempdir_in(&folder)?;
    let args = arguments(input, &work.path().join("game"))?;
    let heap_mib = memory_mib.min(1024);
    let body = source(inputs, &missing, &args, heap_mib)?;
    let (exe, linker) = link(work.path(), inputs, &runtime, &body, &missing)?;
    let size = fs::metadata(&exe)?.len();
    // Verify the exact file again after a potentially long compile/link.
    let module = super::client_jimage::modules(&input.java)?;
    ensure!(
        files::digest(&module.path)? == module.digest,
        "JDK module image changed"
    );
    let (stop, trailer) = run(work.path(), &exe, &missing, "M")?;
    validate_route("M", &stop)?;
    let (plan, sources) = inputs.forms.as_ref().context("Missing client form plan")?;
    let mut pending = super::client_hidden::Pending::default();
    let forms = pending.observe(&trailer, plan, sources, can_capture(&stop, plan, &trailer))?;
    let method = stop
        .missing
        .as_deref()
        .and_then(method_id)
        .and_then(|id| inputs.withheld.get(&id));
    let exception = stop
        .exception_type
        .map(|id| {
            inputs
                .classes
                .get(&(id as usize))
                .context("Unknown startup exception class")
        })
        .transpose()?;
    let (checks, replays) = if let Some(targets) = inputs.initializers
        && stop.stage == "Main.main"
        && stop.exit == 87
        && stop.cleanup_error.is_none()
        && exception.is_some_and(|n| n == "joptsimple/MissingRequiredOptionsException")
    {
        // Every initial check and replay gets a private working directory,
        // a fresh heap and its own process, all from this verified PE.
        initializer_checks(
            targets,
            rebuild_checks,
            &mut pending,
            plan,
            sources,
            |selector| {
                let dir = tempfile::Builder::new()
                    .prefix("initializer-")
                    .tempdir_in(work.path())?;
                let result = run(dir.path(), &exe, &missing, selector)?;
                dir.close()?;
                Ok(result)
            },
        )?
    } else {
        (Vec::new(), Vec::new())
    };
    work.close()?;
    let added = pending.publish(sources)?;
    let detail = match stop.exit {
        86 => format!(
            "缺少实现 {}",
            method
                .map(String::as_str)
                .unwrap_or_else(|| stop.missing.as_deref().unwrap())
        ),
        87 if exception.is_some() => format!(
            "方法 {} 在字节码偏移 {} 抛出 {}",
            stop.method,
            stop.pc,
            exception.unwrap()
        ),
        87 => format!(
            "方法 {} 的字节码偏移 {} 出现运行时错误 {}，待处理异常 {}",
            stop.method, stop.pc, stop.kind, stop.pending
        ),
        88 => format!("无法完成初始化步骤 {}", stop.stage),
        89 => "入口方法已经返回，尚未验证游戏画面".to_string(),
        90 => format!("第二阶段返回 {}", stop.phase2),
        _ => unreachable!(),
    };
    let retry = forms.queued || (added > 0 && rebuild_checks);
    let report = json!({
        "schema":1,"scope":"assembly_client_startup_diagnostic","key":inputs.key,
        "compiled_hidden_forms":plan.forms,"compiled_proxies":plan.proxies.entries,"compiled_species":plan.species.entries,"retry_requested":retry,
        "full_game_ready":false,"application_linked":false,"diagnostic_executed":true,
        "main_invoked":stop.stage=="Main.main","heap_mib":heap_mib,"objects":inputs.objects.len(),
        "image_bytes":size,"linker":linker,"runtime":runtime.dll_digest,"import_library":runtime.lib_digest,
        "entry_sha256":files::digest_bytes(body.as_bytes()).sha256,
        "initializer_checks":checks,"initializer_replays":replays,"hidden_forms_added":added,
        "hidden_forms":forms,"early_classes":inputs.early,"unresolved":missing,"missing_method":method,"exception_class":exception,"stop":stop
    });
    files::write_atomic(
        &folder.join(format!("client-{}.json", inputs.key)),
        &serde_json::to_vec_pretty(&report)?,
    )?;
    if retry {
        // The isolated diagnostic has exited. Only the launcher compiler can
        // extend the image, with a fresh key and a new set of nominal IDs.
        eprintln!("BoomAOT: preparing {added} requested JDK class definition(s)");
        return Ok(None);
    }
    let extra = if checks.is_empty() {
        String::new()
    } else {
        format!(
            "另有 {} 次隔离类初始化诊断，新增 {added} 份待编译的 JDK 动态类。",
            checks.len() + replays.len()
        )
    };
    Ok(Some(format!(
        "加载汇编运行时后仍缺 {} 个符号。无账号诊断在 {} 停止，{}。{extra}",
        missing.len(),
        stop.stage,
        detail
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_linker_uses_only_the_pinned_tool_and_preserves_sdk_paths() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let ms = tmp.path().join("link.exe");
        let lld = tmp.path().join("rust-lld.exe");
        fs::write(&ms, "msvc")?;
        let msvc = || {
            let mut cmd = Command::new(&ms);
            cmd.env("LIB", "sdk libraries");
            cmd
        };
        let sha = files::digest_bytes(b"lld").sha256;
        let pinned = Some((lld.as_path(), sha.as_str()));
        for tool in [None, pinned] {
            let (cmd, info) = client_linker(msvc(), tool)?;
            assert_eq!(cmd.get_program(), ms.as_os_str());
            assert_eq!(info.tool, "link.exe");
            assert_eq!(info.digest, files::digest(&ms)?);
        }
        fs::write(&lld, "lld")?;
        let (cmd, info) = client_linker(msvc(), pinned)?;
        assert_eq!(cmd.get_program(), lld.as_os_str());
        assert_eq!(info.tool, "rust-lld.exe");
        assert_eq!(info.digest.sha256, sha);
        assert!(cmd.get_args().eq(["-flavor", "link", "/threads:2"]));
        assert!(
            cmd.get_envs()
                .any(|(k, v)| k == "LIB" && v == Some("sdk libraries".as_ref()))
        );
        assert!(client_linker(msvc(), Some((&ms, &sha))).is_err());
        fs::write(&lld, "different")?;
        assert!(client_linker(msvc(), pinned).is_err());
        Ok(())
    }

    #[test]
    fn only_known_java_sites_can_be_terminal() -> Result<()> {
        let exports = BTreeSet::from(["boom_heap_create".to_owned()]);
        let imports = [
            "boom_heap_create",
            "__imp_boom_heap_create",
            "WaitOnAddress",
            "GetModuleHandleExW",
            "GetProcAddress",
            "__imp_CreateFileW",
            "CreateFileW",
            "CreateDirectoryW",
            "DeleteFileW",
            "RemoveDirectoryW",
            "SetFileAttributesW",
            "GetFileTime",
            "GetCurrentProcess",
            "GetProcessTimes",
            "GlobalMemoryStatusEx",
            "K32GetProcessMemoryInfo",
            "GetActiveProcessorCount",
            "GetActiveProcessorGroupCount",
            "GetSystemTimes",
            "GetSystemInfo",
            "GetEnvironmentStringsW",
            "FreeEnvironmentStringsW",
            "GetEnvironmentStringsA",
            "FreeEnvironmentStringsA",
            "ReadFile",
            "SetFilePointerEx",
            "WriteFile",
            "GetFileType",
            "SetEndOfFile",
            "TryAcquireSRWLockExclusive",
            "GetCurrentThreadId",
            "BCryptGenRandom",
            "BCryptHash",
            "GetTempPathW",
            "GetIfTable2",
            "GetIfEntry2",
            "boom_m55_body",
            "boom_batch_call_1_5_182",
            "boom_batch_missing_class_4_2_187",
        ]
        .map(str::to_owned)
        .into();
        assert_eq!(unresolved(&imports, &exports)?.len(), 3);
        for bad in [
            "boom_m1_native",
            "boom_m-2",
            "boom_m2\n ret",
            "boom_batch_call_2_3_256",
            "boom_batch_call_1_2_3_4",
            "boom_batch_call_1_2",
            "__imp_other",
            "__imp_CreateFileA",
            "BCryptGenRandomA",
            "BCryptHashData",
            "GetTempPathA",
            "BCryptOpenAlgorithmProvider",
            "GetIfTable",
            "GetIfEntry",
            "CreateFileA",
            "CreateDirectoryA",
            "CreateDirectoryExW",
            "OpenProcess",
            "DeleteFileA",
            "RemoveDirectoryA",
            "SetFileAttributesA",
            "MoveFileExW",
            "SetEnvironmentVariableW",
            "boom_heap_alloc",
            "boom_m00",
        ] {
            assert!(
                unresolved(&BTreeSet::from([bad.to_string()]), &exports).is_err(),
                "{bad}"
            );
        }
        Ok(())
    }

    fn entry_fixture() -> LaunchInputs {
        LaunchInputs {
            key: String::new(),
            objects: Default::default(),
            imports: Default::default(),
            withheld: Default::default(),
            main: 88,
            phases: [11, 12, 13],
            early: [101, 102, 103, 104, 105, 106, 107, 108],
            string_array: 9,
            forms: None,
            initializers: None,
            classes: Default::default(),
        }
    }

    #[cfg(windows)]
    #[test]
    fn assembled_entry_exports_only_the_process_and_terminal_stops() -> Result<()> {
        let inputs = entry_fixture();
        let missing = [
            "boom_m19",
            "boom_m20",
            "boom_batch_call_1_5_182",
            "boom_batch_missing_class_2_9_187",
        ]
        .map(str::to_owned);
        let body = source(
            &inputs,
            &missing,
            &["--gameDir".into(), "中文 目录".into()],
            512,
        )?;
        let dir = tempfile::tempdir()?;
        assemble_entry(dir.path(), &inputs, &body, &missing)?;
        let mut live = inputs;
        let mut plan = super::super::client_hidden::Plan::default();
        plan.native = (17, 19);
        plan.proxies.native = (17, 20);
        live.forms = Some((plan, Default::default()));
        let body = source(
            &live,
            &missing,
            &["--gameDir".into(), "中文 目录".into()],
            512,
        )?;
        assert!(body.contains("boom_m19 PROC\n jmp hf_define"));
        assert!(body.contains("boom_m20 PROC\n jmp pf_define"));
        assert!(body.contains("add r8d,2240"));
        assert!(body.contains("hf_report DWORD 0324D4648h,0\n DWORD 16 DUP(0)"));
        let dir = tempfile::tempdir()?;
        assemble_entry(dir.path(), &live, &body, &missing)?;
        let (plan, sources) = live.forms.as_mut().unwrap();
        plan.base = 230;
        sources.bytes = vec![
            super::super::client_hidden::tests::fixture(),
            super::super::client_injected::tests::fixture(21),
            super::super::client_service_lambda::tests::fixture(22),
        ];
        plan.invokers.insert(
            1,
            super::super::client_injected::Host {
                id: 21,
                name: "app/Test".into(),
            },
        );
        plan.invokers.insert(
            2,
            super::super::client_injected::Host {
                id: 22,
                name: "test/Caller".into(),
            },
        );
        let proxy = super::super::client_proxy::tests::fixture();
        plan.proxies
            .entries
            .insert(3, super::super::client_proxy::Entry::parse(&proxy)?.0);
        sources.bytes.push(proxy);
        plan.forms = sources.fingerprints();
        let body = source(
            &live,
            &missing,
            &["--gameDir".into(), "中文 目录".into()],
            512,
        )?;
        assert!(body.contains("call pf_status") && body.contains("pf_bytes3 LABEL BYTE"));
        assert!(body.contains("call boom_field_map0"));
        let dir = tempfile::tempdir()?;
        assemble_entry(dir.path(), &live, &body, &missing)?;
        let (plan, sources) = live.forms.as_mut().unwrap();
        sources.bytes.resize(
            super::super::client_hidden::LIMIT,
            super::super::client_hidden::tests::fixture(),
        );
        plan.forms = sources.fingerprints();
        let body = source(
            &live,
            &missing,
            &["--gameDir".into(), "中文 目录".into()],
            512,
        )?;
        assert!(body.contains("DWORD 0,0") && body.contains(",485,2147483648,0,56"));
        let dir = tempfile::tempdir()?;
        assemble_entry(dir.path(), &live, &body, &missing)?;
        Ok(())
    }

    #[test]
    fn initializer_reports_are_never_main_returns() -> Result<()> {
        let mut wire = [0u8; REPORT_BYTES];
        for (i, w) in [
            (0, 0x4D4F4F42u32),
            (1, 5),
            (2, 19),
            (3, 91),
            (10, 15),
            (524, 2),
        ] {
            wire[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        let log = decode(&wire, 91, &[])?;
        validate_route("L", &log)?;
        assert!(validate_route("S", &log).is_err() && validate_route("M", &log).is_err());
        wire[8] = 20;
        validate_route("S", &decode(&wire, 91, &[])?)?;
        wire[8] = 21;
        let timer = decode(&wire, 91, &[])?;
        validate_route("T", &timer)?;
        assert!(validate_route("M", &timer).is_err() && validate_route("L", &timer).is_err());
        for (stage, selector, owner) in [(22, "G", "gvq"), (23, "A", "ab")] {
            wire[8] = stage;
            let extra = decode(&wire, 91, &[])?;
            assert_eq!(extra.stage, owner);
            validate_route(selector, &extra)?;
            for wrong in ["M", "T", "S", "L", "G", "A", "X"] {
                if wrong != selector {
                    assert!(validate_route(wrong, &extra).is_err());
                }
            }
            wire[12] = 89;
            assert!(decode(&wire, 89, &[]).is_err());
            wire[12] = 91;
        }
        wire[8] = (LAST_CHECK + 1) as u8;
        assert!(decode(&wire, 91, &[]).is_err());
        wire[8] = 5;
        assert!(decode(&wire, 91, &[]).is_err());
        wire[12] = 89;
        let main = decode(&wire, 89, &[])?;
        validate_route("M", &main)?;
        assert!(validate_route("L", &main).is_err());
        wire[8] = 19;
        assert!(decode(&wire, 89, &[]).is_err());
        wire[12] = 91;
        for index in [20, 32, 44, 60, 524 * 4] {
            let mut bad = wire;
            bad[index] = 1;
            assert!(decode(&bad, 91, &[]).is_err());
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn isolated_initializers_link_only_the_verified_class_records() -> Result<()> {
        use super::super::client_entry::Initializer;
        let mut inputs = entry_fixture();
        inputs.initializers = Some(std::array::from_fn(|i| Initializer {
            class: 120 + i,
            method: 14 + i,
        }));
        let body = source(&inputs, &[], &["1.21.1".into()], 512)?;
        let dir = tempfile::tempdir()?;
        assemble_entry(dir.path(), &inputs, &body, &[])?;
        inputs.initializers.as_mut().unwrap()[4].method = 14;
        assert!(source(&inputs, &[], &["1.21.1".into()], 512).is_err());
        inputs.initializers.as_mut().unwrap()[4].method = 18;
        inputs.initializers.as_mut().unwrap()[1].class = 120;
        assert!(source(&inputs, &[], &["1.21.1".into()], 512).is_err());
        Ok(())
    }

    #[test]
    fn startup_orders_java_phases_before_main_and_encodes_only_utf16() -> Result<()> {
        let inputs = entry_fixture();
        let body = source(
            &inputs,
            &["boom_m19".to_owned()],
            &["中😃\nEND".into()],
            1024,
        )?;
        let mut rest = body.as_str();
        for token in [
            "call CreateFileW",
            "mov report_file,rax",
            "call boom_heap_create",
            "call boom_java_string_literals_bind_heap",
            "call boom_client_jimage_open",
            "call boom_client_memory_open",
            "lea rax,boom_client_init_pool",
            "mov QWORD PTR [ctx+24],rax",
            "lea rcx,boom_class101",
            "lea rcx,boom_class108",
            "call boom_class_ensure32",
            "call boom_vm_thread_bootstrap",
            "call boom_provider_signal_open",
            "call boom_client_workers_open",
            "call boom_m11",
            "call boom_m12",
            "call boom_m13",
            "call boom_typed_multi_new",
            "call boom_java_property_copy",
            "call boom_m88",
            "call boom_trace_head",
            "call boom_trace_leave",
            "call boom_client_workers_close",
            "call boom_provider_signal_close",
            "call boom_threads_detach",
            "call boom_provider_thread_bind",
            "call boom_threads_destroy",
            "call boom_windows_directory_drain",
            "call boom_random_access_file_io_drain",
            "call boom_client_memory_close",
            "lea rcx,frames\n call boom_client_jimage_close",
            "lea rcx,boom_inet_resolver_native_resources\n call boom_inet_resolver_drain_resources",
            "lea rcx,boom_builtin_net_pool\n call boom_builtin_net_platform_close",
            "mov rcx,report_file",
            "call WriteFile",
            "call CloseHandle",
            "boom_m19 PROC\n mov r10d,1\n jmp boom_unresolved",
        ] {
            rest = rest.split_once(token).context("Startup order")?.1;
        }
        assert!(
            body.is_ascii()
                && body.contains("20013,55357,56835,10,69,78,68")
                && !body.contains('@')
        );
        assert!(!body.contains(" ret\n"));
        Ok(())
    }

    #[test]
    fn module_open_errors_precede_java_and_report_cleanup_separately() -> Result<()> {
        let mut data = [0u8; REPORT_BYTES];
        for (dst, value) in data.chunks_exact_mut(4).zip([0x4D4F4F42u32, 5, 17, 88]) {
            dst.copy_from_slice(&value.to_le_bytes());
        }
        let stop = decode(&data, 88, &[])?;
        assert_eq!(stop.stage, "module_image");
        assert!(!stop.primordial_attached && stop.cleanup_error.is_none());
        data[44] = 7;
        assert_eq!(
            decode(&data, 88, &[])?.cleanup_error,
            Some("module_image_shutdown")
        );
        data[40] = 15;
        assert!(decode(&data, 88, &[]).is_err());
        data[40] = 0;
        data[12] = 89;
        assert!(decode(&data, 89, &[]).is_err());
        Ok(())
    }

    #[test]
    fn network_cleanup_retains_previous_owner_failures() -> Result<()> {
        let mut data = [0u8; REPORT_BYTES];
        for (dst, value) in data.chunks_exact_mut(4).zip([0x4D4F4F42u32, 5, 6, 88]) {
            dst.copy_from_slice(&value.to_le_bytes());
        }
        for code in [16, 23, 24, 25, 26, 27, 28, 29] {
            data[44] = code;
            assert!(
                decode(&data, 88, &[])?
                    .cleanup_error
                    .unwrap()
                    .starts_with("network")
            );
        }
        for invalid in [17, 18, 19, 20, 21, 22, 30, 31] {
            data[44] = invalid;
            assert!(decode(&data, 88, &[]).is_err());
        }
        let clean = [2, 2, 2, 0, 2, 2, 2, 1, 1, 0, 2, 2, 0, 0, 0, 0];
        for code in 10..=13 {
            assert_eq!(decode_workers(clean, 21, code)?.state, "closed");
        }
        Ok(())
    }

    #[test]
    fn file_shutdown_preserves_other_cleanup_failures() -> Result<()> {
        let mut data = [0u8; REPORT_BYTES];
        for (dst, value) in data.chunks_exact_mut(4).zip([0x4D4F4F42u32, 5, 6, 88]) {
            dst.copy_from_slice(&value.to_le_bytes());
        }
        for (code, name) in [
            (10, "file_shutdown"),
            (11, "file_and_module_image_shutdown"),
            (12, "file_and_native_memory_shutdown"),
            (13, "file_memory_and_module_image_shutdown"),
        ] {
            data[44] = code;
            data[8] = 6;
            assert_eq!(decode(&data, 88, &[])?.cleanup_error, Some(name));
            data[8] = 18;
            assert!(decode(&data, 88, &[]).is_err());
        }
        Ok(())
    }
    #[test]
    fn writable_memory_initialization_and_close_report_each_owner() -> Result<()> {
        let mut data = [0u8; REPORT_BYTES];
        for (dst, value) in data.chunks_exact_mut(4).zip([0x4D4F4F42u32, 5, 18, 88]) {
            dst.copy_from_slice(&value.to_le_bytes());
        }
        let initial = decode(&data, 88, &[])?;
        assert_eq!(initial.stage, "native_memory");
        assert!(!initial.primordial_attached && initial.cleanup_error.is_none());
        for (code, name) in [
            (8, "native_memory_shutdown"),
            (9, "native_memory_and_module_image_shutdown"),
        ] {
            data[44] = code;
            assert_eq!(decode(&data, 88, &[])?.cleanup_error, Some(name));
            data[8] = 17;
            assert!(decode(&data, 88, &[]).is_err());
            data[8] = 18;
        }
        data[44] = 0;
        data[12] = 87;
        data[20] = 16;
        assert!(decode(&data, 87, &[]).is_err());
        Ok(())
    }

    #[test]
    fn shutdown_checks_thread_exits_and_stop_tokens() -> Result<()> {
        let clean = [2, 2, 2, 0, 2, 2, 2, 1, 1, 0, 2, 2, 0, 0, 0, 0];
        assert_eq!(decode_workers(clean, 2, 0)?.joined, 2);
        for i in [1, 2, 4, 5, 6, 10, 11, 12, 13, 14, 15] {
            let mut bad = clean;
            bad[i] += 1;
            assert!(decode_workers(bad, 2, 0).is_err());
        }
        let mut failed = clean;
        failed[0] = 3;
        failed[15] = 258;
        assert!(decode_workers(failed, 1, 0).is_err());
        assert_eq!(decode_workers(failed, 1, 6)?.error, 258);
        Ok(())
    }

    // H and P are valid, distinct generator routes. A dash is a completed
    // initializer. X carries bytes from a mismatched Java stack.
    fn replay_case(
        rebuild: bool,
        requests: &[u8],
    ) -> Result<(Vec<Value>, Vec<Value>, Vec<FileDigest>)> {
        let dir = tempfile::tempdir()?;
        let identity = "b".repeat(64);
        let mut sources = client_hidden::Sources::read(dir.path(), &identity)?;
        let mut plan = client_hidden::Plan::default();
        if requests.contains(&b'Z') {
            // Reserve one valid form before launching any child.
            let body = client_hidden::tests::fixture();
            let mut packet = client_hidden::MAGIC.to_vec();
            packet.extend((body.len() as u32).to_le_bytes());
            packet.resize(client_hidden::TRAILER, 0);
            packet.extend(body);
            let mut seed = client_hidden::Pending::default();
            assert!(seed.observe(&packet, &plan, &sources, true)?.queued);
            assert_eq!(seed.publish(&sources)?, 1);
            sources = client_hidden::Sources::read(dir.path(), &identity)?;
            plan.forms = sources.fingerprints();
        }
        plan.native = (8, 17);
        plan.chain = [(1, 2), (3, 4), (5, 6), (5, 7)];
        plan.proxies.native = (8, 18);
        plan.proxies.chain = [(1, 3), (7, 5)];
        let mut pending = client_hidden::Pending::default();
        let mut routes = String::new();
        let mut script = requests.iter();
        let targets = [Initializer {
            class: 10,
            method: 20,
        }; CHECKS.len()];
        let (checks, replays) = initializer_checks(
            targets,
            rebuild,
            &mut pending,
            &plan,
            &sources,
            |selector| {
                routes.push_str(selector);
                let stage = match selector {
                    "L" => 19,
                    "S" => 20,
                    "T" => 21,
                    "G" => 22,
                    "A" => 23,
                    _ => unreachable!(),
                };
                let request = if stage > 21 {
                    script.next().copied().unwrap_or(b'-')
                } else if stage == 21 {
                    *script.next().expect("unexpected timer replay")
                } else {
                    b'-'
                };
                let mut data = [0u8; REPORT_BYTES];
                let (exit, site, body) = match request {
                    b'H' | b'X' => (86, 1, client_hidden::tests::fixture()),
                    b'1'..=b'9' => {
                        // Different valid max_stack declarations on the same invoke body.
                        let mut body = client_hidden::tests::fixture();
                        let at = body.windows(2).position(|s| s == [0x2a, 0xb0]).unwrap();
                        assert_eq!(body[at - 7], 1);
                        body[at - 7] += request - b'0';
                        (86, 1, body)
                    }
                    b'P' => (86, 2, super::super::client_proxy::tests::fixture()),
                    b'Z' | b'N' => (86, 3, vec![]),
                    b'D' => (86, 1, vec![]),
                    b'-' => (91, 0, vec![]),
                    _ => unreachable!(),
                };
                for (i, n) in [
                    (0, 0x4D4F4F42u32),
                    (1, 5),
                    (2, stage),
                    (3, exit),
                    (4, site),
                    (10, 15),
                    (524, 2),
                ] {
                    data[i * 4..i * 4 + 4].copy_from_slice(&n.to_le_bytes());
                }
                let mut stop = decode(
                    &data,
                    exit as i32,
                    &["boom_m17".into(), "boom_m18".into(), "boom_m19".into()],
                )?;
                let chain: &[(usize, usize)] = match request {
                    b'H' | b'1'..=b'9' => &plan.chain,
                    b'P' | b'X' => &plan.proxies.chain,
                    _ => &[],
                };
                stop.frames = chain
                    .iter()
                    .map(|&(class, method)| Frame {
                        class: class as u32,
                        method: method as u32,
                        pc: 0,
                    })
                    .collect();
                let mut bytes = client_hidden::MAGIC.to_vec();
                bytes.extend((body.len() as u32).to_le_bytes());
                bytes.resize(client_hidden::TRAILER, 0);
                if request == b'Z' || (request == b'D' && !plan.forms.is_empty()) {
                    bytes[8] = 1;
                    bytes[12] = 1;
                }
                bytes.extend(body);
                Ok((stop, bytes))
            },
        )?;
        if requests.first() == Some(&b'-') {
            assert_eq!(routes, "LSTGA");
            assert_eq!(checks.len(), 5);
        } else {
            assert_eq!(routes, format!("LS{}", "T".repeat(requests.len())));
            assert_eq!(checks.len(), 3);
        }
        assert!(script.next().is_none());
        let added = pending.publish(&sources)?;
        let mut next = client_hidden::Sources::read(dir.path(), &identity)?.fingerprints();
        let next = next.split_off(plan.forms.len());
        assert_eq!(added, next.len());
        Ok((checks, replays, next))
    }

    #[test]
    fn later_initializers_share_only_validated_definitions_after_timer_success() -> Result<()> {
        let (samples, extra, forms) = replay_case(true, b"-HH")?;
        assert!(extra.is_empty());
        assert_eq!(forms.len(), 1);
        for (i, name) in [(3, "gvq"), (4, "ab")] {
            assert_eq!(samples[i]["stop"]["stage"], name);
            assert_eq!(samples[i]["isolated"], true);
            assert_eq!(samples[i]["main_invoked"], false);
            assert_eq!(samples[i]["hidden_forms"]["requested"], json!(forms[0]));
            assert_eq!(samples[i]["hidden_forms"]["queued"], i == 3);
        }
        let (_, extra, distinct) = replay_case(false, b"-12")?;
        assert!(extra.is_empty());
        assert_eq!(distinct.len(), 2);
        assert_ne!(distinct[0], distinct[1]);
        assert!(replay_case(true, b"-HX").is_err());
        Ok(())
    }

    #[test]
    fn timer_observes_alternate_forms_after_an_unrelated_native_stop() -> Result<()> {
        let (initial, extra, next) = replay_case(true, b"ZZ1Z12ZZZ")?;
        assert_eq!(initial[2]["stop"]["missing"], "boom_m19");
        assert_eq!(initial[2]["hidden_forms"]["queued"], false);
        assert_eq!((extra.len(), next.len()), (8, 2));
        assert_eq!(extra[1]["hidden_forms"]["requested"], json!(next[0]));
        assert_eq!(extra[3]["hidden_forms"]["queued"], false);
        assert_eq!(extra[4]["hidden_forms"]["requested"], json!(next[1]));
        assert_ne!(next[0], next[1]);
        let (_, extra, next) = replay_case(true, b"ZZZZ")?;
        assert_eq!((extra.len(), next.len()), (TIMER_REPEATS, 0));
        Ok(())
    }

    #[test]
    fn timer_still_stops_at_failed_definitions_and_inactive_paths() -> Result<()> {
        assert!(replay_case(false, b"Z")?.1.is_empty());
        assert!(replay_case(true, b"N")?.1.is_empty());
        for sequence in [b"ZD", b"Z-", b"ZN", b"ZP"] {
            assert_eq!(replay_case(true, sequence)?.1.len(), 1);
        }
        assert!(replay_case(true, b"ZX").is_err());
        Ok(())
    }

    #[test]
    fn initializer_replays_publish_different_definitions_in_observed_order() -> Result<()> {
        for sequence in [b"HHP", b"PPH"] {
            let (checks, extra, next) = replay_case(true, sequence)?;
            assert_eq!(extra.len(), 2);
            assert_eq!(next.len(), 2);
            assert_eq!(checks[2]["hidden_forms"]["queued"], true);
            assert_eq!(extra[0]["hidden_forms"]["queued"], false);
            assert_eq!(extra[1]["hidden_forms"]["queued"], true);
            assert_eq!(checks[2]["hidden_forms"]["requested"], json!(next[0]));
            assert_eq!(extra[0]["hidden_forms"]["requested"], json!(next[0]));
            assert_eq!(extra[1]["hidden_forms"]["requested"], json!(next[1]));
            assert_ne!(next[0], next[1]);
            for sample in extra {
                assert_eq!(sample["isolated"], true);
                assert_eq!(sample["main_invoked"], false);
                assert_eq!(sample["stop"]["stage"], "gvu");
            }
        }
        Ok(())
    }

    #[test]
    fn timer_batches_count_duplicates_of_any_accepted_form_and_reset_on_progress() -> Result<()> {
        let (checks, extra, next) = replay_case(true, b"HH1H12H21")?;
        assert_eq!(next.len(), 3);
        let rows = std::iter::once(&checks[2]).chain(&extra);
        for ((index, queued), row) in [
            (0, true),
            (0, false),
            (1, true),
            (0, false),
            (1, false),
            (2, true),
            (0, false),
            (2, false),
            (1, false),
        ]
        .into_iter()
        .zip(rows)
        {
            assert_eq!(row["hidden_forms"]["requested"], json!(next[index]));
            assert_eq!(row["hidden_forms"]["queued"], queued);
        }
        assert_eq!(extra.len(), 8);
        let (_, extra, next) = replay_case(true, b"H1P")?;
        assert_eq!((extra.len(), next.len()), (2, 3));
        let (_, extra, next) = replay_case(true, b"H1-")?;
        assert_eq!((extra.len(), next.len()), (2, 2));
        assert!(replay_case(true, b"H1X").is_err());
        Ok(())
    }

    #[test]
    fn timer_batches_end_at_the_replay_limit_even_with_all_new_forms() -> Result<()> {
        let (_, extra, next) = replay_case(true, b"H123456789")?;
        assert_eq!(extra.len(), TIMER_REPLAYS);
        assert_eq!(next.len(), TIMER_REPLAYS + 1);
        assert!(
            extra
                .iter()
                .all(|row| row["hidden_forms"]["queued"] == true)
        );
        Ok(())
    }

    #[test]
    fn initializer_replays_are_bounded_and_validate_each_child() -> Result<()> {
        assert!(replay_case(false, b"H")?.1.is_empty());
        assert!(replay_case(true, b"-")?.1.is_empty());
        let (_, extra, next) = replay_case(true, &[b'H'; TIMER_REPEATS + 1])?;
        assert_eq!(extra.len(), TIMER_REPEATS);
        assert_eq!(next.len(), 1);
        let (checks, extra, next) = replay_case(true, b"H-")?;
        assert_eq!(checks[2]["completed"], false);
        assert_eq!(extra[0]["completed"], true);
        assert_eq!(next.len(), 1);
        let e = replay_case(true, b"HX").unwrap_err();
        assert!(e.to_string().contains("outside the generator"));
        Ok(())
    }

    #[test]
    fn hidden_requests_require_the_full_matching_generator_route() -> Result<()> {
        let mut data = [0u8; REPORT_BYTES];
        for (i, n) in [
            (0, 0x4D4F4F42u32),
            (1, 5),
            (2, 1),
            (3, 86),
            (4, 1),
            (10, 15),
            (524, 2),
        ] {
            data[i * 4..i * 4 + 4].copy_from_slice(&n.to_le_bytes());
        }
        let mut stop = decode(&data, 86, &["boom_m17".into()])?;
        let mut plan = super::super::client_hidden::Plan::default();
        plan.native = (8, 17);
        plan.chain = [(1, 2), (3, 4), (5, 6), (5, 7)];
        plan.bind_chain = [(1, 2), (3, 4), (9, 10), (11, 12)];
        let mut wire = vec![0; super::super::client_hidden::TRAILER];
        wire.extend(super::super::client_injected::tests::fixture(21));
        plan.service_chain = [(1, 2), (3, 4), (13, 14), (13, 15), (13, 16), (17, 18)];
        let mut service = vec![0; super::super::client_hidden::TRAILER];
        service.extend(super::super::client_service_lambda::tests::fixture(21));
        plan.proxies.native = (8, 18);
        plan.proxies.chain = [(1, 3), (7, 5)];
        let mut proxy = vec![0; super::super::client_hidden::TRAILER];
        proxy.extend(super::super::client_proxy::tests::fixture());
        stop.frames = vec![
            Frame {
                class: 1,
                method: 3,
                pc: 10,
            },
            Frame {
                class: 7,
                method: 5,
                pc: 122,
            },
        ];
        assert!(!can_capture(&stop, &plan, &proxy));
        stop.missing = Some("boom_m18".into());
        assert!(can_capture(&stop, &plan, &proxy));
        assert!(!can_capture(&stop, &plan, &wire));
        stop.frames[1].method += 1;
        assert!(!can_capture(&stop, &plan, &proxy));
        stop.missing = Some("boom_m17".into());
        plan.species.chain = [(1, 2), (3, 4), (4, 8), (6, 9), (6, 10), (7, 12), (8, 13)];
        let mut species = vec![0; super::super::client_hidden::TRAILER];
        species.extend(super::super::client_species::tests::fixture());
        let packets: [&[u8]; 4] = [&[], &wire, &service, &species];
        for (index, route) in [
            plan.chain.as_slice(),
            &plan.bind_chain,
            &plan.service_chain,
            &plan.species.chain,
        ]
        .into_iter()
        .enumerate()
        {
            stop.frames = route
                .iter()
                .map(|&(class, method)| Frame {
                    class: class as u32,
                    method: method as u32,
                    pc: 0,
                })
                .collect();
            for (i, packet) in packets.iter().enumerate() {
                assert_eq!(can_capture(&stop, &plan, packet), i == index);
            }
            stop.frames.last_mut().unwrap().method += 1;
            assert!(!can_capture(&stop, &plan, packets[index]));
            stop.frames.pop();
            assert!(!can_capture(&stop, &plan, packets[index]));
        }
        Ok(())
    }

    #[test]
    fn startup_report_requires_a_consistent_nonzero_exit() -> Result<()> {
        let missing = vec!["boom_m1".into()];
        let mut data = [0u8; REPORT_BYTES];
        let set = |buf: &mut [u8], i: usize, x: u32| {
            buf[i * 4..i * 4 + 4].copy_from_slice(&x.to_le_bytes())
        };
        for (i, x) in [0x4D4F4F42, 5, 1, 86, 1].into_iter().enumerate() {
            set(&mut data, i, x);
        }
        set(&mut data, 10, 15);
        set(&mut data, 524, 2);
        set(&mut data, 12, 123);
        set(&mut data, 15, 1);
        let stop = decode(&data, 86, &missing)?;
        assert_eq!(stop.missing, Some(missing[0].clone()));
        assert_eq!(stop.frames[0].method, 123);
        assert!(
            stop.primordial_attached
                && stop.dispatcher_opened
                && stop.dispatcher_joined
                && stop.registry_destroyed
        );
        assert!(stop.cleanup_error.is_none());
        set(&mut data, 10, 3);
        assert!(decode(&data, 86, &missing).is_err());
        set(&mut data, 524, 1);
        set(&mut data, 11, 5);
        assert_eq!(
            decode(&data, 86, &missing)?.cleanup_error,
            Some("trace_unwind")
        );
        set(&mut data, 524, 2);
        set(&mut data, 11, 2);
        assert_eq!(
            decode(&data, 86, &missing)?.cleanup_error,
            Some("dispatcher_shutdown")
        );
        set(&mut data, 10, 15);
        assert!(decode(&data, 86, &missing).is_err());
        set(&mut data, 11, 0);
        assert!(decode(&data, 0, &missing).is_err());
        assert!(decode(&data[..200], 86, &missing).is_err());
        assert!(decode(&data, 86, &[]).is_err());
        set(&mut data, 4, 0);
        set(&mut data, 3, 87);
        assert!(decode(&data, 87, &missing).is_err());
        set(&mut data, 8, 1);
        assert!(decode(&data, 87, &missing)?.pending);
        set(&mut data, 541, 21);
        assert!(decode(&data, 87, &missing).is_err());
        set(&mut data, 540, 1);
        assert!(decode(&data, 87, &missing).is_err());
        set(&mut data, 5, 16);
        assert_eq!(decode(&data, 87, &missing)?.exception_type, Some(21));
        set(&mut data, 8, 0);
        assert!(decode(&data, 87, &missing).is_err());
        set(&mut data, 8, 1);
        set(&mut data, 5, 0);
        set(&mut data, 540, 0);
        set(&mut data, 541, 0);
        set(&mut data, 10, 0);
        set(&mut data, 524, 0);
        set(&mut data, 2, 13);
        assert_eq!(
            decode(&data, 87, &missing)?.stage,
            "java/lang/reflect/Method"
        );
        set(&mut data, 2, 14);
        assert_eq!(decode(&data, 87, &missing)?.stage, "primordial_thread");
        set(&mut data, 2, 15);
        assert!(decode(&data, 87, &missing).is_err());
        set(&mut data, 10, 9);
        assert_eq!(decode(&data, 87, &missing)?.stage, "signal_dispatcher");
        set(&mut data, 2, 16);
        assert!(decode(&data, 87, &missing).is_err());
        set(&mut data, 3, 88);
        set(&mut data, 10, 15);
        set(&mut data, 524, 3);
        set(&mut data, 539, 87);
        set(&mut data, 8, 0);
        assert_eq!(decode(&data, 88, &missing)?.stage, "worker_services");
        set(&mut data, 2, 17);
        assert!(decode(&data, 88, &missing).is_err());
        set(&mut data, 8, 1);
        set(&mut data, 3, 87);
        set(&mut data, 524, 2);
        set(&mut data, 539, 0);
        set(&mut data, 2, 1);
        set(&mut data, 10, 15);
        set(&mut data, 23, 1);
        assert!(decode(&data, 87, &missing).is_err());
        Ok(())
    }
}
