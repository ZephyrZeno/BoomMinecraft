//! Bind the normal Thread.start0 service to the compiled JDK dispatch table.
//! The two reference workers run their own Java code on native Windows threads.
use super::{
    batch_catalog::Catalog,
    batch_class_bootstrap::Method,
    batch_compile::{Symbols, write_unit},
    batch_frames, batch_metadata, client_calls, client_graph,
    client_metadata::{AssemblyPass, Group},
    client_process::{self, CALLBACKS, java},
};
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeSet, fs};

const THREAD: &str = "java/lang/Thread";
const REFERENCE: &str = "java/lang/ref/Reference";
const FINALIZER: &str = "java/lang/ref/Finalizer";
const OBJECT: &str = "java/lang/Object";
const UNSAFE: &str = "jdk/internal/misc/Unsafe";
pub(super) const GROUP: &str = "workers";
pub(super) const INSTANTIATION: &str = "java/lang/InstantiationException";
pub(super) const ILLEGAL: &str = "java/lang/IllegalAccessException";
const ALLOCATE: &str = "boom_client_allocate_instance";
const ALLOCATION_CALLBACKS: std::ops::Range<usize> = 41..45;
pub(super) const SPECS: [(&str, &str, &str, u16, u32); 13] = [
    (THREAD, "start0", "()V", 0x102, 0),
    (
        REFERENCE,
        "getAndClearReferencePendingList",
        "()Ljava/lang/ref/Reference;",
        0x10a,
        0,
    ),
    (REFERENCE, "hasReferencePendingList", "()Z", 0x10a, 1),
    (REFERENCE, "waitForReferencePendingList", "()V", 0x10a, 2),
    (FINALIZER, "isFinalizationEnabled", "()Z", 0x10a, 0),
    (OBJECT, "wait0", "(J)V", 0x112, 0),
    (THREAD, "interrupt0", "()V", 0x102, 1),
    (THREAD, "clearInterruptEvent", "()V", 0x10a, 2),
    (UNSAFE, "park", "(ZJ)V", 0x101, 0),
    (UNSAFE, "unpark", "(Ljava/lang/Object;)V", 0x101, 1),
    (
        UNSAFE,
        "ensureClassInitialized0",
        "(Ljava/lang/Class;)V",
        0x102,
        0,
    ),
    (
        UNSAFE,
        "shouldBeInitialized0",
        "(Ljava/lang/Class;)Z",
        0x102,
        1,
    ),
    (
        UNSAFE,
        "allocateInstance",
        "(Ljava/lang/Class;)Ljava/lang/Object;",
        0x101,
        2,
    ),
];

pub(super) fn declarations(c: &Catalog) -> Result<Vec<Method>> {
    let finalizer = &c.nodes[java(c, FINALIZER)?];
    ensure!(
        finalizer
            .fields
            .iter()
            .any(|f| f.name == "ENABLED" && f.descriptor == "Z" && f.access == 0x18),
        "Invalid finalization policy field"
    );
    SPECS
        .into_iter()
        .map(|(owner, name, descriptor, access, operation)| {
            let expected = match owner {
                THREAD | OBJECT => 0x21,
                UNSAFE => 0x31,
                REFERENCE => 0x421,
                FINALIZER => 0x30,
                _ => anyhow::bail!("Unknown worker class {owner}"),
            };
            super::client_bootstrap::native_declaration(
                c,
                expected,
                (owner, name, descriptor, access, operation),
            )
        })
        .collect()
}

// Thread.runWith contains the invokeinterface we need. A direct call to
// Thread.run would silently skip the ReferenceHandler and Finalizer overrides.
fn run_dispatch<'a>(
    c: &Catalog,
    calls: &'a client_calls::Calls,
    run_with: usize,
) -> Result<&'a str> {
    let thread = java(c, THREAD)?;
    let runnable = java(c, "java/lang/Runnable")?;
    let node = &c.nodes[runnable];
    let mut methods = node
        .methods
        .iter()
        .enumerate()
        .filter(|(_, m)| m.name == "run" && m.descriptor == "()V");
    let (slot, method) = methods.next().context("Missing Runnable.run")?;
    ensure!(
        node.access == 0x601 && method.access == 0x401 && methods.next().is_none(),
        "Changed Runnable.run"
    );
    let mut matches = calls.dispatch_sites().filter(|s| {
        s.caller_class == thread
            && s.caller_methods.contains(&run_with)
            && s.opcode == 185
            && s.descriptor == "()V"
            && s.resolved_method == node.method_ids[slot]
    });
    let site = matches
        .next()
        .context("Missing Thread.runWith interface call")?;
    let d = &site.dispatch;
    ensure!(
        matches.next().is_none()
            && site.class_sha256 == c.nodes[thread].origin.sha256
            && d.interface
            && d.symbolic_owner == runnable
            && d.receiver_constraint == runnable
            && d.resolved_owner == runnable
            && d.resolved_index == slot
            && site.label == client_calls::label(thread, site.constant, 185),
        "Invalid Runnable dispatch"
    );
    Ok(&site.label)
}

fn data(c: &Catalog, capacity: usize, run: &str, ids: &[usize; CALLBACKS.len()]) -> Result<String> {
    // The registry has 64 entries including the primordial and signal threads.
    let workers = 62;
    let bytes = workers * 64;
    let [tid, peer, holder, status, _, stack, interrupted] = client_process::maps(c)?;
    let thread = java(c, THREAD)?;
    let holder_class = java(c, "java/lang/Thread$FieldHolder")?;
    let virtual_thread = java(c, "java/lang/BaseVirtualThread")?;
    let throwable = java(c, "java/lang/Throwable")?;
    let exception = java(c, "java/lang/InterruptedException")?;
    let unsafe_class = java(c, UNSAFE)?;
    let exit = ids[5];
    let uncaught = ids[11];
    let exception_ctor = ids[12];
    Ok(format!(
        r#"EXTERN AcquireSRWLockShared:PROC
EXTERN ReleaseSRWLockShared:PROC
EXTERN GetSystemTimeAsFileTime:PROC
EXTERN GetLastError:PROC
EXTERN TlsAlloc:PROC
EXTERN TlsFree:PROC
EXTERN TlsGetValue:PROC
EXTERN TlsSetValue:PROC
EXTERN GetTickCount64:PROC
EXTERN Sleep:PROC
.data?
ALIGN 8
provider_thread_slots BYTE {bytes} DUP(?)
PUBLIC boom_provider_threads_roots
boom_provider_threads_roots QWORD {workers} DUP(?)
PUBLIC boom_provider_threads_failure
boom_provider_threads_failure QWORD 4 DUP(?)
.const
ALIGN 8
PUBLIC boom_provider_threads_root_count
boom_provider_threads_root_count QWORD {workers}
PUBLIC boom_provider_finalization_policy_pool
boom_provider_finalization_policy_pool DWORD 0504C4E46h,1,1,0
 QWORD 0,0
PUBLIC boom_provider_unsafe_class_init_pool
boom_provider_unsafe_class_init_pool DWORD 05543494Eh,1,{capacity},0
 QWORD OFFSET boom_java_class_pool,OFFSET boom_java_class_initialization_map,OFFSET boom_heap_ptr,OFFSET boom_layout{unsafe_class}
.data
ALIGN 8
PUBLIC boom_provider_threads_pool
boom_provider_threads_pool DWORD 050434C54h,1,0,{workers}
 QWORD OFFSET boom_heap_ptr,OFFSET boom_runtime_type_map,OFFSET boom_provider_thread_registry
 QWORD OFFSET boom_t{thread},OFFSET boom_t{virtual_thread},OFFSET boom_t{holder_class}
 QWORD OFFSET {run},OFFSET boom_m{exit},OFFSET boom_m{uncaught},OFFSET boom_t{throwable}
 QWORD OFFSET provider_thread_slots,OFFSET boom_provider_threads_roots,0
 DWORD 0,0
 QWORD OFFSET boom_field_map{tid},OFFSET boom_field_map{peer},OFFSET boom_field_map{holder}
 QWORD OFFSET boom_field_map{status},OFFSET boom_field_map{stack}
 QWORD 0,0,0,0,0,0,0,OFFSET boom_provider_threads_failure,0,0,0
PUBLIC boom_provider_reference_pool
boom_provider_reference_pool DWORD 043525052h,2,0,-1
 QWORD OFFSET boom_heap_ptr,0,0,0,0,0,0
 DWORD 0,0
 QWORD 0
PUBLIC boom_provider_object_wait_pool
boom_provider_object_wait_pool DWORD 04941574Fh,1,0,0
 QWORD OFFSET boom_heap_ptr,OFFSET boom_provider_thread_registry,OFFSET boom_field_map{interrupted},0
 QWORD OFFSET boom_class{exception},OFFSET boom_layout{exception},OFFSET boom_m{exception_ctor}
 QWORD OFFSET boom_provider_reference_pool,OFFSET boom_runtime_type_map,OFFSET boom_t{virtual_thread}
 QWORD 0,0,0,0
PUBLIC boom_provider_unsafe_park_pool
boom_provider_unsafe_park_pool DWORD 04B524150h,1,0,0
 QWORD OFFSET boom_heap_ptr,OFFSET boom_provider_thread_registry,OFFSET boom_provider_threads_pool
 QWORD OFFSET boom_provider_object_wait_pool,OFFSET boom_provider_reference_pool,OFFSET boom_runtime_type_map
 QWORD OFFSET boom_layout{unsafe_class},OFFSET boom_t{thread},OFFSET boom_t{virtual_thread}
 QWORD OFFSET boom_field_map{interrupted},OFFSET boom_field_map{peer},OFFSET boom_field_map{tid}
 QWORD OFFSET boom_unsafe_park_slots,OFFSET boom_unsafe_park_gate_roots
"#
    ))
}

// Use the same Unsafe receiver layout and Class initialization map as the
// other Unsafe class operations. RTYP2 rows are sorted by nominal ID.
fn allocation_kernel(capacity: usize, owners: [usize; 4], methods: &[usize]) -> Result<String> {
    let [class, instantiation, illegal, throwable] = owners;
    let [empty, named, denied, get_name] = methods else {
        anyhow::bail!("Expected four allocation callbacks")
    };
    ensure!(
        capacity <= 0x100000
            && owners.iter().all(|&id| id < capacity)
            && owners.into_iter().collect::<BTreeSet<_>>().len() == owners.len()
            && methods.iter().copied().collect::<BTreeSet<_>>().len() == methods.len(),
        "Invalid allocation binding"
    );
    let mut source = include_str!("../../native/kernels/client_allocate.asm.inc").to_owned();
    for (key, id) in [
        ("CAPACITY", capacity),
        ("CLASS", class),
        ("INSTANTIATION", instantiation),
        ("ILLEGAL", illegal),
        ("THROWABLE", throwable),
        ("EMPTY", *empty),
        ("NAMED", *named),
        ("DENIED", *denied),
        ("GET_NAME", *get_name),
    ] {
        source = source.replace(&format!("@{key}@"), &id.to_string());
    }
    ensure!(!source.contains('@'), "Unbound allocation kernel");
    Ok(source)
}

fn kernels(body: &mut String, object: usize, ctor: usize) {
    let park = include_str!("../../native/providers/unsafe_park.asm.inc")
        .replace("UP_OBJECT_CLASS", &format!("boom_class{object}"))
        .replace("UP_OBJECT_LAYOUT", &format!("boom_layout{object}"))
        .replace("UP_OBJECT_CTOR", &format!("boom_m{ctor}"));
    for kernel in [
        include_str!("../../native/providers/normal_thread_start.asm.inc"),
        include_str!("../../native/providers/reference_processing.asm.inc"),
        include_str!("../../native/providers/finalization_policy.asm.inc"),
        include_str!("../../native/providers/object_wait.asm.inc"),
        include_str!("../../native/providers/unsafe_class_initialization.asm.inc"),
        &park,
        include_str!("../../native/providers/client_workers.asm.inc"),
    ] {
        for line in kernel.lines().filter(|l| !l.starts_with("EXTERN boom_")) {
            body.push_str(line);
            body.push('\n');
        }
    }
}

pub(super) fn build(
    c: &Catalog,
    assembly: &mut AssemblyPass<'_>,
    types: &batch_metadata::Summary,
    calls: &client_calls::Calls,
    ids: &[usize; CALLBACKS.len()],
    methods: &[Method],
) -> Result<Group> {
    let root = assembly.root;
    let run = run_dispatch(c, calls, ids[10])?;
    let mut body = data(c, types.type_capacity, run, ids)?;
    body.push_str("CLIENT_INIT_ERRORS EQU 1\n");
    kernels(&mut body, java(c, OBJECT)?, ids[13]);
    body.push_str(&allocation_kernel(
        types.type_capacity,
        [
            java(c, "java/lang/Class")?,
            java(c, INSTANTIATION)?,
            java(c, ILLEGAL)?,
            java(c, "java/lang/Throwable")?,
        ],
        &ids[ALLOCATION_CALLBACKS],
    )?);
    let mut records = Vec::new();
    for method in methods {
        let (pool, service) = match method.name.as_str() {
            "start0" => (
                "boom_provider_threads_pool",
                "boom_provider_threads_service",
            ),
            "getAndClearReferencePendingList"
            | "hasReferencePendingList"
            | "waitForReferencePendingList" => (
                "boom_provider_reference_pool",
                "boom_provider_reference_service",
            ),
            "isFinalizationEnabled" => (
                "boom_provider_finalization_policy_pool",
                "boom_provider_finalization_policy_service",
            ),
            "wait0" | "interrupt0" | "clearInterruptEvent" => (
                "boom_provider_object_wait_pool",
                "boom_provider_object_wait_service",
            ),
            "park" | "unpark" => (
                "boom_provider_unsafe_park_pool",
                "boom_provider_unsafe_park_service",
            ),
            "ensureClassInitialized0" | "shouldBeInitialized0" => (
                "boom_provider_unsafe_class_init_pool",
                "boom_provider_unsafe_class_init",
            ),
            "allocateInstance" => ("boom_provider_unsafe_class_init_pool", ALLOCATE),
            _ => anyhow::bail!("Unknown worker native"),
        };
        body.push_str(&batch_frames::client_native_adapter(
            method.method,
            method.class_id,
            pool,
            service,
            method.operation,
        ));
        serde_json::to_writer(&mut records, method)?;
        records.push(b'\n');
    }
    let dir = root.join(GROUP);
    fs::create_dir(&dir)?;
    let unit = write_unit(&Symbols::new()?, &dir.join("0000.asm"), 0, &body, false)?;
    let index = client_graph::archive_file(&dir.join("index.zip"), "methods.jsonl", &records)?;
    assembly.assemble(&dir, index, vec![unit])
}

pub(super) fn verify(
    link: &client_graph::LinkInputs,
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    ids: &[usize; CALLBACKS.len()],
) -> Result<()> {
    for symbol in [
        ALLOCATE,
        "boom_client_workers_open",
        "boom_client_workers_close",
        "boom_provider_reference_boundary",
        "boom_provider_threads_service",
        "boom_provider_threads_close",
        "boom_provider_unsafe_park_service",
        "boom_provider_object_wait_service",
        "boom_provider_unsafe_class_init",
        "boom_provider_finalization_policy_service",
    ] {
        ensure!(defs.contains(symbol), "Missing thread service {symbol}");
    }
    for name in [
        "boom_java_class_initialization_map",
        "boom_client_reflection_flags",
        "boom_java_class_pool",
        "boom_provider_thread_priority_start",
        super::client_process::INIT_POOL,
        "boom_trace_pool",
        "boom_provider_thread_registry",
        "boom_runtime_type_map",
    ] {
        ensure!(
            link.defines(name) && refs.contains(name),
            "Missing thread dependency {name}"
        );
    }
    let mut dispatch = refs.iter().filter(|n| n.starts_with("boom_batch_call_"));
    let label = dispatch.next().context("Missing Runnable.run import")?;
    ensure!(
        dispatch.next().is_none() && label.ends_with("_185") && link.imports(label),
        "Different worker dispatch import"
    );
    for id in [ids[5], ids[11], ids[12], ids[13]]
        .into_iter()
        .chain(ids[ALLOCATION_CALLBACKS].iter().copied())
    {
        let name = format!("boom_m{id}");
        ensure!(
            refs.contains(&name) && link.defines(&name),
            "Missing thread callback {name}"
        );
    }
    for name in refs {
        if [
            "boom_t",
            "boom_layout",
            "boom_field_map",
            "boom_class",
            "boom_m",
        ]
        .iter()
        .any(|prefix| {
            name.strip_prefix(*prefix)
                .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
        }) {
            ensure!(link.defines(name), "Unresolved worker dependency {name}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn allocation_uses_class_metadata_and_only_exception_callbacks() -> Result<()> {
        let classes = [8, 9, 10, 11];
        let calls = [30, 31, 32, 33];
        let body = allocation_kernel(16, classes, &calls)?;
        for id in calls {
            assert!(body.contains(&format!("boom_m{id}")));
        }
        assert!(body.contains("boom_java_class_initialization_map"));
        assert!(body.contains("boom_runtime_type_map"));
        assert!(allocation_kernel(11, classes, &calls).is_err());
        assert!(allocation_kernel(16, [8, 9, 10, 10], &calls).is_err());
        assert!(allocation_kernel(16, classes, &calls[..3]).is_err());
        assert!(allocation_kernel(16, classes, &[30, 31, 32, 30]).is_err());
        Ok(())
    }
}
