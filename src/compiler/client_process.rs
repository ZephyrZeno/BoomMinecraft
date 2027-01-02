//! Java callbacks used by the primordial thread, the signal dispatcher and
//! access-control stack walks. Resolve from the locked bootstrap classes on
//! both cold and cached launches. No callback is identified by a fixed ID.
use super::{
    access_context::{CONTEXT, DOMAIN, OWNER as ACCESS},
    batch_catalog::{Catalog, Header},
    batch_class_bootstrap::{Method, native_adapter},
    batch_compile::{Symbols, write_unit},
    batch_frames::FrameMethod,
    batch_literals, batch_metadata, client_calls, client_domains, client_graph,
    client_inet as inet,
    client_metadata::{AssemblyPass, Group},
    client_netif as netif, client_resolver as resolver, client_stack_elements as elements,
    client_stack_walk as walk, inet_address,
    original_replay::ReplaySession,
    symbolic::JavaType,
};
use crate::bytecode::ClassArchives;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    io::Cursor,
};
use zip::ZipArchive;

const THREAD: &str = "java/lang/Thread";
const HOLDER: &str = "java/lang/Thread$FieldHolder";
const THREAD_GROUP: &str = "java/lang/ThreadGroup";
const VM: &str = "jdk/internal/misc/VM";
const SIGNAL: &str = "jdk/internal/misc/Signal";
const ERROR_MODE: &str = super::windows_startup::OWNER;
const OBJECT: &str = "java/lang/Object";
const THROWABLE: &str = "java/lang/Throwable";
const INIT_ERROR: &str = "java/lang/ExceptionInInitializerError";
const NO_CLASS: &str = "java/lang/NoClassDefFoundError";
const INIT_CALLBACKS: std::ops::Range<usize> = 50..53;
pub(super) const INIT_POOL: &str = "boom_client_init_pool";
pub(super) const GROUP: &str = "process";
const ENVIRONMENT: &str = "java/lang/ProcessEnvironment";
const ENV_POOL: &str = "boom_process_environment_block_pool";
const ENV_SERVICE: &str = "boom_process_environment_block_service";
pub(super) const ENV_IMPORTS: [&str; 4] = [
    "GetEnvironmentStringsW",
    "FreeEnvironmentStringsW",
    "GetEnvironmentStringsA",
    "FreeEnvironmentStringsA",
];
pub(super) const SEED_OWNER: &str = "sun/security/provider/NativeSeedGenerator";
pub(super) const SEED_IMPORT: &str = "BCryptGenRandom";
pub(super) const SEED_SPEC: Spec = (SEED_OWNER, "nativeGenerateSeed", "([B)Z", 0x10a, 0);
const SEED_POOL: &str = "boom_windows_seed_pool";
const SEED_SERVICE: &str = "boom_windows_seed_generate";
const TIME_ZONE: &str = "java/util/TimeZone";
const ZONE_POOL: &str = "boom_windows_timezone_pool";
const ZONE_SERVICE: &str = "boom_provider_windows_timezone_service";
pub(super) const ZONE_IMPORTS: [&str; 16] = [
    "GetProcessHeap",
    "HeapAlloc",
    "HeapFree",
    "GetDynamicTimeZoneInformation",
    "GetTimeZoneInformation",
    "GetUserGeoID",
    "GetGeoInfoW",
    "GetUserDefaultLCID",
    "GetLocaleInfoW",
    "RegOpenKeyExW",
    "RegQueryValueExW",
    "RegCloseKey",
    "RegEnumKeyExW",
    "CreateFileW",
    "ReadFile",
    "CloseHandle",
];
pub(super) type Spec = (&'static str, &'static str, &'static str, u16, u32);
const ENV_NATIVE: Spec = (
    ENVIRONMENT,
    "environmentBlock",
    "()Ljava/lang/String;",
    0x10a,
    0,
);
const ACCESS_DOMAIN: Spec = (
    ACCESS,
    "getProtectionDomain",
    "(Ljava/lang/Class;)Ljava/security/ProtectionDomain;",
    0x10a,
    0,
);
const TRACED: [Spec; 10] = [
    SEED_SPEC,
    elements::SPEC,
    client_domains::NATIVE,
    ENV_NATIVE,
    ACCESS_DOMAIN,
    walk::CHECK,
    walk::FIRST,
    walk::FETCH,
    (
        TIME_ZONE,
        "getSystemTimeZoneID",
        "(Ljava/lang/String;)Ljava/lang/String;",
        0x10a,
        0,
    ),
    (
        TIME_ZONE,
        "getSystemGMTOffsetID",
        "()Ljava/lang/String;",
        0x10a,
        1,
    ),
];

const SERVICES: [Spec; 10] = [
    (SIGNAL, "findSignal0", "(Ljava/lang/String;)I", 0x10a, 0),
    (SIGNAL, "handle0", "(IJ)J", 0x10a, 0),
    (SIGNAL, "raise0", "(I)V", 0x10a, 1),
    (
        ACCESS,
        "getStackAccessControlContext",
        "()Ljava/security/AccessControlContext;",
        0x10a,
        0,
    ),
    (
        ACCESS,
        "getInheritedAccessControlContext",
        "()Ljava/security/AccessControlContext;",
        0x108,
        1,
    ),
    (
        ACCESS,
        "ensureMaterializedForStackWalk",
        "(Ljava/lang/Object;)V",
        0x10a,
        2,
    ),
    (ERROR_MODE, "setErrorMode", "(J)J", 0x10a, 0),
    (THREAD, "setPriority0", "(I)V", 0x102, 0),
    (OBJECT, "notify", "()V", 0x111, 0),
    (OBJECT, "notifyAll", "()V", 0x111, 1),
];

pub(super) fn specs() -> impl Iterator<Item = Spec> {
    SERVICES.into_iter().chain(TRACED).chain(inet::SPECS)
}

pub(super) fn traced(owner: &str, name: &str) -> bool {
    TRACED
        .iter()
        .chain(&inet::SPECS)
        .any(|s| s.0 == owner && s.1 == name)
}

fn owner_access(owner: &str) -> Result<u16> {
    match owner {
        SIGNAL
        | ACCESS
        | client_domains::CLASS
        | elements::OWNER
        | inet::INTERFACE
        | inet_address::IPV4
        | inet_address::IPV6 => Ok(0x31),
        ENVIRONMENT | walk::FACTORY | inet::IMPL4 | inet::IMPL6 => Ok(0x30),
        walk::WALKER => Ok(0x420),
        TIME_ZONE => Ok(0x421),
        SEED_OWNER => Ok(0x20),
        THREAD | OBJECT | ERROR_MODE | inet_address::OWNER => Ok(0x21),
        _ => anyhow::bail!("Unknown process native owner"),
    }
}

pub(super) fn trace_methods(c: &Catalog) -> Result<Vec<Method>> {
    TRACED
        .into_iter()
        .chain(inet::SPECS)
        .map(|s| super::client_bootstrap::native_declaration(c, owner_access(s.0)?, s))
        .collect()
}

// VTBP192 consumes the first four constructors. NSIG256 uses the next
// three callbacks. Slots 7 and 8 hold the privileged frame slots. The remaining
// callbacks describe thread dispatch, exit and wait paths (9..16), followed
// by the String and IOException methods used for Windows file operations.
// Slots 20..24 are exception constructors for Module natives. Slot 24
// constructs java.lang.reflect.Method from declared method metadata.
// Slots 25 and 26 construct a module image buffer and a linkage error.
// Slots 27 to 30 construct file exceptions via the original Java methods.
// Slots 31 to 33 construct performance buffers and their exceptions.
// Slots 34 and 35 construct ZIP errors. Slot 36 constructs reflected Fields.
// Slots 37..41 build a code source and use the defining loader's cache.
// Slots 41..45 materialize Unsafe.allocateInstance failures.
// Slots 45..49 construct the verified client's signer and certificate path.
// Slot 49 invokes AbstractStackWalker.doStackWalk with a live trace cursor.
// Slots 50..53 wrap a failed initializer and build a later lookup error.
// Slots 53..57 parse the network preference and decode the local host name.
// Slots 57..62 construct addresses, report lookup failure, and encode names.
// Slot 62 and the existing Class.getName at 44 serve StackTraceElement.
// Slot 63 constructs a bounds exception for a FileOutputStream slice.
// Slots 64 and 65 create the VM's heap pool and collector through the JDK.
// Slots 66..69 create the interface, its address binding and a SocketException.
pub(super) const CALLBACKS: [(&str, &str, &str, u16); 69] = [
    (THREAD_GROUP, "<init>", "()V", 2),
    (
        THREAD_GROUP,
        "<init>",
        "(Ljava/lang/ThreadGroup;Ljava/lang/String;IZ)V",
        0,
    ),
    (
        CONTEXT,
        "<init>",
        "([Ljava/security/ProtectionDomain;Z)V",
        0,
    ),
    (
        THREAD,
        "<init>",
        "(Ljava/lang/ThreadGroup;Ljava/lang/String;ILjava/lang/Runnable;JLjava/security/AccessControlContext;)V",
        0,
    ),
    (
        THREAD,
        "<init>",
        "(Ljava/lang/ThreadGroup;Ljava/lang/String;)V",
        1,
    ),
    (THREAD, "exit", "()V", 2),
    (SIGNAL, "dispatch", "(I)V", 0xa),
    (
        ACCESS,
        "executePrivileged",
        "(Ljava/security/PrivilegedAction;Ljava/security/AccessControlContext;Ljava/lang/Class;)Ljava/lang/Object;",
        0xa,
    ),
    (
        ACCESS,
        "executePrivileged",
        "(Ljava/security/PrivilegedExceptionAction;Ljava/security/AccessControlContext;Ljava/lang/Class;)Ljava/lang/Object;",
        0xa,
    ),
    (THREAD, "run", "()V", 1),
    (
        THREAD,
        "runWith",
        "(Ljava/lang/Object;Ljava/lang/Runnable;)V",
        0x10,
    ),
    (
        THREAD,
        "dispatchUncaughtException",
        "(Ljava/lang/Throwable;)V",
        0,
    ),
    ("java/lang/InterruptedException", "<init>", "()V", 1),
    (OBJECT, "<init>", "()V", 1),
    ("java/lang/ref/Reference$ReferenceHandler", "run", "()V", 1),
    ("java/lang/ref/Finalizer$FinalizerThread", "run", "()V", 1),
    ("java/lang/String", "length", "()I", 1),
    ("java/lang/String", "toCharArray", "()[C", 1),
    ("java/io/IOException", "<init>", "(Ljava/lang/String;)V", 1),
    (
        "java/lang/Throwable",
        "fillInStackTrace",
        "()Ljava/lang/Throwable;",
        0x21,
    ),
    (
        super::client_modules::ERRORS[0],
        "<init>",
        "(Ljava/lang/String;)V",
        1,
    ),
    (
        super::client_modules::ERRORS[1],
        "<init>",
        "(Ljava/lang/String;)V",
        1,
    ),
    (
        super::client_modules::ERRORS[2],
        "<init>",
        "(Ljava/lang/String;)V",
        1,
    ),
    (
        super::client_modules::ERRORS[3],
        "<init>",
        "(Ljava/lang/String;)V",
        1,
    ),
    (
        super::client_methods::OWNER,
        "<init>",
        super::client_methods::INIT,
        0,
    ),
    (super::client_jimage::DIRECT, "<init>", "(JJ)V", 2),
    (
        super::client_jimage::LINK_ERROR,
        "<init>",
        "(Ljava/lang/String;)V",
        1,
    ),
    (super::client_nio::ERROR, "<init>", "(I)V", 0),
    (
        super::client_files::NOT_FOUND,
        "<init>",
        "(Ljava/lang/String;Ljava/lang/String;)V",
        2,
    ),
    (super::client_files::NULL, "<init>", "()V", 1),
    (super::client_files::BOUNDS, "<init>", "()V", 1),
    (
        super::client_jimage::DIRECT,
        "<init>",
        super::client_perf::BUFFER_CTOR,
        0,
    ),
    (super::client_modules::ERRORS[1], "<init>", "()V", 1),
    (super::client_perf::OOM, "<init>", "()V", 1),
    (
        super::client_zip::FORMAT,
        "<init>",
        "(Ljava/lang/String;)V",
        1,
    ),
    (
        super::client_perf::OOM,
        "<init>",
        "(Ljava/lang/String;)V",
        1,
    ),
    (
        super::client_fields::OWNER,
        "<init>",
        super::client_fields::INIT,
        0,
    ),
    (client_domains::URI, "<init>", "(Ljava/lang/String;)V", 1),
    (client_domains::URI, "toURL", "()Ljava/net/URL;", 1),
    (
        client_domains::SOURCE,
        "<init>",
        "(Ljava/net/URL;[Ljava/security/CodeSigner;)V",
        1,
    ),
    (
        client_domains::LOADER,
        "getProtectionDomain",
        "(Ljava/security/CodeSource;)Ljava/security/ProtectionDomain;",
        2,
    ),
    (super::client_workers::INSTANTIATION, "<init>", "()V", 1),
    (
        super::client_workers::INSTANTIATION,
        "<init>",
        "(Ljava/lang/String;)V",
        1,
    ),
    (
        super::client_workers::ILLEGAL,
        "<init>",
        "(Ljava/lang/String;)V",
        1,
    ),
    ("java/lang/Class", "getName", "()Ljava/lang/String;", 1),
    (super::client_signers::X509, "<init>", "([B)V", 1),
    (
        super::client_signers::PATH,
        "<init>",
        "(Ljava/util/List;)V",
        1,
    ),
    (
        super::client_signers::SIGNER,
        "<init>",
        "(Ljava/security/cert/CertPath;Ljava/security/Timestamp;)V",
        1,
    ),
    (
        "java/util/Arrays",
        "asList",
        "([Ljava/lang/Object;)Ljava/util/List;",
        0x89,
    ),
    walk::CALLBACK,
    (INIT_ERROR, "<init>", "(Ljava/lang/Throwable;)V", 1),
    (NO_CLASS, "<init>", "()V", 1),
    (
        THROWABLE,
        "initCause",
        "(Ljava/lang/Throwable;)Ljava/lang/Throwable;",
        0x21,
    ),
    (
        "java/lang/Boolean",
        "parseBoolean",
        "(Ljava/lang/String;)Z",
        9,
    ),
    (
        "java/lang/String",
        "<init>",
        "([BLjava/nio/charset/Charset;)V",
        1,
    ),
    (
        "java/nio/charset/Charset",
        "forName",
        "(Ljava/lang/String;)Ljava/nio/charset/Charset;",
        9,
    ),
    (
        "jdk/internal/util/StaticProperty",
        "jnuEncoding",
        "()Ljava/lang/String;",
        9,
    ),
    (inet_address::IPV4, "<init>", "()V", 0),
    (inet_address::IPV6, "<init>", "()V", 0),
    (resolver::UNKNOWN, "<init>", "(Ljava/lang/String;)V", 1),
    (
        "java/lang/String",
        "getBytes",
        "(Ljava/nio/charset/Charset;)[B",
        1,
    ),
    (
        "java/lang/String",
        "concat",
        "(Ljava/lang/String;)Ljava/lang/String;",
        1,
    ),
    (
        "java/lang/ClassLoader",
        "getName",
        "()Ljava/lang/String;",
        1,
    ),
    (
        super::client_files::BOUNDS,
        "<init>",
        "(Ljava/lang/String;)V",
        1,
    ),
    super::client_heap_management::FACTORIES[0],
    super::client_heap_management::FACTORIES[1],
    (inet::INTERFACE, "<init>", "()V", 0),
    (inet::BINDING, "<init>", "()V", 0),
    (netif::SOCKET_ERROR, "<init>", "(Ljava/lang/String;)V", 1),
];

fn callback_source(owner: &str) -> &'static str {
    if owner == super::client_heap_management::HELPER {
        super::client_management::SOURCE
    } else {
        "jdk:java.base"
    }
}

pub(super) fn capture(h: &Header, slots: &mut [Option<usize>; CALLBACKS.len()]) -> Result<()> {
    for (i, &(owner, name, desc, flags)) in CALLBACKS.iter().enumerate() {
        if h.name != owner {
            continue;
        }
        let mut matches = h
            .methods
            .iter()
            .filter(|m| m.name == name && m.descriptor == desc);
        let m = matches
            .next()
            .with_context(|| format!("Missing VM callback {owner}.{name}{desc}"))?;
        ensure!(
            h.origin.source_id == callback_source(owner)
                && h.origin.loader == "bootstrap"
                && h.origin.generated.is_none()
                && matches.next().is_none()
                && m.access == flags
                && m.code_sha256.is_some()
                && slots[i].replace(m.id).is_none(),
            "Invalid VM callback {owner}.{name}{desc}"
        );
    }
    Ok(())
}

pub(super) fn java(c: &Catalog, name: &str) -> Result<usize> {
    let id = c.lookup("bootstrap", name)?;
    let origin = &c.nodes[id].origin;
    ensure!(
        origin.source_id == "jdk:java.base" && origin.generated.is_none(),
        "Wrong VM service owner {name}"
    );
    Ok(id)
}

#[derive(Copy, Clone)]
pub(super) struct Field {
    pub owner: &'static str,
    pub name: &'static str,
    pub desc: &'static str,
    pub access: u16,
}
const THREAD_FIELDS: [Field; 7] = [
    Field {
        owner: THREAD,
        name: "tid",
        desc: "J",
        access: 0x12,
    },
    Field {
        owner: THREAD,
        name: "eetop",
        desc: "J",
        access: 0x42,
    },
    Field {
        owner: THREAD,
        name: "holder",
        desc: "Ljava/lang/Thread$FieldHolder;",
        access: 0x12,
    },
    Field {
        owner: HOLDER,
        name: "threadStatus",
        desc: "I",
        access: 0x40,
    },
    Field {
        owner: HOLDER,
        name: "priority",
        desc: "I",
        access: 0x40,
    },
    Field {
        owner: HOLDER,
        name: "stackSize",
        desc: "J",
        access: 0x10,
    },
    Field {
        owner: THREAD,
        name: "interrupted",
        desc: "Z",
        access: 0x40,
    },
];
const CONTEXT_FIELDS: [Field; 5] = [
    Field {
        owner: CONTEXT,
        name: "context",
        desc: "[Ljava/security/ProtectionDomain;",
        access: 2,
    },
    Field {
        owner: CONTEXT,
        name: "privilegedContext",
        desc: "Ljava/security/AccessControlContext;",
        access: 2,
    },
    Field {
        owner: CONTEXT,
        name: "isPrivileged",
        desc: "Z",
        access: 2,
    },
    Field {
        owner: CONTEXT,
        name: "isAuthorized",
        desc: "Z",
        access: 2,
    },
    Field {
        owner: THREAD,
        name: "inheritedAccessControlContext",
        desc: "Ljava/security/AccessControlContext;",
        access: 2,
    },
];
impl Field {
    pub(super) fn member(self, c: &Catalog) -> Result<(usize, usize)> {
        let id = super::client_jna::class(c, self.owner)?;
        let mut matches = c.nodes[id]
            .fields
            .iter()
            .enumerate()
            .filter(|(_, f)| f.name == self.name && f.descriptor == self.desc);
        let (i, f) = matches
            .next()
            .with_context(|| format!("Missing {}.{}", self.owner, self.name))?;
        ensure!(
            matches.next().is_none() && f.access == self.access,
            "Invalid VM field {}",
            self.name
        );
        Ok((id, i))
    }
    pub(super) fn map_id(self, session: &ReplaySession<'_>) -> Result<usize> {
        let (owner, index) = self.member(session.catalog())?;
        ensure!(self.access & 8 == 0, "Expected instance field map");
        Ok(session.universe().field_ids[owner] + index)
    }
    pub(super) fn offset(self, session: &ReplaySession<'_>) -> Result<usize> {
        self.receiver_offset(
            session,
            super::client_jna::class(session.catalog(), self.owner)?,
        )
    }
    pub(super) fn receiver_offset(
        self,
        session: &ReplaySession<'_>,
        receiver: usize,
    ) -> Result<usize> {
        let (id, index) = self.member(session.catalog())?;
        let layout = &session.layouts()[receiver];
        let obj = layout.candidate.as_ref().context("Missing VM layout")?;
        let f = obj
            .fields
            .iter()
            .find(|f| f.member.owner == id && f.member.index == index)
            .context("Missing VM field slot")?;
        let bytes = super::hierarchy::storage_bytes(self.desc)?;
        ensure!(
            layout.diagnostic.is_none()
                && layout.source_sha256 == session.catalog().nodes[receiver].origin.sha256
                && obj.class == receiver
                && obj.reference_prefix <= obj.payload_bytes / 8
                && f.member.access == self.access
                && f.member.descriptor == self.desc
                && f.member.name == self.name
                && f.storage_bytes == bytes
                && f.offset % bytes == 0
                && f.reference == self.desc.starts_with(['L', '['])
                && (f.offset < obj.reference_prefix * 8) == f.reference
                && f.offset
                    .checked_add(bytes)
                    .is_some_and(|end| end <= obj.payload_bytes),
            "Invalid {}.{} layout",
            self.owner,
            self.name
        );
        Ok(f.offset)
    }
}
pub(super) fn maps(c: &Catalog) -> Result<[usize; THREAD_FIELDS.len()]> {
    let mut ids = [0; THREAD_FIELDS.len()];
    for (i, f) in THREAD_FIELDS.iter().enumerate() {
        let (owner, index) = f.member(c)?;
        ids[i] = c.nodes[..owner]
            .iter()
            .map(|n| n.fields.len())
            .sum::<usize>()
            + index;
    }
    Ok(ids)
}

fn canonical_main(strings: &batch_literals::Summary) -> Result<usize> {
    #[derive(Deserialize)]
    struct Text {
        id: usize,
        utf16: Vec<u16>,
    }
    let mut archive = ZipArchive::new(Cursor::new(fs::read(&strings.index.path)?))?;
    let mut selected = None;
    client_calls::rows(&mut archive, "canonical.jsonl", |r: Text| {
        if r.utf16 == [109, 97, 105, 110] {
            ensure!(
                r.id < strings.canonical_strings && selected.replace(r.id).is_none(),
                "Ambiguous main thread literal"
            );
        }
        Ok(())
    })?;
    selected.context("Missing original main thread name")
}

fn exception_pool(c: &Catalog, ids: &[usize; CALLBACKS.len()]) -> Result<String> {
    let [wrap, missing, init_cause] = ids[INIT_CALLBACKS] else {
        anyhow::bail!("Incomplete initialization exception callbacks")
    };
    let mut data = include_str!("../../native/kernels/client_init_errors.asm.inc").to_owned();
    for (key, id) in [
        ("THROWABLE", java(c, THROWABLE)?),
        ("ERROR", java(c, "java/lang/Error")?),
        ("EIIE", java(c, INIT_ERROR)?),
        ("NCDF", java(c, NO_CLASS)?),
        ("WRAP", wrap),
        ("MISSING", missing),
        ("INIT_CAUSE", init_cause),
    ] {
        data = data.replace(&format!("@{key}@"), &id.to_string());
    }
    ensure!(!data.contains('@'), "Unbound exception pool");
    Ok(data)
}

fn process_data(
    s: &ReplaySession<'_>,
    main: usize,
    ids: &[usize; CALLBACKS.len()],
) -> Result<String> {
    let c = s.catalog();
    let thread = java(c, THREAD)?;
    let group = java(c, THREAD_GROUP)?;
    let acc = java(c, CONTEXT)?;
    let vm = java(c, VM)?;
    let (_, level) = Field {
        owner: VM,
        name: "initLevel",
        desc: "I",
        access: 0x4a,
    }
    .member(c)?;
    let [tid, peer, holder, status, priority, stack, interrupted] =
        THREAD_FIELDS.map(|f| f.offset(s));
    priority?;
    stack?;
    interrupted?;
    let fields = maps(c)?;
    let virtual_thread = java(c, "java/lang/BaseVirtualThread")?;
    let mut out = String::from(
        ".data?\nALIGN 8\nPUBLIC boom_client_thread_roots\nboom_client_thread_roots QWORD 5 DUP(?)\n.data\nALIGN 8\nPUBLIC boom_client_thread_pool\nboom_client_thread_pool DWORD 056544250h,1,0,64\n",
    );
    out.push_str(" QWORD OFFSET boom_heap_ptr,OFFSET boom_provider_thread_registry,OFFSET boom_client_thread_roots,OFFSET boom_provider_thread_pool\n");
    writeln!(
        out,
        " QWORD OFFSET boom_layout{thread},OFFSET boom_layout{group},OFFSET boom_layout{acc}\n QWORD OFFSET boom_class{thread},OFFSET boom_class{group},OFFSET boom_class{acc},OFFSET boom_class{vm}\n QWORD OFFSET boom_s{vm}_{level},OFFSET boom_java_string_literal,OFFSET boom_java_string_literal_pool"
    )?;
    writeln!(out, " DWORD {main},{},{},{}", peer?, holder?, status?)?;
    for id in &ids[..4] {
        writeln!(out, " QWORD OFFSET boom_m{id}")?;
    }
    writeln!(out, " DWORD {},0\n QWORD 0", tid?)?;

    // Signal dispatcher, normal-source Thread fields and a separate failure context.
    out.push_str(".data?\nALIGN 8\nPUBLIC boom_provider_signal_roots\nboom_provider_signal_roots QWORD 2 DUP(?)\nPUBLIC boom_provider_signal_failure\nboom_provider_signal_failure QWORD 4 DUP(?)\n.const\nPUBLIC boom_provider_signal_root_count\nboom_provider_signal_root_count QWORD 2\nsignal_dispatcher_name WORD ");
    out.push_str(
        &"Signal Dispatcher"
            .encode_utf16()
            .map(|u| u.to_string())
            .collect::<Vec<_>>()
            .join(","),
    );
    out.push_str("\n.data\nALIGN 8\nPUBLIC boom_provider_signal_pool\nboom_provider_signal_pool DWORD 05349474Eh,1,0,0\n QWORD OFFSET boom_heap_ptr\n QWORD OFFSET boom_provider_thread_registry\n QWORD OFFSET boom_trace_pool\n QWORD OFFSET boom_provider_signal_native_pool\n");
    writeln!(
        out,
        " QWORD OFFSET boom_t{thread}\n QWORD OFFSET boom_layout{thread}"
    )?;
    for id in &ids[4..7] {
        writeln!(out, " QWORD OFFSET boom_m{id}")?;
    }
    for id in &fields[..4] {
        writeln!(out, " QWORD OFFSET boom_field_map{id}")?;
    }
    out.push_str(" QWORD OFFSET boom_provider_signal_roots,0,0,0,0,0\n DWORD 0,0\n QWORD OFFSET boom_provider_signal_failure,0,0,0,0,0,OFFSET boom_java_vm_properties_pool,0,0,0\nPUBLIC boom_provider_signal_native_pool\nboom_provider_signal_native_pool DWORD 0504E4753h,1\n QWORD 0,0,0,OFFSET boom_trace_pool,0,0,0\nsignal_dispatcher_config DWORD 053474346h,2\n QWORD OFFSET sig_dispatch,OFFSET sig_break,OFFSET boom_provider_signal_pool,0,0,OFFSET sig_enter,OFFSET sig_exit\n");
    out.push_str(".const\nALIGN 8\nprovider_signal_lookup_rows LABEL BYTE\n");
    for (name, number) in [
        ("ABRT", 22),
        ("FPE", 8),
        ("SEGV", 11),
        ("INT", 2),
        ("TERM", 15),
        ("BREAK", 21),
        ("ILL", 4),
    ] {
        let mut bytes = [0; 8];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        writeln!(
            out,
            " DWORD {},{number}\n BYTE {}",
            name.len(),
            bytes
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(",")
        )?;
    }
    out.push_str(".data\nALIGN 8\nPUBLIC boom_provider_signal_lookup_pool\nboom_provider_signal_lookup_pool DWORD 053494750h,1\n QWORD OFFSET boom_heap_ptr,OFFSET boom_java_string_literal_pool,0\n");
    out.push_str(".data\nALIGN 8\nPUBLIC boom_provider_windows_startup_pool\nboom_provider_windows_startup_pool DWORD 050535742h,1\n QWORD 0,0,0\n");
    out.push_str(".data\nALIGN 8\nPUBLIC boom_provider_object_notification_pool\nboom_provider_object_notification_pool DWORD 059464E4Fh,1\n QWORD OFFSET boom_heap_ptr\n QWORD 0,0\n");
    writeln!(
        out,
        ".data\nALIGN 8\nPUBLIC boom_provider_thread_priority_pool\nboom_provider_thread_priority_pool DWORD 050525054h,1\n QWORD OFFSET boom_heap_ptr,OFFSET boom_runtime_type_map,OFFSET boom_provider_thread_registry\n QWORD OFFSET boom_t{thread},OFFSET boom_t{virtual_thread}\n QWORD OFFSET boom_field_map{},OFFSET boom_field_map{}\n QWORD 0,0",
        fields[2], fields[4]
    )?;
    Ok(out)
}

fn view_flags(flags: u32, privileged: bool) -> u32 {
    u32::from(privileged) | ((flags & 8) >> 2) | ((flags & 64) >> 4)
}

// ACCP192 uses nominal method IDs. The live TRPL/3 method table is dense
// and sorted, with a 32-byte row per emitted method or traced native.
// Keep the exact row address as an independent check on each lookup.
fn views(
    s: &ReplaySession<'_>,
    methods: &[FrameMethod],
    privileged: &[usize],
) -> Result<(usize, String)> {
    let owner = java(s.catalog(), ACCESS)?;
    let mut locals = BTreeMap::new();
    s.visit_classes(
        &BTreeSet::from([owner]),
        &ClassArchives::default(),
        |class, file| {
            for (m, source) in class.methods.iter().zip(&file.methods) {
                if privileged.contains(&m.id) {
                    let code = source
                        .code
                        .as_ref()
                        .context("Missing privileged method Code")?;
                    let offset = -8 * (i32::from(code.max_locals) + i32::from(code.max_stack));
                    ensure!(
                        code.max_locals >= 3
                            && locals.insert(m.id, (offset, code.max_locals)).is_none(),
                        "Invalid privileged execution frame"
                    );
                }
            }
            Ok(())
        },
    )?;
    ensure!(locals.len() == 2, "Missing privileged execution overload");
    let mut text = String::from(
        ".const\nALIGN 8\nPUBLIC boom_client_access_methods\nboom_client_access_methods LABEL QWORD\n",
    );
    let mut at = 0;
    for (ordinal, m) in methods.iter().enumerate() {
        ensure!(
            m.id >= at && m.id < 1048576,
            "Invalid access frame capacity"
        );
        if m.id > at {
            writeln!(text, " QWORD {} DUP(0)", (m.id - at) * 4)?;
        }
        let slot = locals.remove(&m.id);
        if slot.is_some() {
            ensure!(
                m.class_id == owner && m.assembly_emitted && m.flags & 32 == 0,
                "Invalid privileged callback"
            );
        }
        let flags = view_flags(m.flags, slot.is_some());
        let (delta, n) = slot.unwrap_or((0, 0));
        writeln!(
            text,
            " QWORD OFFSET boom_trace_methods+{}\n DWORD {},{flags}\n SDWORD {delta}\n DWORD {n}\n QWORD 0",
            ordinal * 32,
            m.class_id
        )?;
        at = m.id + 1;
    }
    ensure!(
        at != 0 && locals.is_empty(),
        "Incomplete access stack views"
    );
    Ok((at, text))
}

fn access_data(
    s: &ReplaySession<'_>,
    types: &batch_metadata::Summary,
    capacity: usize,
    lambdas: &[(usize, usize)],
) -> Result<String> {
    let c = s.catalog();
    let acc = java(c, CONTEXT)?;
    let domain = java(c, DOMAIN)?;
    let thread = java(c, THREAD)?;
    let array = s.universe().array_id(
        c,
        "bootstrap",
        &JavaType::field("[Ljava/security/ProtectionDomain;")?,
    )?;
    ensure!(
        !types.omitted_arrays.contains(&array)
            && [thread, acc, domain]
                .iter()
                .all(|id| !types.omitted_classes.contains(id)),
        "Missing access runtime type"
    );
    let count = types.type_capacity;
    let mut bound = vec![1u8; count];
    // Only original java.base and other bootstrap JDK classes start with
    // an assigned empty domain. Unbound application domains fail closed.
    for n in &c.nodes {
        bound[n.id] = u8::from(
            n.origin.loader == "bootstrap"
                && n.origin.source_id.starts_with("jdk:")
                && n.origin.generated.is_none(),
        );
    }
    for id in types.omitted_classes.iter().chain(&types.omitted_arrays) {
        bound[*id] = 0;
    }
    // An omitted host or generated class must stay unbound. Only inherit
    // the bootstrap null domain, never a mutable application root.
    for &(class, host) in lambdas {
        ensure!(
            host < class && class < c.nodes.len() && bound[class] == 0,
            "Invalid lambda domain site"
        );
        if !types.omitted_classes.contains(&class) {
            bound[class] = bound[host];
        }
    }
    let mut out = String::from(
        ".data\nALIGN 4\nPUBLIC boom_provider_access_domain_bound\nboom_provider_access_domain_bound LABEL DWORD\n",
    );
    for chunk in bound.chunks(16) {
        writeln!(
            out,
            " DWORD {}",
            chunk
                .iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(",")
        )?;
    }
    writeln!(
        out,
        ".data?\nALIGN 8\nPUBLIC boom_provider_access_domain_roots\nboom_provider_access_domain_roots QWORD {count} DUP(?)\n.const\nPUBLIC boom_provider_access_domain_root_count\nboom_provider_access_domain_root_count QWORD {count}\n.data\nALIGN 8\nPUBLIC boom_provider_access_pool\nboom_provider_access_pool DWORD 050434341h,2,4,0"
    )?;
    writeln!(
        out,
        " QWORD OFFSET boom_heap_ptr,OFFSET boom_runtime_type_map,OFFSET boom_java_class_pool,OFFSET boom_trace_pool\n QWORD OFFSET boom_class{acc},OFFSET boom_layout{acc},OFFSET boom_t{array}\n QWORD OFFSET boom_provider_thread_registry,OFFSET boom_t{acc},OFFSET boom_t{domain}"
    )?;
    out.push_str(" DWORD ");
    for f in CONTEXT_FIELDS {
        write!(out, "{},", f.offset(s)?)?;
    }
    writeln!(
        out,
        "{count}\n QWORD OFFSET boom_provider_access_domain_roots,OFFSET boom_provider_access_domain_bound,OFFSET boom_client_access_methods\n DWORD {capacity},0\n QWORD OFFSET boom_t{thread},0,0,0,0"
    )?;
    Ok(out)
}

// The standalone provider has a fixed String ID. Bind its single type check to
// this client's catalog, just like the layout relocation in the PEBP128 pool.
// The two identity words come from the locked declaring class and String.
// No process environment data is read by the compiler or embedded in a cache.
fn environment_data(string: usize, owner_sha: &str, string_sha: &str) -> Result<String> {
    let tag = |digest: &str| -> Result<u64> {
        let value = u64::from_str_radix(
            digest
                .get(..16)
                .context("Short environment source digest")?,
            16,
        )?;
        ensure!(value != 0, "Empty environment source tag");
        Ok(value)
    };
    let epoch = tag(owner_sha)?;
    let namespace = tag(string_sha)?;
    let mut text = super::client_winpaths::string_pool("peb_copy_pool");
    for api in ENV_IMPORTS {
        writeln!(text, "EXTERN {api}:PROC")?;
    }
    writeln!(text, "ALIGN 8
PUBLIC {ENV_POOL}
{ENV_POOL} DWORD 050424550h,1,128,65535
 QWORD OFFSET peb_copy_pool,OFFSET GetEnvironmentStringsW,OFFSET FreeEnvironmentStringsW,OFFSET GetEnvironmentStringsA
 QWORD OFFSET FreeEnvironmentStringsA,OFFSET boom_java_property_copy,OFFSET boom_heap_ptr,OFFSET boom_java_properties_string_pool
 QWORD OFFSET boom_layout{string}
 DWORD {string},0
 QWORD 0{epoch:016X}h,0{namespace:016X}h,0,0")?;
    let service = include_str!("../../native/providers/process_environment_block.asm.inc");
    let check = "cmp DWORD PTR [r12+88],4680";
    ensure!(
        service.matches(check).count() == 1,
        "Changed PEBP128 String check"
    );
    text.push_str(&service.replace(check, &format!("cmp DWORD PTR [r12+88],{string}")));
    text.push('\n');
    Ok(text)
}

// WTZP48 reads the current Windows zone and java.home/lib/tzmappings
// at runtime. Only the image's String layout belongs in the compiled pool.
fn timezone_data(string: usize, value: usize, coder: usize) -> Result<String> {
    let mut text = super::client_winpaths::string_pool("wtz_string_factory");
    for api in ZONE_IMPORTS {
        writeln!(text, "EXTERN {api}:PROC")?;
    }
    writeln!(
        text,
        "ALIGN 8
PUBLIC {ZONE_POOL}
{ZONE_POOL} DWORD 04D5A5457h,1,48,0
 QWORD OFFSET boom_heap_ptr,OFFSET wtz_string_factory,OFFSET boom_layout{string}
 DWORD {value},{coder}"
    )?;
    text.push_str(include_str!(
        "../../native/providers/windows_timezone.asm.inc"
    ));
    text.push('\n');
    Ok(text)
}

fn kernels(body: &mut String) {
    // write_unit infers the runtime imports and local procedure exports.
    for kernel in [
        include_str!("../../native/providers/signal_lookup.asm.inc"),
        include_str!("../../native/providers/normal_exception_initialization.asm.inc"),
        include_str!("../../native/providers/normal_signal_control.asm.inc"),
        include_str!("../../native/providers/windows_startup.asm.inc"),
        include_str!("../../native/providers/normal_thread_priority.asm.inc"),
        include_str!("../../native/providers/object_notification.asm.inc"),
        include_str!("../../native/providers/normal_access.asm.inc"),
        include_str!("../../native/kernels/client_windows_seed.asm.inc"),
        include_str!("../../native/providers/windows_seed.asm.inc"),
    ] {
        for line in kernel.lines() {
            if !line.starts_with("EXTERN boom_") {
                body.push_str(line);
                body.push('\n');
            }
        }
    }
}

// Native bindings, access views, domains, walker rows, text and line tables.
pub(super) const UNITS: usize = 6;

pub(super) fn build(
    s: &ReplaySession<'_>,
    assembly: &mut AssemblyPass<'_>,
    types: &batch_metadata::Summary,
    strings: &batch_literals::Summary,
    frames: &[FrameMethod],
    sources: elements::Sources,
    lookup: &super::client_lookup::Roots,
    lambdas: &[(usize, usize)],
    hosts: &client_domains::LambdaHosts,
) -> Result<Group> {
    let root = assembly.root;
    let ids = &lookup.callbacks;
    for (id, &(owner, name, descriptor, access)) in ids.iter().zip(&CALLBACKS) {
        let i = frames
            .binary_search_by_key(id, |f| f.id)
            .map_err(|_| anyhow::anyhow!("Missing VM callback frame: {owner}.{name}"))?;
        let m = &frames[i];
        ensure!(
            m.assembly_emitted
                && m.source_id == callback_source(owner)
                && m.loader == "bootstrap"
                && m.class_name == owner
                && m.name == name
                && m.descriptor == descriptor
                && m.access == access,
            "Changed VM callback"
        );
    }
    let (capacity, table) = views(s, frames, &ids[7..9])?;
    let mut body = process_data(s, canonical_main(strings)?, ids)?;
    body.push_str(&access_data(s, types, capacity, lambdas)?);
    body.push_str(&exception_pool(s.catalog(), ids)?);
    body.push_str("CLIENT_INIT_ERRORS EQU 1\nCLIENT_ACCESS_DOMAINS EQU 1\n");
    kernels(&mut body);
    body.push_str(&client_domains::kernel(s.catalog(), ids)?);
    body.push_str(&super::client_signers::kernel(s, ids)?);
    let stack = super::client_stack_frames::build(s, types, frames)?;
    body.push_str(&walk::kernel(s, ids[walk::CALLBACK_SLOT], &stack)?);
    let c = s.catalog();
    let string = java(c, "java/lang/String")?;
    body.push_str(&environment_data(
        string,
        &c.nodes[java(c, ENVIRONMENT)?].origin.sha256,
        &c.nodes[string].origin.sha256,
    )?);
    let shape = &strings.source_layout;
    ensure!(
        shape.class_id == string && shape.source_sha256 == c.nodes[string].origin.sha256,
        "TimeZone String layout does not match the image"
    );
    body.push_str(&timezone_data(
        string,
        shape.value_offset,
        shape.coder_offset,
    )?);
    inet::append(&mut body, s, strings, &ids[inet::CALLBACKS])?;
    resolver::append(&mut body, s, types, strings, ids)?;
    netif::append(&mut body, s, types, ids)?;
    let source_rows = sources.emit(&mut body, s, types, frames, ids)?;
    let mut records = Vec::new();
    for (owner, name, descriptor, access, op) in specs() {
        let class_id = java(s.catalog(), owner)?;
        let node = &s.catalog().nodes[class_id];
        let mut found = node
            .methods
            .iter()
            .enumerate()
            .filter(|(_, m)| m.name == name && m.descriptor == descriptor);
        let (slot, m) = found.next().context("Missing VM service method")?;
        let class_access = owner_access(owner)?;
        ensure!(
            found.next().is_none()
                && node.access == class_access
                && m.access == access
                && (owner != ERROR_MODE || !node.methods.iter().any(|m| m.name == "<clinit>")),
            "Changed service native"
        );
        let method = node.method_ids[slot];
        let (pool, service) = match (owner, name) {
            (ENVIRONMENT, "environmentBlock") => (ENV_POOL, ENV_SERVICE),
            (TIME_ZONE, _) => (ZONE_POOL, ZONE_SERVICE),
            (SEED_OWNER, _) => (SEED_POOL, SEED_SERVICE),
            (walk::FACTORY, _) => walk::CHECK_SERVICE,
            (walk::WALKER, _) => walk::SERVICE,
            (SIGNAL, "findSignal0") => (
                "boom_provider_signal_lookup_pool",
                "boom_provider_signal_lookup_service",
            ),
            (SIGNAL, _) => ("boom_provider_signal_pool", "boom_provider_signal_service"),
            (ERROR_MODE, _) => (
                "boom_provider_windows_startup_pool",
                "boom_provider_windows_startup_service",
            ),
            (THREAD, _) => (
                "boom_provider_thread_priority_pool",
                "boom_provider_thread_priority_service",
            ),
            (OBJECT, _) => (
                "boom_provider_object_notification_pool",
                "boom_provider_object_notification_service",
            ),
            // Both declarations pass the Class mirror in argv[0]. The raw
            // domain must be identical, even for a bootstrap null result.
            (client_domains::CLASS, client_domains::NAME) | (ACCESS, "getProtectionDomain") => {
                ("boom_provider_access_pool", client_domains::SERVICE)
            }
            (ACCESS, _) => ("boom_provider_access_pool", "boom_provider_access_service"),
            (elements::OWNER, _) => (elements::POOL, elements::SERVICE),
            _ => inet::binding(owner, name)?,
        };
        let adapter = if traced(owner, name) {
            super::batch_frames::client_native_adapter
        } else {
            native_adapter
        };
        body.push_str(&adapter(method, class_id, pool, service, op));
        serde_json::to_writer(
            &mut records,
            &Method {
                method,
                class_id,
                class_sha256: node.origin.sha256.clone(),
                name: name.into(),
                descriptor: descriptor.into(),
                access,
                operation: op,
                assembly_unit: 0,
            },
        )?;
        records.push(b'\n');
    }
    let dir = root.join(GROUP);
    fs::create_dir(&dir)?;
    let symbols = Symbols::new()?;
    let units: [_; UNITS] = [
        write_unit(&symbols, &dir.join("0000.asm"), 0, &body, false)?,
        write_unit(&symbols, &dir.join("0001.asm"), 1, &table, false)?,
        write_unit(
            &symbols,
            &dir.join("0002.asm"),
            2,
            &lookup.domains.table(hosts)?,
            false,
        )?,
        write_unit(&symbols, &dir.join("0003.asm"), 3, &stack.rows, false)?,
        write_unit(&symbols, &dir.join("0004.asm"), 4, &stack.text, false)?,
        write_unit(&symbols, &dir.join("0005.asm"), 5, &source_rows, false)?,
    ];
    let index = client_graph::archive_file(&dir.join("index.zip"), "methods.jsonl", &records)?;
    assembly.assemble(&dir, index, units)
}

pub(super) fn verify(
    link: &client_graph::LinkInputs,
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    ids: &[usize; CALLBACKS.len()],
) -> Result<()> {
    for name in [
        "boom_client_thread_pool",
        "boom_client_thread_roots",
        INIT_POOL,
        "boom_normal_exception_init_failure",
        "boom_normal_exception_class_failed",
        "boom_provider_signal_open",
        "boom_provider_signal_close",
        "boom_provider_signal_pool",
        "boom_provider_signal_lookup_service",
        "boom_client_access_methods",
        "boom_provider_thread_priority_service",
        "boom_provider_object_notification_service",
        "boom_provider_windows_startup_service",
        "boom_provider_access_service",
        client_domains::SERVICE,
        ENV_POOL,
        ENV_SERVICE,
        SEED_POOL,
        SEED_SERVICE,
        ZONE_POOL,
        ZONE_SERVICE,
        "boom_windows_timezone_owned_handles",
        "boom_windows_timezone_owned_buffers",
        super::client_injected::DOMAIN,
        client_domains::TABLE,
        "boom_client_domain_slots",
        "boom_client_lambda_hosts",
    ] {
        ensure!(defs.contains(name), "Missing process export {name}");
    }
    for name in [
        "boom_trace_methods",
        "boom_provider_thread_registry",
        "boom_provider_thread_pool",
        "boom_java_string_literal_pool",
    ] {
        ensure!(
            link.defines(name) && refs.contains(name),
            "Missing process data {name}"
        );
    }
    walk::verify(defs, refs)?;
    inet::verify(defs, refs)?;
    resolver::verify(defs, refs)?;
    netif::verify(defs, refs)?;
    elements::verify(defs, refs)?;
    ensure!(
        refs.contains(SEED_IMPORT)
            && refs.contains("boom_heap_ptr")
            && refs.contains("boom_heap_contains"),
        "Missing Windows seed or heap dependency"
    );
    for api in ENV_IMPORTS {
        ensure!(
            refs.contains(api),
            "Missing Windows environment function {api}"
        );
    }
    for api in ZONE_IMPORTS {
        ensure!(
            refs.contains(api),
            "Missing Windows time zone function {api}"
        );
    }
    // The properties group is loaded after process. Check these imports
    // here and their definitions once every service group is registered.
    ensure!(
        refs.contains("boom_java_properties_string_pool")
            && refs.contains("boom_java_property_copy")
            && refs.contains("boom_java_string_literal"),
        "Missing environment String dependency"
    );
    ensure!(
        refs.contains("boom_java_vm_properties_pool"),
        "Missing signal property dependency"
    );
    let expected: BTreeSet<_> = ids[..7]
        .iter()
        .chain(&ids[client_domains::CALLBACK_RANGE])
        .chain(&ids[super::client_signers::CALLBACKS])
        .chain([&ids[walk::CALLBACK_SLOT]])
        .chain(&ids[INIT_CALLBACKS])
        .chain(&ids[inet::CALLBACKS])
        .chain(&ids[resolver::CALLBACKS])
        .chain(&ids[netif::CALLBACKS])
        .chain(resolver::EXCEPTIONS.map(|i| &ids[i]))
        .chain(elements::NAMES.map(|i| &ids[i]))
        .map(|id| format!("boom_m{id}"))
        .collect();
    let actual: BTreeSet<_> = refs
        .iter()
        .filter(|n| {
            n.strip_prefix("boom_m")
                .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()))
        })
        .cloned()
        .collect();
    ensure!(
        actual == expected
            && ids
                .iter()
                .all(|id| link.defines(&format!("boom_m{id}_body"))
                    && link.defines(&format!("boom_trace_method{id}"))),
        "Incomplete process upcalls"
    );
    for name in refs {
        if [
            "boom_s",
            "boom_class",
            "boom_layout",
            "boom_field_map",
            "boom_t",
        ]
        .iter()
        .any(|prefix| {
            name.strip_prefix(*prefix)
                .is_some_and(|suffix| suffix.starts_with(|c: char| c.is_ascii_digit()))
        }) {
            ensure!(link.defines(name), "Unresolved VM layout {name}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn access_views_distinguish_hidden_native_and_privileged_frames() {
        assert_eq!(view_flags(0, false), 0);
        assert_eq!(view_flags(8, false), 2);
        assert_eq!(view_flags(32, false), 0);
        assert_eq!(view_flags(64, true), 5);
        assert_eq!(view_flags(8 | 64, true), 7);
    }
    #[test]
    fn seed_service_uses_the_live_heap_and_the_original_native_frame() -> Result<()> {
        assert_eq!(owner_access(SEED_OWNER)?, 0x20);
        assert_eq!(
            SEED_SPEC,
            (
                "sun/security/provider/NativeSeedGenerator",
                "nativeGenerateSeed",
                "([B)Z",
                0x10a,
                0
            )
        );
        let mut source = String::new();
        kernels(&mut source);
        source.push_str(&super::super::batch_frames::client_native_adapter(
            123,
            456,
            SEED_POOL,
            SEED_SERVICE,
            SEED_SPEC.4,
        ));
        let (module, _, _) = Symbols::new()?.module(&source);
        for line in [
            "EXTERN BCryptGenRandom:PROC",
            "EXTERN boom_heap_contains:PROC",
            "EXTERN boom_heap_ptr:BYTE",
            "EXTERN boom_trace_method123:BYTE",
            "boom_windows_seed_pool DWORD 047455357h,1,64,0",
            " lea r8,boom_windows_seed_pool",
            " jmp boom_windows_seed_generate",
            " call BCryptGenRandom",
        ] {
            assert_eq!(module.lines().filter(|l| *l == line).count(), 1, "{line}");
        }
        Ok(())
    }

    #[test]
    fn timezone_binds_string_layout_and_live_windows_queries() -> Result<()> {
        let body = timezone_data(73, 0, 10)?;
        assert!(body.contains("OFFSET wtz_string_factory,OFFSET boom_layout73\n DWORD 0,10"));
        assert!(body.contains(&format!("{ZONE_POOL} DWORD 04D5A5457h,1,48,0")));
        let (module, _, _) = Symbols::new()?.module(&body);
        for api in ZONE_IMPORTS {
            assert_eq!(module.matches(&format!("EXTERN {api}:PROC")).count(), 1);
            assert!(module.contains(&format!("call {api}\n")));
        }
        for name in [
            "boom_java_property_copy",
            "boom_java_properties_string_pool",
            "boom_layout73",
            "boom_heap_ptr",
        ] {
            assert!(module.contains(&format!("EXTERN {name}:")));
        }
        Ok(())
    }
    #[test]
    fn environment_uses_image_string_and_paired_windows_imports() -> Result<()> {
        let owner = "175a9d4b00000003".repeat(4);
        let string = "f327844200000004".repeat(4);
        let body = environment_data(73, &owner, &string)?;
        assert!(body.contains("QWORD OFFSET boom_layout73\n DWORD 73,0"));
        assert!(body.contains("cmp DWORD PTR [r12+88],73\n"));
        assert!(body.contains("QWORD 0175A9D4B00000003h,0F327844200000004h,0,0"));
        assert!(environment_data(73, "", &string).is_err());
        assert!(environment_data(73, &owner, &"0".repeat(64)).is_err());
        let (module, _, _) = Symbols::new()?.module(&body);
        for api in ENV_IMPORTS {
            assert_eq!(module.matches(&format!("EXTERN {api}:PROC")).count(), 1);
            assert_eq!(module.matches(&format!("OFFSET {api}")).count(), 1);
        }
        for name in [
            "boom_java_property_copy",
            "boom_java_properties_string_pool",
            "boom_layout73",
        ] {
            assert!(module.contains(&format!("EXTERN {name}:")));
        }
        Ok(())
    }

    #[test]
    fn signal_and_context_services_use_the_assembly_providers() -> Result<()> {
        let mut body = String::new();
        kernels(&mut body);
        let (module, _, _) = Symbols::new()?.module(&body);
        for name in [
            "boom_trace_head",
            "boom_signal_control_create",
            "boom_threads_attach",
            "boom_threads_detach",
            "boom_signal_native_query",
            "boom_windows_error_mode",
            "boom_threads_set_priority",
            "boom_monitor_notify",
            "boom_monitor_notify_all",
            "boom_signal_control_close",
        ] {
            assert_eq!(module.matches(&format!("EXTERN {name}:PROC")).count(), 1);
        }
        assert_eq!(module.matches("EXTERN GetLastError:PROC").count(), 1);
        Ok(())
    }
}
