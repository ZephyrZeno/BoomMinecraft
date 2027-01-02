//! Source bindings for the Windows x64 JNA release on the vanilla client class path.
//! The requests follow JNA_init, JNA_callback_init and Native.initIDs from the
//! same release checked by scripts/jna-dispatch-source.py and jna-init-ids-source.py.
//! Keep symbolic signatures here. The client IR supplies every ID and field offset.
use super::{
    batch_catalog::{Catalog, Header},
    client_graph::LinkInputs,
};
use crate::{files, lock::InputLock};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Cursor, Read},
};
use zip::ZipArchive;

pub(super) const OWNER: &str = "com/sun/jna/Native";
pub(super) const POINTER: &str = "com/sun/jna/Pointer";
pub(super) const FFI_TYPES: &str = "com/sun/jna/Structure$FFIType$FFITypes";
pub(super) const SOURCE: &str = "libraries/net/java/dev/jna/jna/5.14.0/jna-5.14.0.jar";
pub(super) const LOADER: &str = "vanilla-application";
const JAR_SHA: &str = "34ed1e1f27fa896bca50dbc4e99cf3732967cec387a7a0d5e3486c09673fe8c6";
const PAYLOAD: &str = "com/sun/jna/win32-x86-64/jnidispatch.dll";
pub(super) const DLL_SHA: &str = "69c45175ecfd25af023f96ac0bb2c45e6a95e3ba8a5a50ee7969ccab14825c44";
pub(super) const DLL_SIZE: usize = 254464;
pub(super) const ROUTER: &str = "boom_jna_library_service";
pub(super) const MODULE: &str = "boom_jna_dispatch_module";
const ABI: &str = "boom_jna_abi_service";
const IDS: &str = "boom_jna_init_ids_service";
pub(super) const IMPORTS: [&str; 2] = ["GetTempPathW", "BCryptHash"];
pub(super) const SPECS: [(&str, &str, &str, u16, u32); 3] = [
    (OWNER, "getNativeVersion", "()Ljava/lang/String;", 0x10a, 0),
    (OWNER, "sizeof", "(I)I", 0x10a, 1),
    (OWNER, "initIDs", "()V", 0x10a, 2),
];

pub(super) const CORE: [(&str, Option<&str>); 21] = [
    ("java/lang/Object", None),
    ("java/lang/Class", None),
    ("java/lang/reflect/Method", None),
    ("java/lang/String", None),
    ("java/nio/Buffer", None),
    ("java/nio/ByteBuffer", None),
    ("java/nio/CharBuffer", None),
    ("java/nio/ShortBuffer", None),
    ("java/nio/IntBuffer", None),
    ("java/nio/LongBuffer", None),
    ("java/nio/FloatBuffer", None),
    ("java/nio/DoubleBuffer", None),
    ("java/lang/Void", Some("V")),
    ("java/lang/Boolean", Some("Z")),
    ("java/lang/Byte", Some("B")),
    ("java/lang/Character", Some("C")),
    ("java/lang/Short", Some("S")),
    ("java/lang/Integer", Some("I")),
    ("java/lang/Long", Some("J")),
    ("java/lang/Float", Some("F")),
    ("java/lang/Double", Some("D")),
];
// Native is acquired immediately after Pointer. FFITypes has no initializer.
pub(super) const APP: [&str; 15] = [
    POINTER,
    OWNER,
    "com/sun/jna/Structure",
    "com/sun/jna/Structure$ByValue",
    "com/sun/jna/Callback",
    "com/sun/jna/CallbackReference$AttachOptions",
    "com/sun/jna/CallbackReference",
    "com/sun/jna/WString",
    "com/sun/jna/NativeMapped",
    "com/sun/jna/IntegerType",
    "com/sun/jna/PointerType",
    "com/sun/jna/JNIEnv",
    "com/sun/jna/Native$ffi_callback",
    "com/sun/jna/FromNativeConverter",
    FFI_TYPES,
];
pub(super) type Member = (&'static str, &'static str, &'static str, u16);
pub(super) const CORE_METHODS: [Member; 32] = [
    ("java/lang/Long", "<init>", "(J)V", 0x1),
    ("java/lang/Integer", "<init>", "(I)V", 0x1),
    ("java/lang/Short", "<init>", "(S)V", 0x1),
    ("java/lang/Character", "<init>", "(C)V", 0x1),
    ("java/lang/Byte", "<init>", "(B)V", 0x1),
    ("java/lang/Boolean", "<init>", "(Z)V", 0x1),
    ("java/lang/Float", "<init>", "(F)V", 0x1),
    ("java/lang/Double", "<init>", "(D)V", 0x1),
    (
        "java/lang/Class",
        "getComponentType",
        "()Ljava/lang/Class;",
        0x1,
    ),
    ("java/lang/Object", "toString", "()Ljava/lang/String;", 0x1),
    ("java/lang/String", "getBytes", "()[B", 0x1),
    (
        "java/lang/String",
        "getBytes",
        "(Ljava/lang/String;)[B",
        0x1,
    ),
    ("java/lang/String", "toCharArray", "()[C", 0x1),
    ("java/lang/String", "<init>", "([B)V", 0x1),
    ("java/lang/String", "<init>", "([BLjava/lang/String;)V", 0x1),
    (
        "java/lang/reflect/Method",
        "getParameterTypes",
        "()[Ljava/lang/Class;",
        0x1,
    ),
    (
        "java/lang/reflect/Method",
        "getReturnType",
        "()Ljava/lang/Class;",
        0x1,
    ),
    ("java/nio/Buffer", "position", "()I", 0x11),
    ("java/nio/ByteBuffer", "array", "()[B", 0x11),
    ("java/nio/ByteBuffer", "arrayOffset", "()I", 0x11),
    ("java/nio/CharBuffer", "array", "()[C", 0x11),
    ("java/nio/CharBuffer", "arrayOffset", "()I", 0x11),
    ("java/nio/ShortBuffer", "array", "()[S", 0x11),
    ("java/nio/ShortBuffer", "arrayOffset", "()I", 0x11),
    ("java/nio/IntBuffer", "array", "()[I", 0x11),
    ("java/nio/IntBuffer", "arrayOffset", "()I", 0x11),
    ("java/nio/LongBuffer", "array", "()[J", 0x11),
    ("java/nio/LongBuffer", "arrayOffset", "()I", 0x11),
    ("java/nio/FloatBuffer", "array", "()[F", 0x11),
    ("java/nio/FloatBuffer", "arrayOffset", "()I", 0x11),
    ("java/nio/DoubleBuffer", "array", "()[D", 0x11),
    ("java/nio/DoubleBuffer", "arrayOffset", "()I", 0x11),
];
pub(super) const APP_METHODS: [Member; 19] = [
    (POINTER, "<init>", "(J)V", 0x1),
    (
        "com/sun/jna/Structure",
        "getTypeInfo",
        "()Lcom/sun/jna/Pointer;",
        0x0,
    ),
    ("com/sun/jna/Structure", "autoRead", "()V", 0x1),
    ("com/sun/jna/Structure", "autoWrite", "()V", 0x1),
    (
        "com/sun/jna/NativeMapped",
        "toNative",
        "()Ljava/lang/Object;",
        0x401,
    ),
    (
        "com/sun/jna/WString",
        "<init>",
        "(Ljava/lang/String;)V",
        0x1,
    ),
    ("com/sun/jna/Native$ffi_callback", "invoke", "(JJJ)V", 0x401),
    (
        "com/sun/jna/FromNativeConverter",
        "nativeType",
        "()Ljava/lang/Class;",
        0x401,
    ),
    (OWNER, "dispose", "()V", 0xa),
    (
        OWNER,
        "fromNative",
        "(Ljava/lang/Class;Ljava/lang/Object;)Lcom/sun/jna/NativeMapped;",
        0xa,
    ),
    (
        OWNER,
        "fromNative",
        "(Ljava/lang/reflect/Method;Ljava/lang/Object;)Lcom/sun/jna/NativeMapped;",
        0xa,
    ),
    (
        OWNER,
        "nativeType",
        "(Ljava/lang/Class;)Ljava/lang/Class;",
        0xa,
    ),
    (
        OWNER,
        "toNative",
        "(Lcom/sun/jna/ToNativeConverter;Ljava/lang/Object;)Ljava/lang/Object;",
        0xa,
    ),
    (
        OWNER,
        "fromNative",
        "(Lcom/sun/jna/FromNativeConverter;Ljava/lang/Object;Ljava/lang/reflect/Method;)Ljava/lang/Object;",
        0xa,
    ),
    (
        "com/sun/jna/Structure",
        "newInstance",
        "(Ljava/lang/Class;J)Lcom/sun/jna/Structure;",
        0xa,
    ),
    (
        "com/sun/jna/CallbackReference",
        "getCallback",
        "(Ljava/lang/Class;Lcom/sun/jna/Pointer;Z)Lcom/sun/jna/Callback;",
        0xa,
    ),
    (
        "com/sun/jna/CallbackReference",
        "getFunctionPointer",
        "(Lcom/sun/jna/Callback;Z)Lcom/sun/jna/Pointer;",
        0xa,
    ),
    (
        "com/sun/jna/CallbackReference",
        "getNativeString",
        "(Ljava/lang/Object;Z)Lcom/sun/jna/Pointer;",
        0xa,
    ),
    (
        "com/sun/jna/CallbackReference",
        "initializeThread",
        "(Lcom/sun/jna/Callback;Lcom/sun/jna/CallbackReference$AttachOptions;)Ljava/lang/ThreadGroup;",
        0xa,
    ),
];
pub(super) const SUPPORT: [Member; 2] = [
    (
        "java/lang/System",
        "getProperty",
        "(Ljava/lang/String;)Ljava/lang/String;",
        0x9,
    ),
    (
        "java/lang/IllegalArgumentException",
        "<init>",
        "(Ljava/lang/String;)V",
        0x1,
    ),
];
pub(super) const CORE_FIELDS: [Member; 8] = [
    ("java/lang/Boolean", "value", "Z", 0x12),
    ("java/lang/Byte", "value", "B", 0x12),
    ("java/lang/Short", "value", "S", 0x12),
    ("java/lang/Character", "value", "C", 0x12),
    ("java/lang/Integer", "value", "I", 0x12),
    ("java/lang/Long", "value", "J", 0x12),
    ("java/lang/Float", "value", "F", 0x12),
    ("java/lang/Double", "value", "D", 0x12),
];
pub(super) const APP_FIELDS: [Member; 5] = [
    (POINTER, "peer", "J", 0x4),
    (
        "com/sun/jna/Structure",
        "memory",
        "Lcom/sun/jna/Pointer;",
        0x2,
    ),
    ("com/sun/jna/Structure", "typeInfo", "J", 0x2),
    ("com/sun/jna/IntegerType", "value", "J", 0x2),
    (
        "com/sun/jna/PointerType",
        "pointer",
        "Lcom/sun/jna/Pointer;",
        0x2,
    ),
];
pub(super) const SIZES: [(&str, u8); 6] = [
    ("POINTER_SIZE", 8),
    ("LONG_SIZE", 4),
    ("WCHAR_SIZE", 2),
    ("SIZE_T_SIZE", 8),
    ("BOOL_SIZE", 1),
    ("LONG_DOUBLE_SIZE", 8),
];

pub(super) fn application(name: &str) -> bool {
    name.starts_with("com/sun/jna/") && APP.contains(&name)
}
pub(super) fn owners() -> impl Iterator<Item = &'static str> {
    CORE.map(|r| r.0)
        .into_iter()
        .chain(APP)
        .chain(SUPPORT.map(|m| m.0))
}
pub(super) fn class(c: &Catalog, name: &str) -> Result<usize> {
    if !application(name) {
        return super::client_process::java(c, name);
    }
    let id = c.lookup(LOADER, name)?;
    let n = &c.nodes[id];
    ensure!(
        n.origin.loader == LOADER
            && n.origin.source_id == SOURCE
            && n.origin.generated.is_none()
            && n.key.name == name,
        "Wrong JNA class origin for {name}"
    );
    Ok(id)
}

pub(super) fn service(name: &str, desc: &str, op: u32) -> Result<(&'static str, &'static str)> {
    ensure!(
        SPECS.iter().any(|r| (r.1, r.2, r.4) == (name, desc, op)),
        "Unexpected JNA native signature"
    );
    Ok((MODULE, if op == 2 { IDS } else { ABI }))
}

fn requests() -> impl Iterator<Item = Member> {
    CORE_METHODS.into_iter().chain(APP_METHODS).chain(SUPPORT)
}

fn declared(h: &Header, member: Member) -> Result<usize> {
    let (owner, name, desc, flags) = member;
    let mut found = h
        .methods
        .iter()
        .filter(|m| m.name == name && m.descriptor == desc);
    let m = found
        .next()
        .with_context(|| format!("Missing JNA dependency {owner}.{name}{desc}"))?;
    ensure!(
        owner == h.name
            && found.next().is_none()
            && m.access == flags
            && m.code_sha256.is_some() == (flags & 0x400 == 0),
        "Changed JNA dependency {owner}.{name}{desc}"
    );
    Ok(m.id)
}

// These callbacks and class initializers have no direct Java caller. Resolve
// them before graph expansion, leaving abstract IDs without a code target.
pub(super) struct Scan {
    pending: BTreeMap<&'static str, Option<String>>,
    methods: BTreeSet<usize>,
}
impl Scan {
    pub(super) fn new(input: &InputLock) -> Result<Self> {
        let file = input.file(SOURCE)?;
        ensure!(
            file.role == "library"
                && file.digest.sha256 == JAR_SHA
                && input
                    .classpath
                    .iter()
                    .filter(|id| id.as_str() == SOURCE)
                    .count()
                    == 1,
            "Expected locked JNA 5.14.0 library"
        );
        let bytes = std::fs::read(&file.path)?;
        ensure!(
            files::digest_bytes(&bytes) == file.digest,
            "JNA input differs from the lock"
        );
        let mut jar = ZipArchive::new(Cursor::new(bytes))?;
        let mut member = |name: &str| -> Result<_> {
            let mut buf = Vec::new();
            jar.by_name(name)?.read_to_end(&mut buf)?;
            Ok(files::digest_bytes(&buf))
        };
        let dll = member(PAYLOAD)?;
        ensure!(
            dll.size == DLL_SIZE as u64 && dll.sha256 == DLL_SHA,
            "Changed JNA Windows x64 resource"
        );
        let mut pending = BTreeMap::new();
        for name in owners() {
            let digest = if application(name) {
                Some(member(&format!("{name}.class"))?.sha256)
            } else {
                None
            };
            ensure!(
                pending.insert(name, digest).is_none(),
                "Duplicate JNA class"
            );
        }
        Ok(Self {
            pending,
            methods: BTreeSet::new(),
        })
    }

    pub(super) fn capture(&mut self, h: &Header) -> Result<()> {
        let Some(digest) = self.pending.remove(h.name.as_str()) else {
            return Ok(());
        };
        let trusted = if let Some(hash) = digest {
            h.origin.loader == LOADER && h.origin.source_id == SOURCE && hash == h.origin.sha256
        } else {
            h.origin.loader == "bootstrap" && h.origin.source_id == "jdk:java.base"
        };
        ensure!(
            trusted && h.origin.generated.is_none() && h.diagnostic.is_none(),
            "Wrong JNA dependency origin for {}",
            h.name
        );
        for spec in requests().filter(|r| r.0 == h.name) {
            let id = declared(h, spec)?;
            if spec.3 & 0x400 == 0 {
                ensure!(self.methods.insert(id), "Repeated JNA callback");
            }
        }
        if application(&h.name) {
            for init in h.methods.iter().filter(|m| m.name == "<clinit>") {
                ensure!(
                    h.name != FFI_TYPES
                        && init.access == 8
                        && init.descriptor == "()V"
                        && init.code_sha256.is_some()
                        && self.methods.insert(init.id),
                    "Invalid JNA class initializer"
                );
            }
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Result<BTreeSet<usize>> {
        ensure!(
            self.pending.is_empty(),
            "Missing JNA dependency {:?}",
            self.pending.keys()
        );
        Ok(self.methods)
    }
}

pub(super) fn verify(
    link: &LinkInputs,
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    headers: &BTreeMap<&str, Header>,
) -> Result<()> {
    for symbol in [MODULE, ABI, IDS, ROUTER] {
        ensure!(defs.contains(symbol), "Missing JNA service {symbol}");
    }
    for symbol in IMPORTS.into_iter().chain([
        "GetFileInformationByHandle",
        "ReadFile",
        "GetFileType",
        "boom_java_class_roots",
        "boom_java_class_load",
        "boom_java_property_copy",
    ]) {
        ensure!(refs.contains(symbol), "Missing JNA import {symbol}");
    }
    for spec in requests() {
        let uid = declared(&headers[spec.0], spec)?;
        let symbol = format!("boom_m{uid}");
        if spec.3 & 0x400 != 0 {
            ensure!(!refs.contains(&symbol), "JNA abstract method has a target");
        } else {
            ensure!(
                refs.contains(&symbol) && link.defines(&format!("{symbol}_body")),
                "Unlinked JNA callback {}.{}",
                spec.0,
                spec.1
            );
        }
    }
    for (name, primitive) in CORE.into_iter().chain(APP.map(|n| (n, None))) {
        let h = &headers[name];
        let id = h.class_id;
        ensure!(
            refs.contains(&format!("boom_class{id}")),
            "Missing JNA Class root for {name}"
        );
        if application(name) {
            for init in h.methods.iter().filter(|m| m.name == "<clinit>") {
                ensure!(
                    link.defines(&format!("boom_m{}_body", init.id)),
                    "Missing JNA initializer for {name}"
                );
            }
        }
        for (i, f) in h.fields.iter().enumerate() {
            if (name == FFI_TYPES && f.name.starts_with("ffi_type_"))
                || (name == OWNER && SIZES.iter().any(|r| r.0 == f.name))
                || (primitive.is_some() && f.name == "TYPE")
            {
                let symbol = format!("boom_s{id}_{i}");
                ensure!(
                    refs.contains(&symbol) && link.defines(&symbol),
                    "Missing JNA static cell {symbol}"
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{batch_catalog::MethodHeader, client_bootstrap, client_lookup};
    use super::*;
    fn header(owner: &str, uid: usize, name: &str, desc: &str, access: u16) -> Header {
        Header {
            schema: 1,
            class_id: 13,
            origin: crate::bytecode::ClassOrigin {
                loader: LOADER.into(),
                binary_name: owner.replace('/', "."),
                source_id: SOURCE.into(),
                jar_entry: format!("{owner}.class"),
                java_class_major: 52,
                sha256: "1".repeat(64),
                generated: None,
            },
            name: owner.into(),
            access: 0x21,
            superclass: "java/lang/Object".into(),
            interfaces: vec![],
            fields: vec![],
            nest_host: None,
            nest_members: None,
            diagnostic: None,
            constants: Default::default(),
            methods: vec![MethodHeader {
                id: uid,
                name: name.into(),
                descriptor: desc.into(),
                access,
                code_sha256: (access & 0x400 == 0).then(|| "body".into()),
            }],
        }
    }
    fn scan(name: &'static str) -> Scan {
        Scan {
            pending: BTreeMap::from([(name, Some("1".repeat(64)))]),
            methods: BTreeSet::new(),
        }
    }
    #[test]
    fn pointer_constructor_requires_the_pinned_application_class() -> Result<()> {
        let mut h = header(POINTER, 42, "<init>", "(J)V", 1);
        let mut s = scan(POINTER);
        s.capture(&h)?;
        assert_eq!(s.finish()?, BTreeSet::from([42]));
        assert!(scan(POINTER).finish().is_err());
        h.origin.loader = "bootstrap".into();
        assert!(scan(POINTER).capture(&h).is_err());
        h.origin.loader = LOADER.into();
        h.origin.sha256 = "2".repeat(64);
        assert!(scan(POINTER).capture(&h).is_err());
        h.origin.sha256 = "1".repeat(64);
        h.origin.source_id = "another.jar".into();
        assert!(scan(POINTER).capture(&h).is_err());
        h.origin.source_id = SOURCE.into();
        h.methods[0].descriptor = "(I)V".into();
        assert!(scan(POINTER).capture(&h).is_err());
        Ok(())
    }
    #[test]
    fn abstract_ids_have_no_method_body_or_graph_root() -> Result<()> {
        let owner = "com/sun/jna/NativeMapped";
        let mut h = header(owner, 41, "toNative", "()Ljava/lang/Object;", 0x401);
        let mut s = scan(owner);
        s.capture(&h)?;
        assert!(s.finish()?.is_empty());
        h.methods[0].code_sha256 = Some("body".into());
        assert!(scan(owner).capture(&h).is_err());
        let f = header(FFI_TYPES, 42, "<clinit>", "()V", 8);
        assert!(scan(FFI_TYPES).capture(&f).is_err());
        Ok(())
    }
    #[test]
    fn only_the_three_native_signatures_can_enter_the_module() -> Result<()> {
        assert_eq!(client_bootstrap::service_loader(OWNER), LOADER);
        assert_eq!(client_bootstrap::service_source(OWNER), SOURCE);
        for other in ["com/sun/jna/Other", "java/lang/System"] {
            assert_eq!(client_bootstrap::service_loader(other), "bootstrap");
            assert_eq!(client_bootstrap::service_source(other), "jdk:java.base");
        }
        for (_, name, desc, flags, op) in SPECS {
            assert_eq!(flags, 0x10a);
            assert_eq!(
                service(name, desc, op)?,
                (MODULE, if name == "initIDs" { IDS } else { ABI })
            );
            assert!(service(name, desc, (op + 1) % 3).is_err());
            assert!(service(name, "()I", op).is_err());
        }
        assert!(service("load", "()V", 2).is_err());
        assert_eq!(owners().collect::<BTreeSet<_>>().len(), 38);
        assert_eq!(requests().collect::<BTreeSet<_>>().len(), 53);
        Ok(())
    }
    #[test]
    fn callbacks_extend_the_graph_after_existing_java_roots_only_once() {
        let mut lookup = client_lookup::Roots::default();
        lookup.jna_methods = BTreeSet::from([3, 5, 6]);
        lookup.random_constructors.insert(3, 1);
        let mut seen = BTreeSet::from([0, 6]);
        let mut needed = BTreeSet::new();
        lookup.extend(&mut needed, &mut seen);
        assert_eq!(std::mem::take(&mut needed), BTreeSet::from([3]));
        lookup.extend(&mut needed, &mut seen);
        assert_eq!(std::mem::take(&mut needed), BTreeSet::from([5]));
        lookup.extend(&mut needed, &mut seen);
        assert!(needed.is_empty());
    }
}
