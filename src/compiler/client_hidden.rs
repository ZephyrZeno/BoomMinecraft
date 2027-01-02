//! Ordered AOT candidates for JDK hidden classes and named proxies.
//! Only a matching defineClass0 or defineClass1 can publish a Class at runtime.
use super::{
    batch_catalog::Catalog,
    classfile::ClassFile,
    client_graph::LinkInputs,
    client_injected as injected, client_lookup, client_natives, client_proxy as proxy,
    client_reflection::{member, offset},
    client_service_lambda as service, client_species as species,
    original_replay::ReplaySession,
    symbolic::JavaType,
    translation_ir::{self, Store},
};
use crate::{
    bytecode::{ClassOrigin, GeneratedOrigin},
    files::{self, FileDigest},
    jdk,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    fs,
    path::{Path, PathBuf},
};

pub(super) const GENERATOR: &str = "jdk-lambda-form";
pub(super) const SOURCE: &str = "boom:lambda-form-v1";
pub(super) const HOST: &str = "java/lang/invoke/LambdaForm";
const MH: &str = "java/lang/invoke/LambdaForm$MH";
const DMH: &str = "java/lang/invoke/LambdaForm$DMH";
const BMH: &str = "java/lang/invoke/LambdaForm$BMH";
const SPECIES_L: &str = "java/lang/invoke/BoundMethodHandle$Species_L";
const LOADER: &str = "java/lang/ClassLoader";
const NATIVE: &str = "(Ljava/lang/ClassLoader;Ljava/lang/Class;Ljava/lang/String;[BIILjava/security/ProtectionDomain;ZILjava/lang/Object;)Ljava/lang/Class;";
const CHAIN: [(&str, &str, &str, u16); 4] = [
    (
        "java/lang/System$2",
        "defineClass",
        "(Ljava/lang/ClassLoader;Ljava/lang/Class;Ljava/lang/String;[BLjava/security/ProtectionDomain;ZILjava/lang/Object;)Ljava/lang/Class;",
        1,
    ),
    (
        "java/lang/invoke/MethodHandles$Lookup$ClassDefiner",
        "defineClass",
        "(ZLjava/lang/Object;)Ljava/lang/Class;",
        0,
    ),
    (
        "java/lang/invoke/InvokerBytecodeGenerator",
        "loadMethod",
        "([B)Ljava/lang/invoke/MemberName;",
        2,
    ),
    (
        "java/lang/invoke/InvokerBytecodeGenerator",
        "generateCustomizedCode",
        "(Ljava/lang/invoke/LambdaForm;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MemberName;",
        8,
    ),
];
// Each group of 32 definitions owns a matched/initialized DWORD pair.
// Even byte-identical definitions need separate mirrors and static storage.
pub(super) const LIMIT: usize = 256;
pub(super) const MAX_CLASS: usize = 65535;
pub(super) const MAGIC: [u8; 4] = *b"HFM2";
const WORDS: usize = LIMIT.div_ceil(32);
pub(super) const TRAILER: usize = 8 + 8 * WORDS;

fn slot_bit(i: usize) -> u32 {
    1u32 << (i % 32)
}
const KERNEL: &str = include_str!("../../native/kernels/client_hidden.asm.inc");

pub(super) fn alias(site: u16) -> String {
    format!("{HOST}$$BoomHidden{site:04x}")
}

pub(super) fn native(c: &Catalog) -> Result<(usize, usize)> {
    member(c, LOADER, "defineClass0", NATIVE, 0x108)
}

pub(super) fn data_map(c: &Catalog) -> Result<usize> {
    let class = c.lookup("bootstrap", "java/lang/Class")?;
    let fields = &c.nodes[class].fields;
    let slot = fields
        .iter()
        .position(|f| {
            f.name == "classData" && f.descriptor == "Ljava/lang/Object;" && f.access == 0x82
        })
        .context("Missing Class.classData")?;
    Ok(c.nodes[..class]
        .iter()
        .map(|n| n.fields.len())
        .sum::<usize>()
        + slot)
}

#[path = "client_collector.rs"]
mod collector;

// Short, indexed and wide encodings must address the same locals.
fn local(op: &super::symbolic::Instruction, base: u8, short: u8, index: usize) -> bool {
    let opcode = op.effective_opcode();
    (opcode == base || (short..short + 4).contains(&opcode))
        && op.operand == super::symbolic::Operand::Local(index as u16)
}

// Preserve the original JDK lookup. Direct handles need a MemberName,
// delegates call getTarget and bound reinvokers read Species_L.argL0.
fn forwarding_form(class: &ClassFile) -> Result<()> {
    use super::symbolic::{MethodType, decode_stream};
    const MEMBER: &str = "java/lang/invoke/MemberName";
    const DELEGATING: &str = "java/lang/invoke/DelegatingMethodHandle";
    const HANDLE: &str = "java/lang/invoke/MethodHandle";
    let method = &class.methods[0];
    let (link, instance, receiver_type) = match (class.name.as_str(), method.name.as_str()) {
        (MH, "delegate") => ("invokeBasic", false, Some(DELEGATING)),
        (BMH, "reinvoke") => ("invokeBasic", false, Some(SPECIES_L)),
        (DMH, "invokeStatic" | "invokeStaticInit") => ("linkToStatic", false, None),
        (DMH, "invokeSpecial") => ("linkToSpecial", true, None),
        (DMH, "invokeVirtual") => ("linkToVirtual", true, None),
        (DMH, "invokeInterface") => ("linkToInterface", true, None),
        _ => anyhow::bail!("Unknown forwarding LambdaForm"),
    };
    let code = method.code.as_ref().context("No forwarding form code")?;
    let sig = MethodType::parse(&method.descriptor)?;
    let object = JavaType::Object("java/lang/Object".into());
    let slots = sig.parameter_slots();
    ensure!(
        sig.parameters.first() == Some(&object)
            && (!instance || sig.parameters.get(1) == Some(&object))
            && usize::from(code.max_locals) > slots
            && usize::from(code.max_stack) >= slots.max(sig.result.slots())
            && code.handlers.is_empty(),
        "Invalid forwarding form signature or frame"
    );
    let instructions = decode_stream(&code.bytes)?;
    let (handle, get, save, load, cast, args, call, ret) = if let Some(expected) = receiver_type {
        let [
            handle,
            receiver,
            get,
            save,
            load,
            cast,
            args @ ..,
            call,
            ret,
        ] = instructions.as_slice()
        else {
            anyhow::bail!("Incomplete invokeBasic form")
        };
        ensure!(
            receiver.opcode == 0xc0
                && class.constant_class(receiver.constant().context("Missing receiver cast")?)?
                    == expected,
            "Different invokeBasic receiver"
        );
        (handle, get, save, load, cast, args, call, ret)
    } else {
        let [handle, get, save, args @ .., load, cast, call, ret] = instructions.as_slice() else {
            anyhow::bail!("Incomplete direct form")
        };
        (handle, get, save, load, cast, args, call, ret)
    };
    // Some interface forms run DirectMethodHandle.checkReceiver before
    // invoking the selected member. The checked object occupies a separate
    // local after the MemberName, even when the return value is category two.
    let checked = link == "linkToInterface" && args.len() != sig.parameters.len() - 1;
    let (args, first) = if checked {
        let [
            this,
            direct,
            dup,
            narrow,
            receiver,
            check,
            store,
            reload,
            tail @ ..,
        ] = args
        else {
            anyhow::bail!("Incomplete interface receiver check")
        };
        let direct_type = "java/lang/invoke/DirectMethodHandle";
        ensure!(
            usize::from(code.max_locals) > slots + 1
                && local(this, 0x19, 0x2a, 0)
                && direct.opcode == 0xc0
                && class
                    .constant_class(direct.constant().context("Missing direct handle cast")?)?
                    == direct_type
                && dup.opcode == 0x59
                && local(narrow, 0x3a, 0x4b, 0)
                && local(receiver, 0x19, 0x2a, 1)
                && check.opcode == 0xb6
                && class.method_reference(check.constant().context("Missing receiver check")?)?
                    == (
                        direct_type.into(),
                        "checkReceiver".into(),
                        "(Ljava/lang/Object;)Ljava/lang/Object;".into()
                    )
                && local(store, 0x3a, 0x4b, slots + 1)
                && local(reload, 0x19, 0x2a, slots + 1),
            "Invalid interface receiver check"
        );
        (tail, 2)
    } else {
        (args, 1)
    };
    let bound = class.name == BMH;
    let (invocation, target_type) = if receiver_type.is_some() {
        (0xb6, HANDLE)
    } else {
        (0xb8, MEMBER)
    };
    let lookup = if bound { 0xb4 } else { invocation };
    ensure!(
        local(handle, 0x19, 0x2a, 0)
            && get.opcode == lookup
            && local(save, 0x3a, 0x4b, slots)
            && args.len() + first == sig.parameters.len()
            && local(load, 0x19, 0x2a, slots)
            && cast.opcode == 0xc0
            && class.constant_class(cast.constant().context("Missing target cast")?)?
                == target_type
            && call.opcode == invocation,
        "Invalid LambdaForm forwarding sequence"
    );
    let constant = get.constant().context("No target lookup")?;
    let (owner, name, desc) = if bound {
        class.field_reference(constant)?
    } else {
        class.method_reference(constant)?
    };
    let expected = if bound {
        (SPECIES_L, "argL0", "Ljava/lang/Object;")
    } else if receiver_type.is_some() {
        (DELEGATING, "getTarget", "()Ljava/lang/invoke/MethodHandle;")
    } else {
        let getter = if method.name == "invokeStaticInit" {
            "internalMemberNameEnsureInit"
        } else {
            "internalMemberName"
        };
        (
            "java/lang/invoke/DirectMethodHandle",
            getter,
            "(Ljava/lang/Object;)Ljava/lang/Object;",
        )
    };
    ensure!(
        (owner.as_str(), name.as_str(), desc.as_str()) == expected,
        "Different form target lookup"
    );
    // JDK basic signatures reduce subword primitives to int and any
    // reference to Object. Long and double consume two local slots.
    let kind = |ty: &JavaType| -> Result<u8> {
        Ok(match ty {
            JavaType::Int => 0,
            JavaType::Long => 1,
            JavaType::Float => 2,
            JavaType::Double => 3,
            v if *v == object => 4,
            JavaType::Void => 5,
            _ => anyhow::bail!("Non-basic forwarding type"),
        })
    };
    let mut index = first;
    for (op, ty) in args.iter().zip(&sig.parameters[first..]) {
        let k = kind(ty)?;
        ensure!(
            local(op, 0x15 + k, 0x1a + 4 * k, index),
            "Wrong forwarding argument at local {index}"
        );
        index += ty.slots();
    }
    let (owner, name, desc) =
        class.method_reference(call.constant().context("No forwarding call")?)?;
    let mut forwarded = MethodType::parse(&desc)?;
    if receiver_type.is_none() {
        ensure!(
            forwarded.parameters.pop() == Some(JavaType::Object(MEMBER.into())),
            "Missing direct MemberName"
        );
    }
    ensure!(
        owner == HANDLE
            && name == link
            && forwarded.parameters == sig.parameters[1..]
            && forwarded.result == sig.result
            && ret.opcode == 0xac + kind(&sig.result)?,
        "Different forwarding call or result"
    );
    Ok(())
}

// The profile owns one LambdaForm class-data constant and its original
// initializer. Reject alternate initialization protocols before reserving IDs.
fn parse(bytes: &[u8]) -> Result<ClassFile> {
    ensure!(
        (16..=MAX_CLASS).contains(&bytes.len()),
        "Invalid hidden class size"
    );
    let class = ClassFile::parse(bytes)?;
    ensure!(
        class.major == 65
            && class.access == 0x30
            && class.super_name == "java/lang/Object"
            && matches!(class.name.as_str(), MH | DMH | BMH)
            && class.nest_host.is_none()
            && class.nest_members.is_none()
            && class.interface_names.is_empty()
            && class.field_info.len() == 1
            && class.methods.len() == 2,
        "Unsupported hidden class profile"
    );
    let f = &class.field_info[0];
    let m = &class.methods[0];
    let init = &class.methods[1];
    ensure!(
        f.name == "_D_0"
            && f.descriptor == "Ljava/lang/invoke/LambdaForm;"
            && f.access == 0x18
            && f.constant_value.is_none()
            && m.access == 8
            && m.code.is_some()
            && init.name == "<clinit>"
            && init.descriptor == "()V"
            && init.access == 8,
        "Unsupported LambdaForm members"
    );
    match (class.name.as_str(), m.name.as_str()) {
        (MH, "invoke") => {}
        (MH, "collector") => collector::verify(&class)?,
        _ => forwarding_form(&class)?,
    }
    let init_code = init.code.as_ref().context("No LambdaForm initializer")?;
    ensure!(
        init_code.handlers.is_empty(),
        "Unexpected class-data handler"
    );
    let code = &init_code.bytes;
    let [0x12, this, 0xb8, a, b, 0xc0, c, d, 0xb3, e, g, 0xb1] = code.as_slice() else {
        anyhow::bail!("Unsupported LambdaForm initializer")
    };
    ensure!(
        class.constant_class(u16::from(*this))? == class.name
            && class.method_reference(u16::from_be_bytes([*a, *b]))?
                == (
                    "java/lang/invoke/MethodHandles".into(),
                    "classData".into(),
                    "(Ljava/lang/Class;)Ljava/lang/Object;".into()
                )
            && class.constant_class(u16::from_be_bytes([*c, *d]))? == HOST
            && class.field_reference(u16::from_be_bytes([*e, *g]))?
                == (class.name.clone(), f.name.clone(), f.descriptor.clone()),
        "Different LambdaForm class-data binding"
    );
    Ok(class)
}

// LambdaForms retain their raw Classfile on disk. An injected definition
// includes its lookup class ID, even when another host uses identical bytes.
fn decode(bytes: &[u8]) -> Result<(Option<usize>, &[u8], ClassFile)> {
    ensure!(bytes.len() <= MAX_CLASS, "Oversized hidden class request");
    if species::tagged(bytes) {
        let (_, raw, class) = species::parse(bytes)?;
        Ok((None, raw, class))
    } else if proxy::tagged(bytes) {
        let (_, raw, class) = proxy::Entry::parse(bytes)?;
        Ok((None, raw, class))
    } else if service::tagged(bytes) {
        let (host, raw) = injected::split(bytes)?;
        Ok((Some(host), raw, service::parse(raw)?))
    } else if injected::tagged(bytes) {
        let (host, raw) = injected::split(bytes)?;
        Ok((Some(host), raw, injected::parse(raw)?))
    } else {
        Ok((None, bytes, parse(bytes)?))
    }
}

#[derive(Clone, Default)]
pub(super) struct Sources {
    pub directory: PathBuf,
    pub bytes: Vec<Vec<u8>>,
}
impl Sources {
    pub(super) fn read(root: &Path, identity: &str) -> Result<Self> {
        ensure!(
            identity.len() == 64 && identity.bytes().all(|b| b.is_ascii_hexdigit()),
            "Invalid client IR identity"
        );
        Self::read_directory(root.join(".boom/cache/client-forms").join(identity))
    }

    fn read_directory(directory: PathBuf) -> Result<Self> {
        let mut result = Self {
            directory,
            bytes: vec![],
        };
        if !result.directory.try_exists()? {
            return Ok(result);
        }
        jdk::plain_chain(&result.directory)?;
        let mut paths = vec![];
        for entry in fs::read_dir(&result.directory)? {
            let path = entry?.path();
            if path.extension().is_some_and(|v| {
                v == "class" || v == "bind" || v == "service" || v == "proxy" || v == "species"
            }) {
                ensure!(paths.len() < LIMIT, "Too many hidden sources");
                paths.push(path);
            }
        }
        // Keep the original two-digit filenames. Lexicographic order puts
        // slot 100 before slot 11. The exact slot and digest are checked below.
        paths.sort_by_key(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .and_then(|s| s.split_once('-'))
                .and_then(|(prefix, _)| prefix.parse::<usize>().ok())
        });
        for (i, path) in paths.iter().enumerate() {
            jdk::plain_chain(path)?;
            let stat = path.metadata()?;
            ensure!(
                stat.is_file() && stat.len() <= MAX_CLASS as u64,
                "Invalid hidden class file"
            );
            let bytes = fs::read(path)?;
            ensure!(
                *path == result.path(i, &bytes),
                "Changed hidden source or slot"
            );
            decode(&bytes)?;
            result.bytes.push(bytes);
        }
        Ok(result)
    }
    fn path(&self, i: usize, bytes: &[u8]) -> PathBuf {
        let ext = if species::tagged(bytes) {
            "species"
        } else if proxy::tagged(bytes) {
            "proxy"
        } else if service::tagged(bytes) {
            "service"
        } else if injected::tagged(bytes) {
            "bind"
        } else {
            "class"
        };
        self.directory.join(format!(
            "{i:02}-{}.{ext}",
            files::digest_bytes(bytes).sha256
        ))
    }
    pub(super) fn fingerprints(&self) -> Vec<FileDigest> {
        self.bytes.iter().map(|v| files::digest_bytes(v)).collect()
    }
    fn append(&self, bytes: &[u8]) -> Result<()> {
        decode(bytes)?;
        let i = self.bytes.len();
        ensure!(i < LIMIT, "No free hidden identities");
        fs::create_dir_all(&self.directory)?;
        jdk::plain_chain(&self.directory)?;
        let path = self.path(i, bytes);
        let mut tmp = tempfile::NamedTempFile::new_in(&self.directory)?;
        std::io::Write::write_all(&mut tmp, bytes)?;
        tmp.persist_noclobber(&path)
            .context("Hidden source changed during startup")?;
        Ok(())
    }

    pub(super) fn install(&self, session: &mut ReplaySession<'_>) -> Result<Plan> {
        let c = session.catalog();
        let host = c.lookup("bootstrap", HOST)?;
        let owner = &c.nodes[host].origin;
        ensure!(
            owner.source_id == "jdk:java.base" && owner.generated.is_none(),
            "Invalid LambdaForm host"
        );
        let base = c.nodes.len();
        let first = c.methods;
        let mut next = first;
        let mut chain = [(0, 0); 4];
        for (pair, (class, name, sig, access)) in chain.iter_mut().zip(CHAIN) {
            *pair = member(c, class, name, sig, access)?;
        }
        let mut species = species::Plan::read(c, &chain)?;
        let mut proxies = proxy::Plan::read(session)?;
        let mut forms = Vec::new();
        let mut invokers = BTreeMap::new();
        for (i, bytes) in self.bytes.iter().enumerate() {
            let site = u16::try_from(i + 1)?;
            if proxy::tagged(bytes) || species::tagged(bytes) {
                // Named definitions keep their binary name and real parent.
                let (raw, source, owner, loader, generator, source_id, jar_entry) =
                    if species::tagged(bytes) {
                        let (entry, raw, source) = species::parse(bytes)?;
                        species.entries.insert(i, entry);
                        (
                            raw,
                            source,
                            &c.nodes[species.host],
                            "bootstrap",
                            species::GENERATOR,
                            species::SOURCE,
                            format!("species/{site}.class"),
                        )
                    } else {
                        let (entry, raw, source) = proxy::Entry::parse(bytes)?;
                        let profile = (
                            raw,
                            source,
                            &c.nodes[proxies.chain[1].0],
                            entry.loader_name(),
                            proxy::GENERATOR,
                            proxy::SOURCE,
                            format!("proxy/{}/{site}.class", entry.module),
                        );
                        proxies.entries.insert(i, entry);
                        profile
                    };
                let origin = ClassOrigin {
                    loader: loader.into(),
                    binary_name: source.name.replace('/', "."),
                    source_id: source_id.into(),
                    jar_entry,
                    java_class_major: source.major,
                    sha256: files::digest_bytes(raw).sha256,
                    generated: Some(Box::new(GeneratedOrigin {
                        generator: generator.into(),
                        abi: 1,
                        host_loader: owner.key.loader.clone(),
                        host_class: owner.key.name.clone(),
                        host_source_id: owner.origin.source_id.clone(),
                        host_sha256: owner.origin.sha256.clone(),
                        site,
                    })),
                };
                let ir =
                    translation_ir::lower_hidden(ClassFile::parse(raw)?, base + i, &origin, next)?;
                next += ir.methods.len();
                forms.push((ir, source));
                continue;
            }
            let (host_id, raw, mut source) = decode(bytes)?;
            let mut decoded = ClassFile::parse(raw)?;
            let (lookup, identity, generator, source_id) = if let Some(id) = host_id {
                let scope = injected::Host::read(c, id)?;
                let profile = if service::tagged(bytes) {
                    ensure!(
                        source.name.strip_suffix(service::SUFFIX) == Some(scope.name.as_str()),
                        "Service lambda does not belong to the lookup class"
                    );
                    (
                        id,
                        service::alias(&scope.name, site),
                        service::GENERATOR,
                        service::SOURCE,
                    )
                } else {
                    (
                        id,
                        injected::alias(&scope.name, site),
                        injected::GENERATOR,
                        injected::SOURCE,
                    )
                };
                invokers.insert(i, scope);
                profile
            } else {
                (host, alias(site), GENERATOR, SOURCE)
            };
            let owner = &c.nodes[lookup];
            source.rebind_hidden_self(&identity)?;
            decoded.rebind_hidden_self(&identity)?;
            let origin = ClassOrigin {
                loader: owner.key.loader.clone(),
                binary_name: source.name.replace('/', "."),
                source_id: source_id.into(),
                jar_entry: format!("hidden/{site}.class"),
                java_class_major: source.major,
                sha256: files::digest_bytes(raw).sha256,
                generated: Some(Box::new(GeneratedOrigin {
                    generator: generator.into(),
                    abi: 1,
                    host_loader: owner.key.loader.clone(),
                    host_class: owner.key.name.clone(),
                    host_source_id: owner.origin.source_id.clone(),
                    host_sha256: owner.origin.sha256.clone(),
                    site,
                })),
            };
            let ir = translation_ir::lower_hidden(decoded, base + i, &origin, next)?;
            next += ir.methods.len();
            forms.push((ir, source));
        }
        proxies.validate(&self.bytes)?;
        species.validate(&self.bytes)?;
        session.append_forms(forms)?;
        let c = session.catalog();
        let mut bind_chain = chain;
        for (pair, (class, name, sig, access)) in bind_chain[2..].iter_mut().zip(injected::ROUTE) {
            *pair = member(c, class, name, sig, access)?;
        }
        let mut service_chain = [(0, 0); 6];
        service_chain[..2].copy_from_slice(&chain[..2]);
        for (pair, (class, name, sig, access)) in service_chain[2..].iter_mut().zip(service::ROUTE)
        {
            *pair = member(c, class, name, sig, access)?;
        }
        let string = c.lookup("bootstrap", "java/lang/String")?;
        let class = c.lookup("bootstrap", "java/lang/Class")?;
        Ok(Plan {
            species,
            proxies,
            invokers,
            bind_chain,
            service_chain,
            class_name: offset(session, class, "name", "Ljava/lang/String;")?,
            native: native(c)?,
            host,
            chain,
            base,
            first,
            forms: self.fingerprints(),
            string,
            value: offset(session, string, "value", "[B")?,
            coder: offset(session, string, "coder", "B")?,
            byte_array: session
                .universe()
                .array_id(c, "bootstrap", &JavaType::field("[B")?)?,
            data_map: data_map(c)?,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(test, derive(Default))]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub species: species::Plan,
    pub proxies: proxy::Plan,
    pub native: (usize, usize),
    pub host: usize,
    pub chain: [(usize, usize); 4],
    pub bind_chain: [(usize, usize); 4],
    pub service_chain: [(usize, usize); 6],
    // Both application profiles use a single slot-to-host map. The tag
    // in the digest-checked source determines which profile owns the slot.
    pub invokers: BTreeMap<usize, injected::Host>,
    class_name: usize,
    pub base: usize,
    pub first: usize,
    pub forms: Vec<FileDigest>,
    string: usize,
    value: usize,
    coder: usize,
    byte_array: usize,
    data_map: usize,
}

impl Plan {
    fn count(&self, i: usize) -> usize {
        if self.species.entries.contains_key(&i) {
            species::METHODS
        } else {
            self.proxies.entries.get(&i).map_or(2, |p| p.methods)
        }
    }
    pub(super) fn end(&self) -> Result<usize> {
        ensure!(
            self.forms.len() <= LIMIT
                && self.first <= 1_000_000
                && self.species.entries.keys().all(|i| *i < self.forms.len()
                    && !self.proxies.entries.contains_key(i)
                    && !self.invokers.contains_key(i))
                && self
                    .proxies
                    .entries
                    .iter()
                    .all(|(&i, e)| i < self.forms.len()
                        && !self.invokers.contains_key(&i)
                        && (6..=u16::MAX as usize).contains(&e.methods)),
            "Invalid dynamic method range"
        );
        let end = self.first + (0..self.forms.len()).map(|i| self.count(i)).sum::<usize>();
        ensure!(end <= 1_000_000, "Dynamic method range overflow");
        Ok(end)
    }
    pub(super) fn roots(&self, lookup: &mut client_lookup::Roots) -> Result<()> {
        ensure!(
            self.base <= 100_000 && self.first <= 1_000_000 && self.forms.len() <= LIMIT,
            "Invalid hidden ID range"
        );
        // Recheck the source catalog for fresh builds and receipt replays
        // before admitting an injected method as a compilation root.
        for (&slot, host) in &self.invokers {
            ensure!(
                slot < self.forms.len()
                    && lookup.domains.has_source(host.id)
                    && lookup
                        .builtin_names
                        .get(&host.id)
                        .is_some_and(|(loader, name, _)| {
                            Some(*loader) == super::client_services::slot(injected::LOADER)
                                && name == &host.name.replace('/', ".")
                        }),
                "Invalid injected invoker source or lookup class"
            );
        }
        lookup.hidden_methods.extend(self.first..self.end()?);
        for (&i, entry) in &self.species.entries {
            let id = self.base + i;
            let name = entry.name.replace('/', ".");
            ensure!(
                !lookup
                    .builtin_names
                    .values()
                    .any(|(loader, n, _)| *loader == 0 && n == &name)
                    && lookup
                        .builtin_names
                        .insert(id, (0, name, entry.sha256.clone()))
                        .is_none()
                    && lookup.classes.insert(id, entry.sha256.clone()).is_none()
                    && lookup.species.insert(id),
                "Bound species conflicts with another class"
            );
        }
        Ok(())
    }

    pub(super) fn check(
        &self,
        store: &Store,
        sources: &Sources,
        classes: &BTreeMap<usize, String>,
        link: &LinkInputs,
    ) -> Result<()> {
        ensure!(
            self.forms == sources.fingerprints()
                && self.species.chain[..2] == self.chain[..2]
                && classes
                    .get(&self.species.host)
                    .is_some_and(|n| n == species::HOST)
                && self.bind_chain[..2] == self.chain[..2]
                && self.service_chain[..2] == self.chain[..2]
                && self.class_name < 1024
                && self.class_name.is_multiple_of(8)
                && link.defines(injected::DOMAIN)
                && self.base >= store.classes
                && self.first >= store.methods
                && classes.get(&self.host).is_some_and(|n| n == HOST)
                && classes
                    .get(&self.string)
                    .is_some_and(|n| n == "java/lang/String")
                && self.value < 1024
                && self.coder < 1024
                && self.value.is_multiple_of(8)
                && self.value != self.coder
                && link.defines(&format!("boom_t{}", self.byte_array))
                && link.defines(&format!("boom_trace_method{}", self.native.1))
                && link.imports(&format!("boom_m{}", self.native.1)),
            "Different hidden definition inputs"
        );
        self.species.validate(&sources.bytes)?;
        self.proxies.validate(&sources.bytes)?;
        self.end()?;
        ensure!(
            link.defines(&format!("boom_trace_method{}", self.proxies.native.1))
                && link.imports(&format!("boom_m{}", self.proxies.native.1))
                && link.defines("boom_dynamic_module_records")
                && link.defines("boom_module_definitions_is_exported")
                && link.defines("boom_provider_module_definitions_pool"),
            "Missing proxy definition boundary"
        );
        client_natives::owner(store, self.host, HOST)?;
        client_natives::owner(store, self.species.host, species::HOST)?;
        for ((cid, uid), (owner, name, desc, access)) in
            std::iter::once((self.native, (LOADER, "defineClass0", NATIVE, 0x108)))
                .chain([(
                    self.proxies.native,
                    (proxy::LOADER, "defineClass1", proxy::NATIVE, 0x108),
                )])
                .chain(self.proxies.chain.into_iter().zip(proxy::ROUTE))
                .chain(self.chain.into_iter().zip(CHAIN))
                .chain(self.species.chain.into_iter().skip(2).zip(species::ROUTE))
                .chain(self.bind_chain.into_iter().skip(2).zip(injected::ROUTE))
                .chain(self.service_chain.into_iter().skip(2).zip(service::ROUTE))
        {
            let h = client_natives::owner(store, cid, owner)?;
            ensure!(
                h.methods.iter().any(|m| m.id == uid
                    && m.name == name
                    && m.descriptor == desc
                    && m.access == access
                    && m.code_sha256.is_some() == (access & 0x100 == 0)),
                "Changed hidden class request route"
            );
        }
        if !self.forms.is_empty() {
            ensure!(
                link.defines(&format!("boom_field_map{}", self.data_map)),
                "Missing Class.classData field map"
            );
        }
        let mut first = self.first;
        for i in 0..self.forms.len() {
            let id = self.base + i;
            let site = (i + 1) as u16;
            let name = if let Some(e) = self.species.entries.get(&i) {
                ensure!(
                    link.defines(&format!("boom_s{id}_0"))
                        && link.defines(&format!("boom_species_gate{id}")),
                    "Missing bound species storage or publication flag"
                );
                e.name.clone()
            } else if let Some(p) = self.proxies.entries.get(&i) {
                ensure!(
                    (0..p.methods - 3).all(|f| link.defines(&format!("boom_s{id}_{f}"))),
                    "Missing proxy fields"
                );
                p.name.replace('.', "/")
            } else if let Some(h) = self.invokers.get(&i) {
                h.verify(store)?;
                ensure!(
                    classes.get(&h.id) == Some(&h.name),
                    "Unknown invoker lookup class"
                );
                let bytes = &sources.bytes[i];
                ensure!(
                    injected::split(bytes)?.0 == h.id,
                    "Changed application lookup ID"
                );
                if service::tagged(bytes) {
                    service::alias(&h.name, site)
                } else {
                    injected::alias(&h.name, site)
                }
            } else {
                ensure!(
                    link.defines(&format!("boom_s{id}_0")),
                    "Missing LambdaForm storage"
                );
                alias(site)
            };
            ensure!(
                classes.get(&id) == Some(&name)
                    && link.defines(&format!("boom_class{id}"))
                    && (first..first + self.count(i))
                        .all(|j| link.defines(&format!("boom_m{j}_body"))),
                "Missing dynamic body or storage for {id}"
            );
            first += self.count(i);
        }
        Ok(())
    }

    pub(super) fn imports(&self) -> BTreeSet<String> {
        let mut refs = BTreeSet::from([
            "boom_java_class_typeid".to_string(),
            "boom_java_class_pool".to_string(),
            injected::DOMAIN.to_owned(),
            "boom_provider_access_pool".to_string(),
        ]);
        if self.proxies.native.1 != 0 {
            refs.extend([
                "boom_dynamic_module_records".into(),
                "boom_provider_module_definitions_pool".into(),
                "boom_module_definitions_is_exported".into(),
            ]);
            if !self.proxies.entries.is_empty() {
                refs.insert(format!("boom_trace_method{}", self.proxies.native.1));
            }
        }
        if !self.forms.is_empty() {
            refs.extend([
                "boom_java_class_load".to_owned(),
                "boom_trace_enter".to_owned(),
                "boom_java_check_deep_stack".to_owned(),
            ]);
            if self.forms.len() > self.proxies.entries.len() {
                refs.extend([
                    format!("boom_trace_method{}", self.native.1),
                    format!("boom_field_map{}", self.data_map),
                ]);
            }
            for slot in 0..self.forms.len() {
                let id = self.base + slot;
                refs.insert(format!("boom_class{id}"));
                if self.species.entries.contains_key(&slot) {
                    refs.insert(format!("boom_species_gate{id}"));
                } else if !self.invokers.contains_key(&slot)
                    && !self.proxies.entries.contains_key(&slot)
                {
                    refs.insert(format!("boom_s{id}_0"));
                }
            }
        }
        refs
    }

    pub(super) fn kernel(&self, sources: &Sources) -> Result<String> {
        ensure!(
            self.forms == sources.fingerprints()
                && self.forms.len() <= LIMIT
                && self.invokers.keys().all(|&i| i < self.forms.len()),
            "Hidden source snapshot changed"
        );
        let mut table = String::new();
        let mut data = String::new();
        let mut ext = String::new();
        for name in self.imports() {
            let kind = if matches!(
                name.as_str(),
                "boom_java_class_typeid"
                    | "boom_java_class_load"
                    | "boom_trace_enter"
                    | "boom_java_check_deep_stack"
                    | "boom_module_definitions_is_exported"
            ) || name == injected::DOMAIN
                || name.starts_with("boom_field_map")
            {
                "PROC"
            } else {
                "BYTE"
            };
            writeln!(ext, "EXTERN {name}:{kind}")?;
        }
        self.species.validate(&sources.bytes)?;
        let proxy_kernel = self
            .proxies
            .kernel(self.base, &sources.bytes, self.byte_array)?;
        for (i, bytes) in sources.bytes.iter().enumerate() {
            if proxy::tagged(bytes) {
                ensure!(!self.invokers.contains_key(&i), "Overlapping proxy slot");
                continue;
            }
            let (host, raw, class) = decode(bytes)?;
            let id = self.base + i;
            let scope = self.invokers.get(&i);
            ensure!(host == scope.map(|h| h.id), "Changed invoker scope");
            let (name, storage) = if self.species.entries.contains_key(&i) {
                (class.name, format!("OFFSET boom_species_gate{id}"))
            } else if let Some(h) = scope {
                let name = if service::tagged(bytes) {
                    ensure!(
                        class.name.strip_suffix(service::SUFFIX) == Some(h.name.as_str()),
                        "Changed service lambda host"
                    );
                    class.name
                } else {
                    format!("{}{}", h.name, injected::SUFFIX)
                };
                (name, "0".to_owned())
            } else {
                (class.name, format!("OFFSET boom_s{id}_0"))
            };
            writeln!(
                table,
                " QWORD OFFSET hf_bytes{i},OFFSET hf_name{i},OFFSET boom_class{id},{storage}\n DWORD {},{},{id},{},{},{}",
                raw.len(),
                name.len(),
                slot_bit(i),
                if self.species.entries.contains_key(&i) {
                    self.species.host
                } else {
                    host.unwrap_or(self.host)
                },
                (i / 32) * 8
            )?;
            for (kind, raw) in [("name", name.as_bytes()), ("bytes", raw)] {
                writeln!(data, "hf_{kind}{i} LABEL BYTE")?;
                for chunk in raw.chunks(32) {
                    writeln!(
                        data,
                        " BYTE {}",
                        chunk
                            .iter()
                            .map(u8::to_string)
                            .collect::<Vec<_>>()
                            .join(",")
                    )?;
                }
            }
        }
        let mut route = String::new();
        for (cid, method) in self.chain {
            writeln!(route, " DWORD {method},{cid}")?;
        }
        let mut bind_route = String::new();
        for (cid, method) in self.bind_chain {
            writeln!(bind_route, " DWORD {method},{cid}")?;
        }
        let mut service_route = String::new();
        for (cid, method) in self.service_chain {
            writeln!(service_route, " DWORD {method},{cid}")?;
        }
        let mut species_route = String::new();
        for (cid, method) in self.species.chain {
            writeln!(species_route, " DWORD {method},{cid}")?;
        }
        let mut code = KERNEL
            .replace("@HF_SPECIES_ROUTE@", &species_route)
            .replace("@HF_SPECIES_PREFIX@", species::PREFIX)
            .replace("@HF_SERVICE_ROUTE@", &service_route)
            .replace("@HF_SERVICE_SUFFIX@", service::SUFFIX)
            .replace("@HF_BIND_ROUTE@", &bind_route)
            .replace("@HF_SUFFIX@", injected::SUFFIX)
            .replace("@HF_IMPORTS@", &ext)
            .replace("@HF_ROUTE@", &route)
            .replace("@HF_TABLE@", &table)
            .replace("@HF_BYTES@", &data);
        for (tag, v) in [
            ("COUNT", self.forms.len() - self.proxies.entries.len()),
            ("HOST", self.host),
            ("CALL_DEPTH", super::numeric::CLIENT_CALL_DEPTH),
            ("SPECIES_HOST", self.species.host),
            ("CLASS_NAME", self.class_name),
            ("SUFFIX_LENGTH", injected::SUFFIX.len()),
            ("SERVICE_SUFFIX_LENGTH", service::SUFFIX.len()),
            (
                "APP_LOADER",
                super::client_services::slot(injected::LOADER)
                    .context("Missing injected invoker loader")? as usize,
            ),
            ("BYTES_ID", self.byte_array),
            ("STRING", self.string),
            ("VALUE", self.value),
            ("CODER", self.coder),
            ("NATIVE", self.native.1),
            ("MAP", self.data_map),
        ] {
            code = code.replace(&format!("@HF_{tag}@"), &v.to_string());
        }
        ensure!(!code.contains("@HF_"), "Unfilled hidden binding");
        code.push_str(&proxy_kernel);
        Ok(code)
    }
}

#[derive(Debug, Default, Serialize)]
struct Word {
    matched: u32,
    initialized: u32,
}

/// Only bounded classfile bytes, identities and slot masks cross this boundary.
/// No heap pointers or Java class data leave the runtime.
#[derive(Debug, Default, Serialize)]
pub(super) struct Observation {
    // Preserve the original low masks in JSON. Additional pairs are ordered
    // by slot, starting with slots 32..64, without gaps.
    #[serde(flatten)]
    low: Word,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    additional_words: Vec<Word>,
    pub requested: Option<FileDigest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lookup_class: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<proxy::Entry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub species: Option<species::Entry>,
    pub queued: bool,
}
impl Observation {
    fn was_matched(&self, slot: usize) -> bool {
        let word = if slot < 32 {
            &self.low
        } else {
            &self.additional_words[slot / 32 - 1]
        };
        word.matched & slot_bit(slot) != 0
    }

    // A completed LambdaForm can take different argument conversion paths
    // on the next run. Proxy, species and injected classes have other hosts.
    pub(super) fn initialized_form(&self, plan: &Plan) -> bool {
        std::iter::once(&self.low)
            .chain(&self.additional_words)
            .enumerate()
            .any(|(i, word)| {
                let mut bits = word.initialized;
                while bits != 0 {
                    let slot = i * 32 + bits.trailing_zeros() as usize;
                    if slot < plan.forms.len()
                        && !plan.proxies.entries.contains_key(&slot)
                        && !plan.species.entries.contains_key(&slot)
                        && !plan.invokers.contains_key(&slot)
                    {
                        return true;
                    }
                    bits &= bits - 1;
                }
                false
            })
    }

    pub(super) fn masks(&self) -> (String, String) {
        let text = |select: fn(&Word) -> u32| {
            let mut hex = String::new();
            for word in self.additional_words.iter().rev().chain([&self.low]) {
                write!(hex, "{:08x}", select(word)).unwrap();
            }
            let digits = hex.trim_start_matches('0');
            format!("0x{}", if digits.is_empty() { "0" } else { digits })
        };
        (text(|w| w.matched), text(|w| w.initialized))
    }
}

// All child processes share the *same* linked image. A new definition
// observed in one child must not change a sibling's slot numbering.
#[derive(Default)]
pub(super) struct Pending {
    classes: Vec<Vec<u8>>,
}

impl Pending {
    // Every child sees the same image. Reservations from earlier children
    // still count against the limit on the next image.
    pub(super) fn has_capacity(&self, plan: &Plan) -> bool {
        plan.forms.len() + self.classes.len() < LIMIT
    }

    pub(super) fn publish(self, sources: &Sources) -> Result<usize> {
        let count = self.classes.len();
        if count == 0 {
            return Ok(0);
        }
        fs::create_dir_all(&sources.directory)?;
        jdk::plain_chain(&sources.directory)?;
        // Serialize publishers across launcher instances. Windows drops
        // the reservation on close, including abnormal process exits.
        #[cfg(windows)]
        let _reservation = {
            use std::os::windows::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .share_mode(0)
                .custom_flags(0x04000000) // FILE_FLAG_DELETE_ON_CLOSE
                .open(sources.directory.join(".publishing"))
                .context("Another startup is publishing hidden classes")?
        };
        let mut current = Sources::read_directory(sources.directory.clone())?;
        ensure!(
            current.bytes == sources.bytes,
            "Hidden sources changed during startup"
        );
        for bytes in self.classes {
            current.append(&bytes)?;
            current.bytes.push(bytes);
        }
        ensure!(
            Sources::read_directory(current.directory.clone())?.bytes == current.bytes,
            "Hidden sources changed during publication"
        );
        Ok(count)
    }

    pub(super) fn observe(
        &mut self,
        data: &[u8],
        plan: &Plan,
        sources: &Sources,
        eligible: bool,
    ) -> Result<Observation> {
        let mut result = Observation::default();
        ensure!(
            plan.forms == sources.fingerprints(),
            "Changed hidden source snapshot"
        );
        ensure!(
            data.len() >= TRAILER && data[..4] == MAGIC,
            "Invalid class definition trailer"
        );
        let word = |i: usize| u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
        let bytes = &data[TRAILER..];
        let slots = plan.forms.len();
        ensure!(
            slots <= LIMIT && bytes.len() == word(4) as usize && bytes.len() <= MAX_CLASS,
            "Invalid hidden report length"
        );
        for i in 0..WORDS {
            let n = slots.saturating_sub(i * 32).min(32);
            let usage = Word {
                matched: word(8 + i * 8),
                initialized: word(12 + i * 8),
            };
            ensure!(
                (u64::from(usage.matched) >> n) == 0 && usage.initialized & !usage.matched == 0,
                "Invalid hidden slot usage"
            );
            ensure!(
                !plan
                    .species
                    .entries
                    .keys()
                    .any(|&slot| slot / 32 == i && usage.initialized & slot_bit(slot) != 0),
                "Named species cannot initialize during definition"
            );
            if i == 0 {
                result.low = usage;
            } else if n != 0 {
                result.additional_words.push(usage);
            }
        }
        if !bytes.is_empty() {
            ensure!(eligible, "Unexpected hidden source outside the generator");
            result.requested = Some(files::digest_bytes(bytes));
            if species::tagged(bytes) {
                let Ok((entry, _, _)) = species::parse(bytes) else {
                    return Ok(result);
                };
                let conflict = plan.species.entries.values().any(|e| e.name == entry.name)
                    || self
                        .classes
                        .iter()
                        .filter(|b| species::tagged(b))
                        .any(|b| species::parse(b).is_ok_and(|(e, _, _)| e.name == entry.name));
                result.species = Some(entry);
                if conflict {
                    return Ok(result);
                }
            } else if proxy::tagged(bytes) {
                let Ok((entry, _, _)) = proxy::Entry::parse(bytes) else {
                    return Ok(result);
                };
                let duplicate = |p: &proxy::Entry| p.loader == entry.loader && p.name == entry.name;
                let conflict = plan.proxies.entries.values().any(duplicate)
                    || self
                        .classes
                        .iter()
                        .filter(|b| proxy::tagged(b))
                        .any(|b| proxy::Entry::parse(b).is_ok_and(|(p, _, _)| duplicate(&p)));
                result.proxy = Some(entry);
                if conflict {
                    return Ok(result);
                }
            } else if injected::tagged(bytes) || service::tagged(bytes) {
                result.lookup_class = Some(injected::split(bytes)?.0);
            }
            // Do not admit a repeat unless every byte-identical reservation was
            // used by a separate definition. A failure must not trigger a loop.
            if self.has_capacity(plan)
                && !self.classes.iter().any(|b| b == bytes)
                && decode(bytes).is_ok()
                && sources
                    .bytes
                    .iter()
                    .enumerate()
                    .all(|(i, b)| b != bytes || result.was_matched(i))
            {
                self.classes.push(bytes.to_vec());
                result.queued = true;
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn observe(data: &[u8], plan: &Plan, sources: &Sources, eligible: bool) -> Result<Observation> {
        let mut pending = Pending::default();
        let r = pending.observe(data, plan, sources, eligible)?;
        assert_eq!(pending.publish(sources)?, usize::from(r.queued));
        Ok(r)
    }

    // Deliberately tiny synthetic class. Retain an unused String that shares
    // the self name's UTF8 entry to check that nominal rebinding is local.
    pub(in crate::compiler) fn fixture() -> Vec<u8> {
        fn words(v: &mut Vec<u8>, values: &[u16]) {
            for n in values {
                v.extend(n.to_be_bytes());
            }
        }
        let mut v = Vec::new();
        words(&mut v, &[0xcafe, 0xbabe, 0, 65, 23]);
        for name in [
            "java/lang/invoke/LambdaForm$MH",
            "java/lang/Object",
            HOST,
            "_D_0",
            "Ljava/lang/invoke/LambdaForm;",
            "java/lang/invoke/MethodHandles",
            "classData",
            "(Ljava/lang/Class;)Ljava/lang/Object;",
            "invoke",
            "(Ljava/lang/Object;)Ljava/lang/Object;",
            "<clinit>",
            "()V",
            "Code",
        ] {
            v.push(1);
            words(&mut v, &[name.len() as u16]);
            v.extend(name.as_bytes());
        }
        for id in [1, 2, 3, 6] {
            v.push(7);
            words(&mut v, &[id]);
        }
        for (tag, a, b) in [(12, 7, 8), (10, 17, 18), (12, 4, 5), (9, 14, 20)] {
            v.push(tag);
            words(&mut v, &[a, b]);
        }
        v.extend([8, 0, 1]);
        words(&mut v, &[0x30, 14, 15, 0, 1, 0x18, 4, 5, 0, 2]);
        for (name, sig, locals, body) in [
            (9, 10, 1, &[0x2a, 0xb0][..]),
            (
                11,
                12,
                0,
                &[0x12, 14, 0xb8, 0, 19, 0xc0, 0, 16, 0xb3, 0, 21, 0xb1][..],
            ),
        ] {
            let size = body.len() as u16;
            words(
                &mut v,
                &[8, name, sig, 1, 13, 0, 12 + size, 1, locals, 0, size],
            );
            v.extend(body);
            words(&mut v, &[0, 0]);
        }
        words(&mut v, &[0]);
        v
    }

    fn method_fixture(
        name: &str,
        descriptor: &str,
        constants: [&str; 7],
        locals: u16,
        body: &[u8],
    ) -> Vec<u8> {
        let mut bytes = fixture();
        let field_lookup = matches!(name, "collector" | "reinvoke");
        let mut pos = 10;
        for id in 1..=13 {
            let n = u16::from_be_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize;
            let text = match id {
                1 if matches!(name, "collector" | "delegate") => MH,
                1 if name == "reinvoke" => BMH,
                1 => DMH,
                9 => name,
                10 => descriptor,
                _ => {
                    pos += 3 + n;
                    continue;
                }
            };
            bytes.splice(
                pos + 1..pos + 3 + n,
                (text.len() as u16)
                    .to_be_bytes()
                    .into_iter()
                    .chain(text.bytes()),
            );
            pos += 3 + text.len();
        }
        // Skip the Class, NameAndType, method, field and String records.
        pos += 4 * 3 + 4 * 5 + 3;
        let mut extra = Vec::new();
        for text in constants {
            extra.push(1);
            extra.extend((text.len() as u16).to_be_bytes());
            extra.extend(text.bytes());
        }
        extra.extend([
            7,
            0,
            23,
            7,
            0,
            26,
            7,
            0,
            27,
            12,
            0,
            24,
            0,
            25,
            if field_lookup { 9 } else { 10 },
            0,
            30,
            0,
            33,
            12,
            0,
            28,
            0,
            29,
            10,
            0,
            32,
            0,
            35,
        ]);
        bytes[9] = 37;
        if name == "invokeInterface" {
            // The checked receiver and member lookup have the same descriptor.
            extra.extend([1, 0, 13]);
            extra.extend(b"checkReceiver");
            extra.extend([12, 0, 37, 0, 25, 10, 0, 30, 0, 38]);
            bytes[9] = 40;
        }
        let i = pos + extra.len() + 20 + 10;
        bytes.splice(pos..pos, extra);
        let len = body.len() as u16;
        let mut code = Vec::new();
        for word in [0, 12 + len, 6, locals, 0, len] {
            code.extend(word.to_be_bytes());
        }
        code.extend(body);
        bytes.splice(i..i + 14, code);
        bytes
    }

    // The synthetic form forwards (long, double, Object) and returns int.
    // The temporary target must follow both category-two local variables.
    fn forwarding_fixture(
        name: &str,
        getter: &str,
        linker: &str,
        sig: &str,
        body: &[u8],
    ) -> Vec<u8> {
        let delegate = name == "delegate";
        method_fixture(
            name,
            "(Ljava/lang/Object;JDLjava/lang/Object;)I",
            [
                if delegate {
                    "java/lang/invoke/DelegatingMethodHandle"
                } else {
                    "java/lang/invoke/DirectMethodHandle"
                },
                getter,
                if delegate {
                    "()Ljava/lang/invoke/MethodHandle;"
                } else {
                    "(Ljava/lang/Object;)Ljava/lang/Object;"
                },
                if delegate {
                    "java/lang/invoke/MethodHandle"
                } else {
                    "java/lang/invoke/MemberName"
                },
                "java/lang/invoke/MethodHandle",
                linker,
                sig,
            ],
            7,
            body,
        )
    }

    fn collector_fixture(args: &str, array: &str, locals: u16, body: &[u8]) -> Vec<u8> {
        method_fixture(
            "collector",
            &format!("(Ljava/lang/Object;{args})Ljava/lang/Object;"),
            [
                "java/lang/invoke/BoundMethodHandle$Species_L",
                "argL0",
                "Ljava/lang/Object;",
                array,
                "java/lang/invoke/MethodHandle",
                "invokeBasic",
                "(I)Ljava/lang/Object;",
            ],
            locals,
            body,
        )
    }

    #[test]
    fn collectors_keep_the_real_allocator_and_ordered_array_stores() -> Result<()> {
        for (arg, array, width, load, store) in [
            ("Ljava/lang/Object;", "[Ljava/lang/Object;", 1, 0x19, 0x53),
            ("Ljava/lang/Object;", "[[I", 1, 0x19, 0x53),
            ("I", "[Z", 1, 0x15, 0x54),
            ("I", "[B", 1, 0x15, 0x54),
            ("I", "[C", 1, 0x15, 0x55),
            ("I", "[S", 1, 0x15, 0x56),
            ("I", "[I", 1, 0x15, 0x4f),
            ("J", "[J", 2, 0x16, 0x50),
            ("F", "[F", 1, 0x17, 0x51),
            ("D", "[D", 2, 0x18, 0x52),
        ] {
            let handle = 1 + 2 * width;
            let temp = handle + 1;
            let body = [
                0x2a,
                0xc0,
                0,
                30,
                0xb4,
                0,
                34,
                0x3a,
                handle,
                0x19,
                handle,
                0xc0,
                0,
                32,
                0x05,
                0xb6,
                0,
                36,
                0x3a,
                temp,
                0x19,
                temp,
                0xc0,
                0,
                31,
                0x59,
                0x3a,
                temp,
                0x03,
                load,
                1,
                store,
                0x19,
                temp,
                0x04,
                load,
                1 + width,
                store,
                0x19,
                temp,
                0xb0,
            ];
            let bytes = collector_fixture(&arg.repeat(2), array, u16::from(temp) + 1, &body);
            let mut class = parse(&bytes)?;
            class.rebind_hidden_self(&alias(27))?;
            assert_eq!(class.methods[0].code.as_ref().unwrap().bytes, body);
            assert!(
                Pending::default()
                    .observe(
                        &trailer(0, 0, &bytes),
                        &Plan::default(),
                        &Sources::default(),
                        true
                    )?
                    .queued
            );
        }
        Ok(())
    }

    #[test]
    fn wrong_collector_length_temporaries_indices_and_types_are_rejected() -> Result<()> {
        let body = [
            0x2a, 0xc0, 0, 30, 0xb4, 0, 34, 0x4e, 0x2d, 0xc0, 0, 32, 0x05, 0xb6, 0, 36, 0x3a, 4,
            0x19, 4, 0xc0, 0, 31, 0x59, 0x3a, 4, 0x03, 0x2b, 0x53, 0x19, 4, 0x04, 0x2c, 0x53, 0x19,
            4, 0xb0,
        ];
        let form = |ops: &[u8]| {
            collector_fixture(
                "Ljava/lang/Object;Ljava/lang/Object;",
                "[Ljava/lang/Object;",
                5,
                ops,
            )
        };
        parse(&form(&body))?;
        let mut bad = vec![
            collector_fixture("II", "[I", 5, &body),
            collector_fixture("Ljava/lang/Object;Ljava/lang/Object;", "[J", 5, &body),
        ];
        for (at, byte) in [
            (3, 32),
            (4, 0xb2),
            (6, 36),
            (8, 0x2c),
            (11, 31),
            (12, 0x04),
            (13, 0xb8),
            (17, 3),
            (22, 32),
            (23, 0x57),
            (25, 3),
            (26, 0x04),
            (27, 0x2c),
            (28, 0x4f),
            (30, 3),
            (31, 0x03),
            (32, 0x2b),
            (35, 3),
            (36, 0xb1),
        ] {
            let mut mutated = body;
            mutated[at] = byte;
            bad.push(form(&mutated));
        }
        for bytes in bad {
            ClassFile::parse(&bytes)?;
            assert!(parse(&bytes).is_err());
            assert!(
                !Pending::default()
                    .observe(
                        &trailer(0, 0, &bytes),
                        &Plan::default(),
                        &Sources::default(),
                        true
                    )?
                    .queued
            );
        }
        Ok(())
    }

    const GUARDED: &[u8] = &[
        0x2a, 0xb8, 0, 34, 0x4d, 0x2a, 0xc0, 0, 30, 0x59, 0x4b, 0x2b, 0xb6, 0, 39, 0x4e, 0x2d,
        0x2c, 0xc0, 0, 31, 0xb8, 0, 36, 0xad,
    ];

    fn interface_fixture(args: &str, locals: u16, body: &[u8]) -> Vec<u8> {
        method_fixture(
            "invokeInterface",
            &format!("(Ljava/lang/Object;Ljava/lang/Object;{args})J"),
            [
                "java/lang/invoke/DirectMethodHandle",
                "internalMemberName",
                "(Ljava/lang/Object;)Ljava/lang/Object;",
                "java/lang/invoke/MemberName",
                "java/lang/invoke/MethodHandle",
                "linkToInterface",
                &format!("(Ljava/lang/Object;{args}Ljava/lang/invoke/MemberName;)J"),
            ],
            locals,
            body,
        )
    }

    #[test]
    fn interface_forms_preserve_checked_receiver_and_wide_forwarding() -> Result<()> {
        let mut wide = GUARDED[..4].to_vec();
        wide.extend([0x3a, 6]);
        wide.extend(&GUARDED[5..15]);
        wide.extend([0x3a, 7, 0x19, 7, 0x20, 0x18, 4, 0x19, 6]);
        wide.extend(&GUARDED[18..]);
        for (sig, locals, body) in [("", 4, GUARDED), ("JD", 8, &wide[..])] {
            let bytes = interface_fixture(sig, locals, body);
            let mut class = parse(&bytes)?;
            class.rebind_hidden_self(&alias(3))?;
            assert_eq!(class.methods[0].code.as_ref().unwrap().bytes, body);
            assert_eq!(class.method_reference(39)?.1, "checkReceiver");
            let mut pending = Pending::default();
            assert!(
                pending
                    .observe(
                        &trailer(0, 0, &bytes),
                        &Plan::default(),
                        &Sources::default(),
                        true
                    )?
                    .queued
            );
        }
        Ok(())
    }

    #[test]
    fn interface_forms_reject_changed_receiver_and_temporary_aliases() -> Result<()> {
        let mut invalid = vec![interface_fixture("", 3, GUARDED)];
        for (i, byte) in [
            (4, 0x4e),
            (5, 0x2b),
            (8, 31),
            (9, 0x5a),
            (10, 0x4c),
            (11, 0x2a),
            (12, 0xb8),
            (14, 34),
            (15, 0x4d),
            (16, 0x2b),
            (17, 0x2d),
            (20, 30),
            (23, 39),
            (24, 0xb0),
        ] {
            let mut body = GUARDED.to_vec();
            body[i] = byte;
            invalid.push(interface_fixture("", 4, &body));
        }
        for bytes in invalid {
            ClassFile::parse(&bytes)?;
            assert!(parse(&bytes).is_err());
            assert!(
                !Pending::default()
                    .observe(
                        &trailer(0, 0, &bytes),
                        &Plan::default(),
                        &Sources::default(),
                        true
                    )?
                    .queued
            );
        }
        Ok(())
    }

    const FORWARD: &[u8] = &[
        0x2a, 0xb8, 0, 34, 0x3a, 6, 0x1f, 0x29, 0x19, 5, 0x19, 6, 0xc0, 0, 31, 0xb8, 0, 36, 0xac,
    ];
    const LINK: &str = "(JDLjava/lang/Object;Ljava/lang/invoke/MemberName;)I";

    #[test]
    fn direct_static_init_preserves_barrier_arguments_and_return() -> Result<()> {
        for (name, getter) in [
            ("invokeStaticInit", "internalMemberNameEnsureInit"),
            ("invokeStatic", "internalMemberName"),
        ] {
            let body = forwarding_fixture(name, getter, "linkToStatic", LINK, FORWARD);
            let mut c = parse(&body)?;
            c.rebind_hidden_self(&alias(1))?;
            assert_eq!(c.methods[0].code.as_ref().unwrap().bytes, FORWARD);
            assert_eq!(c.method_reference(34)?.1, getter);
            assert_eq!(c.method_reference(36)?.2, LINK);
        }
        Ok(())
    }

    #[test]
    fn delegate_form_forwards_virtual_target_and_wide_arguments() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let s = Sources::read(dir.path(), &"d".repeat(64))?;
        // getTarget() supplies the receiver of invokeBasic. Its local must
        // follow both two-slot arguments and the final reference.
        let body = [
            0x2a, 0xc0, 0, 30, 0xb6, 0, 34, 0x3a, 6, 0x19, 6, 0xc0, 0, 31, 0x1f, 0x29, 0x19, 5,
            0xb6, 0, 36, 0xac,
        ];
        let form = |ops: &[u8]| {
            forwarding_fixture(
                "delegate",
                "getTarget",
                "invokeBasic",
                "(JDLjava/lang/Object;)I",
                ops,
            )
        };
        let mut bad = vec![
            forwarding_fixture(
                "delegate",
                "other",
                "invokeBasic",
                "(JDLjava/lang/Object;)I",
                &body,
            ),
            forwarding_fixture(
                "delegate",
                "getTarget",
                "invokeExact",
                "(JDLjava/lang/Object;)I",
                &body,
            ),
            forwarding_fixture(
                "delegate",
                "getTarget",
                "invokeBasic",
                "(DJLjava/lang/Object;)I",
                &body,
            ),
            forwarding_fixture(
                "delegate",
                "getTarget",
                "invokeBasic",
                "(JDLjava/lang/Object;)J",
                &body,
            ),
        ];
        for (offset, value) in [
            (0, 0x2b),
            (3, 31),
            (4, 0xb8),
            (8, 5),
            (10, 5),
            (13, 30),
            (14, 0x1e),
            (15, 0x25),
            (17, 4),
            (18, 0xb8),
            (21, 0xb0),
        ] {
            let mut ops = body;
            ops[offset] = value;
            bad.push(form(&ops));
        }
        for bytes in bad {
            ClassFile::parse(&bytes)?;
            assert!(!observe(&trailer(0, 0, &bytes), &Plan::default(), &s, true)?.queued);
        }
        assert!(!s.directory.exists());
        let bytes = form(&body);
        let mut class = parse(&bytes)?;
        class.rebind_hidden_self(&alias(1))?;
        assert_eq!(class.methods[0].code.as_ref().unwrap().bytes, body);
        assert!(observe(&trailer(0, 0, &bytes), &Plan::default(), &s, true)?.queued);
        Ok(())
    }

    const BOUND_WRITE: &[u8] = &[
        0x2a, 0xc0, 0, 30, 0xb4, 0, 34, 0x4e, 0x2d, 0xc0, 0, 31, 0x2b, 0x1c, 0xb6, 0, 36, 0xb1,
    ];

    fn bound_fixture(args: &str, result: &str, locals: u16, body: &[u8]) -> Vec<u8> {
        method_fixture(
            "reinvoke",
            &format!("(Ljava/lang/Object;{args}){result}"),
            [
                SPECIES_L,
                "argL0",
                "Ljava/lang/Object;",
                "java/lang/invoke/MethodHandle",
                "java/lang/invoke/MethodHandle",
                "invokeBasic",
                &format!("({args}){result}"),
            ],
            locals,
            body,
        )
    }

    #[test]
    fn bound_reinvokers_keep_field_load_argument_slots_and_invoke_basic() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let id = "a".repeat(64);
        let sources = Sources::read(dir.path(), &id)?;
        let mut pending = Pending::default();
        let mut plan = Plan {
            base: 170,
            first: 320,
            ..Default::default()
        };
        // A bound setter, a wide call and a getter with no user arguments.
        let wide = [
            0x2a, 0xc0, 0, 30, 0xb4, 0, 34, 0x3a, 5, 0x19, 5, 0xc0, 0, 31, 0x1f, 0x29, 0xb6, 0, 36,
            0xaf,
        ];
        let getter = [
            0x2a, 0xc0, 0, 30, 0xb4, 0, 34, 0x4c, 0x2b, 0xc0, 0, 31, 0xb6, 0, 36, 0xb0,
        ];
        for (args, result, locals, body) in [
            ("Ljava/lang/Object;I", "V", 4, BOUND_WRITE),
            ("JD", "D", 6, wide.as_slice()),
            ("", "Ljava/lang/Object;", 2, getter.as_slice()),
        ] {
            let bytes = bound_fixture(args, result, locals, body);
            let mut c = parse(&bytes)?;
            c.rebind_hidden_self(&alias(1))?;
            assert_eq!(c.field_reference(21)?.0, alias(1));
            assert_eq!(c.field_reference(34)?.0, SPECIES_L);
            assert_eq!(c.method_reference(36)?.2, format!("({args}){result}"));
            assert_eq!(c.methods[0].code.as_ref().unwrap().bytes, body);
            let packet = trailer(0, 0, &bytes);
            assert!(pending.observe(&packet, &plan, &sources, false).is_err());
            assert!(pending.observe(&packet, &plan, &sources, true)?.queued);
            assert!(!pending.observe(&packet, &plan, &sources, true)?.queued);
        }
        assert_eq!(pending.publish(&sources)?, 3);
        let saved = Sources::read(dir.path(), &id)?;
        plan.forms = saved.fingerprints();
        assert_eq!(plan.forms.len(), 3);
        let kernel = plan.kernel(&saved)?;
        assert!(kernel.contains("OFFSET boom_class172,OFFSET boom_s172_0"));
        Ok(())
    }

    #[test]
    fn malformed_bound_reinvokers_are_not_queued() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let sources = Sources::read(dir.path(), &"b".repeat(64))?;
        let args = "Ljava/lang/Object;I";
        let mut bad = vec![bound_fixture(args, "V", 3, BOUND_WRITE)];
        for (index, value) in [
            (0, 0x2b),
            (3, 31),
            (4, 0xb6),
            (6, 36),
            (7, 0x4d),
            (8, 0x2b),
            (11, 30),
            (12, 0x2c),
            (13, 0x1b),
            (14, 0xb8),
            (17, 0xac),
        ] {
            let mut body = BOUND_WRITE.to_owned();
            body[index] = value;
            bad.push(bound_fixture(args, "V", 4, &body));
        }
        for (text, replacement) in [
            (BMH, DMH),
            (SPECIES_L, "java/lang/invoke/BoundMethodHandle$Species_I"),
            ("argL0", "argL1"),
            ("invokeBasic", "invokeExact"),
            ("(Ljava/lang/Object;I)V", "(Ljava/lang/Object;J)V"),
            ("(Ljava/lang/Object;I)V", "(Ljava/lang/Object;I)I"),
        ] {
            let mut bytes = bound_fixture(args, "V", 4, BOUND_WRITE);
            let i = bytes
                .windows(text.len())
                .position(|v| v == text.as_bytes())
                .unwrap();
            bytes[i..i + text.len()].copy_from_slice(replacement.as_bytes());
            bad.push(bytes);
        }
        for bytes in bad {
            ClassFile::parse(&bytes)?;
            assert!(parse(&bytes).is_err());
            assert!(!observe(&trailer(0, 0, &bytes), &Plan::default(), &sources, true)?.queued);
        }
        assert!(!sources.directory.exists());
        Ok(())
    }

    #[test]
    fn malformed_direct_forms_never_request_recompilation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let s = Sources::read(dir.path(), &"c".repeat(64))?;
        let class = |getter, link, sig, body: &[u8]| {
            forwarding_fixture("invokeStaticInit", getter, link, sig, body)
        };
        let getter = "internalMemberNameEnsureInit";
        let mut bad = vec![
            class("internalMemberName", "linkToStatic", LINK, FORWARD),
            class(getter, "linkToVirtual", LINK, FORWARD),
            class(
                getter,
                "linkToStatic",
                "(DJLjava/lang/Object;Ljava/lang/invoke/MemberName;)I",
                FORWARD,
            ),
            class(
                getter,
                "linkToStatic",
                "(JDLjava/lang/Object;Ljava/lang/Object;)I",
                FORWARD,
            ),
            class(
                getter,
                "linkToStatic",
                "(JDLjava/lang/Object;Ljava/lang/invoke/MemberName;)J",
                FORWARD,
            ),
        ];
        for (i, b) in [
            (1, 0xb6),
            (5, 4),
            (6, 0x1e),
            (7, 0x25),
            (9, 4),
            (11, 5),
            (14, 32),
            (18, 0xb0),
        ] {
            let mut ops = FORWARD.to_owned();
            ops[i] = b;
            bad.push(class(getter, "linkToStatic", LINK, &ops));
        }
        for bytes in bad {
            ClassFile::parse(&bytes)?;
            assert!(parse(&bytes).is_err());
            assert!(!observe(&trailer(0, 0, &bytes), &Plan::default(), &s, true)?.queued);
        }
        assert!(!s.directory.exists());
        Ok(())
    }

    fn trailer(matched: u32, initialized: u32, body: &[u8]) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        for n in [body.len() as u32, matched, initialized] {
            out.extend(n.to_le_bytes())
        }
        out.resize(TRAILER, 0);
        out.extend(body);
        out
    }

    #[test]
    fn unpublished_sibling_definitions_count_against_the_class_limit() {
        let mut plan = Plan::default();
        let source = fixture();
        plan.forms.resize(LIMIT - 2, files::digest_bytes(&source));
        let mut pending = Pending::default();
        assert!(pending.has_capacity(&plan));
        pending.classes.push(source.clone());
        assert!(pending.has_capacity(&plan));
        pending.classes.push(source);
        assert!(!pending.has_capacity(&plan));
    }

    #[test]
    fn sibling_requests_share_a_snapshot_and_publish_only_distinct_sources() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let identity = "a".repeat(64);
        let sources = Sources::read(dir.path(), &identity)?;
        let plan = Plan::default();
        let a = fixture();
        let mut b = a.clone();
        // A different valid invoke body returns null instead of its argument.
        let pos = b.windows(2).position(|s| s == [0x2a, 0xb0]).unwrap();
        b[pos] = 0x01;
        let left = trailer(0, 0, &a);
        let mut pending = Pending::default();
        assert!(pending.observe(&left, &plan, &sources, true)?.queued);
        assert!(!pending.observe(&left, &plan, &sources, true)?.queued);
        assert!(
            pending
                .observe(&trailer(1, 1, &a), &plan, &sources, true)
                .is_err()
        );
        assert!(
            pending
                .observe(&trailer(0, 0, &b), &plan, &sources, true)?
                .queued
        );
        assert!(!sources.directory.exists());
        assert_eq!(pending.publish(&sources)?, 2);
        assert_eq!(
            Sources::read(dir.path(), &identity)?.bytes,
            vec![a.clone(), b]
        );
        let mut stale = Pending::default();
        assert!(stale.observe(&left, &plan, &sources, true)?.queued);
        assert!(stale.publish(&sources).is_err());
        Ok(())
    }

    #[test]
    fn two_identical_definitions_keep_distinct_nominal_ids() -> Result<()> {
        let bytes = fixture();
        let dir = tempfile::tempdir()?;
        let identity = "e".repeat(64);
        let mut plan = Plan {
            base: 120,
            first: 240,
            ..Default::default()
        };
        let packet = trailer(0, 0, &bytes);
        let mut sources = Sources::read(dir.path(), &identity)?;
        assert!(observe(&packet, &plan, &sources, false).is_err());
        assert!(!sources.directory.exists());
        assert!(observe(&packet, &plan, &sources, true)?.queued);
        sources = Sources::read(dir.path(), &identity)?;
        plan.forms = sources.fingerprints();
        assert!(!observe(&packet, &plan, &sources, true)?.queued);
        assert!(observe(&trailer(1, 1, &bytes), &plan, &sources, true)?.queued);
        sources = Sources::read(dir.path(), &identity)?;
        plan.forms = sources.fingerprints();
        assert_eq!(plan.forms.len(), 2);
        assert_eq!(plan.forms[0], plan.forms[1]);
        let code = plan.kernel(&sources)?;
        assert!(code.contains("OFFSET boom_class120,OFFSET boom_s120_0"));
        assert!(code.contains("OFFSET boom_class121,OFFSET boom_s121_0"));
        let mut roots = client_lookup::Roots::default();
        plan.roots(&mut roots)?;
        assert_eq!(
            roots.hidden_methods.into_iter().collect::<Vec<_>>(),
            [240, 241, 242, 243]
        );
        for site in [1, 2] {
            let mut c = parse(&bytes)?;
            c.rebind_hidden_self(&alias(site))?;
            assert_eq!(c.constant_class(14)?, alias(site));
            assert_eq!(c.field_reference(21)?.0, alias(site));
            assert_eq!(c.constant_class(16)?, HOST);
            assert_eq!(
                c.string_literal(22)?,
                Some("java/lang/invoke/LambdaForm$MH".encode_utf16().collect())
            );
        }
        fs::write(sources.path(0, &bytes), b"changed")?;
        assert!(Sources::read(dir.path(), &identity).is_err());
        Ok(())
    }

    #[test]
    fn injected_candidates_are_separate_per_lookup_and_survive_cache_replay() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let identity = "b".repeat(64);
        let mut plan = Plan {
            host: 9,
            base: 300,
            first: 500,
            ..Default::default()
        };
        let mut sources = Sources::read(dir.path(), &identity)?;
        let mut pending = Pending::default();
        for lookup in [11, 12] {
            let payload = injected::tests::fixture(lookup);
            let packet = trailer(0, 0, &payload);
            assert!(pending.observe(&packet, &plan, &sources, false).is_err());
            let obs = pending.observe(&packet, &plan, &sources, true)?;
            assert_eq!(obs.lookup_class, Some(lookup as usize));
            assert!(obs.queued);
            assert!(!pending.observe(&packet, &plan, &sources, true)?.queued);
            assert!(
                !pending
                    .observe(&trailer(0, 0, &payload[8..]), &plan, &sources, true)?
                    .queued
            );
        }
        assert_eq!(pending.publish(&sources)?, 2);
        sources = Sources::read(dir.path(), &identity)?;
        plan.forms = sources.fingerprints();
        assert_ne!(plan.forms[0], plan.forms[1]);
        assert!(plan.kernel(&sources).is_err());
        for i in 0..2 {
            plan.invokers.insert(
                i,
                injected::Host {
                    id: 11 + i,
                    name: format!("app/Caller{i}"),
                },
            );
        }
        let code = plan.kernel(&sources)?;
        assert!(code.contains("OFFSET boom_class300,0"));
        assert!(code.contains("OFFSET boom_class301,0"));
        assert!(!code.contains("boom_s300_0"));
        assert!(!plan.imports().contains("boom_s301_0"));
        let mut pending = Pending::default();
        assert!(
            !pending
                .observe(&trailer(2, 2, &sources.bytes[0]), &plan, &sources, true)?
                .queued
        );
        assert!(
            pending
                .observe(&trailer(2, 2, &sources.bytes[1]), &plan, &sources, true)?
                .queued
        );
        plan.invokers.get_mut(&1).unwrap().id = 11;
        assert!(plan.kernel(&sources).is_err());
        let path = sources.path(0, &sources.bytes[0]);
        assert_eq!(path.extension().unwrap(), "bind");
        fs::write(path, &sources.bytes[1])?;
        assert!(Sources::read(dir.path(), &identity).is_err());
        Ok(())
    }

    #[test]
    fn service_definitions_keep_their_lookup_and_require_a_free_slot() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let identity = "a".repeat(64);
        let mut plan = Plan {
            base: 300,
            ..Default::default()
        };
        let sources = Sources::read(dir.path(), &identity)?;
        let mut pending = Pending::default();
        let body = service::tests::fixture(11);
        let packet = trailer(0, 0, &body);
        assert!(pending.observe(&packet, &plan, &sources, false).is_err());
        for wrong in [injected::tests::fixture(11), service::tests::fixture(11)] {
            let mut bad = wrong;
            let tag = if service::tagged(&bad) {
                b"BIND"
            } else {
                b"SERV"
            };
            bad[..4].copy_from_slice(tag);
            assert!(
                !pending
                    .observe(&trailer(0, 0, &bad), &plan, &sources, true)?
                    .queued
            );
        }
        assert!(decode(&service::tests::fixture(100_000)).is_err());
        assert!(decode(&body[..7]).is_err());
        let observed = pending.observe(&packet, &plan, &sources, true)?;
        assert!(observed.queued);
        assert_eq!(observed.lookup_class, Some(11));
        assert_eq!(pending.publish(&sources)?, 1);
        let sources = Sources::read(dir.path(), &identity)?;
        assert_eq!(sources.bytes[0], body);
        assert_eq!(sources.path(0, &body).extension().unwrap(), "service");
        plan.forms = sources.fingerprints();
        plan.invokers.insert(
            0,
            injected::Host {
                id: 11,
                name: "test/Caller".into(),
            },
        );
        let mut plan: Plan = serde_json::from_slice(&serde_json::to_vec(&plan)?)?;
        let code = plan.kernel(&sources)?;
        assert!(code.contains("OFFSET boom_class300,0"));
        assert!(!code.contains("boom_s300_0"));
        assert!(!observe(&packet, &plan, &sources, true)?.queued);
        assert!(observe(&trailer(1, 1, &body), &plan, &sources, true)?.queued);
        plan.invokers.get_mut(&0).unwrap().name = "test/Other".into();
        assert!(plan.kernel(&sources).is_err());
        Ok(())
    }

    #[test]
    fn repeated_definitions_require_their_own_bit_across_word_boundaries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut sources = Sources::read(dir.path(), &"a".repeat(64))?;
        let bytes = fixture();
        for n in [
            31,
            32,
            33,
            63,
            64,
            65,
            99,
            100,
            127,
            128,
            191,
            224,
            LIMIT - 1,
            LIMIT,
        ] {
            sources.bytes = vec![bytes.clone(); n];
            let plan = Plan {
                forms: sources.fingerprints(),
                ..Default::default()
            };
            let mut data = trailer(0, 0, &bytes);
            for i in 0..n {
                let offset = 8 + (i / 32) * 8 + (i % 32) / 8;
                data[offset] |= 1 << (i % 8);
                data[offset + 4] |= 1 << (i % 8);
            }
            let obs = Pending::default().observe(&data, &plan, &sources, true)?;
            assert_eq!(obs.queued, n < LIMIT);
            assert_eq!(obs.additional_words.len(), n.div_ceil(32) - 1);
            assert!(obs.was_matched(n - 1));
            if n == 33 {
                assert_eq!(obs.masks(), ("0x1ffffffff".into(), "0x1ffffffff".into()));
                let json = serde_json::to_value(&obs)?;
                assert_eq!(json["matched"], u32::MAX);
                assert_eq!(json["additional_words"][0]["initialized"], 1);
            }
            if n < LIMIT {
                let mut outside = data.clone();
                outside[8 + (n / 32) * 8 + (n % 32) / 8] |= 1 << (n % 8);
                assert!(
                    Pending::default()
                        .observe(&outside, &plan, &sources, true)
                        .is_err()
                );
            }
            let last = n - 1;
            let offset = 8 + last / 32 * 8 + (last % 32) / 8;
            data[offset] &= !(1 << (last % 8));
            assert!(
                Pending::default()
                    .observe(&data, &plan, &sources, true)
                    .is_err()
            );
            data[offset + 4] &= !(1 << (last % 8));
            assert!(
                !Pending::default()
                    .observe(&data, &plan, &sources, true)?
                    .queued
            );
        }
        Ok(())
    }

    #[test]
    fn timer_sampling_requires_an_initialized_method_handle_across_usage_words() -> Result<()> {
        let last = 129;
        let b = fixture();
        let sources = Sources {
            bytes: vec![b; last + 1],
            ..Default::default()
        };
        let mut plan = Plan {
            forms: sources.fingerprints(),
            ..Default::default()
        };
        let mut data = trailer(0, 0, &[]);
        let at = 8 + 8 * (last / 32);
        data[at] = 2;
        let matched = Pending::default().observe(&data, &plan, &sources, false)?;
        assert!(!matched.initialized_form(&plan));
        data[at + 4] = 2;
        let initialized = Pending::default().observe(&data, &plan, &sources, false)?;
        assert!(initialized.initialized_form(&plan));
        let (proxy, _, _) = proxy::Entry::parse(&proxy::tests::fixture())?;
        plan.proxies.entries.insert(last, proxy);
        assert!(!initialized.initialized_form(&plan));
        Ok(())
    }

    #[test]
    fn old_wire_and_unclaimed_high_words_are_rejected() -> Result<()> {
        let mut old = trailer(0, 0, &fixture());
        old[..4].copy_from_slice(b"FORM");
        assert!(
            Pending::default()
                .observe(&old, &Plan::default(), &Sources::default(), true)
                .is_err()
        );
        let mut tail = trailer(0, 0, &[]);
        tail[TRAILER - 1] = 1;
        assert!(
            Pending::default()
                .observe(&tail, &Plan::default(), &Sources::default(), false)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn cache_orders_numeric_slots_across_three_digits_and_checks_the_digest() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let identity = "c".repeat(64);
        let mut sources = Sources::read(dir.path(), &identity)?;
        let bytes = fixture();
        for _ in 0..=101 {
            sources.append(&bytes)?;
            sources.bytes.push(bytes.clone());
        }
        let reloaded = Sources::read(dir.path(), &identity)?;
        assert_eq!(reloaded.bytes, sources.bytes);
        fs::rename(
            sources.path(100, &bytes),
            sources.directory.join("0100-fake.class"),
        )?;
        assert!(Sources::read(dir.path(), &identity).is_err());
        Ok(())
    }

    #[test]
    fn definition_trailers_are_bounded_and_require_provenance() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut sources = Sources::read(dir.path(), &"a".repeat(64))?;
        let b = fixture();
        let mut plan = Plan::default();
        for data in [
            vec![],
            trailer(1, 0, &[]),
            trailer(0, 1, &[]),
            trailer(0, 0, &vec![0; MAX_CLASS + 1]),
            trailer(0, 0, &b)[..TRAILER].to_vec(),
        ] {
            assert!(observe(&data, &plan, &sources, true).is_err());
        }
        let mut bad = b.clone();
        let pos = bad.len() - 7;
        bad[pos] = 0;
        assert!(parse(&bad).is_err());
        assert!(!observe(&trailer(0, 0, &bad), &plan, &sources, true)?.queued);
        assert!(!sources.directory.exists());
        sources.bytes = vec![b.clone(); LIMIT];
        plan.forms = sources.fingerprints();
        assert!(observe(&trailer(1, 2, &[]), &plan, &sources, false).is_err());
        assert!(!observe(&trailer(u32::MAX, u32::MAX, &b), &plan, &sources, true)?.queued);
        assert!(!sources.directory.exists());
        Ok(())
    }
}
