//! JDK 21 public proxies. Capture the named definition and its original bytes,
//! then compile a candidate. Only a matching defineClass1 can publish it.
use super::{
    batch_catalog::Catalog,
    batch_classes::CLIENT_MODULE_CAPACITY,
    classfile::ClassFile,
    client_hidden::MAX_CLASS,
    client_reflection::{member, offset},
    client_services::LOADERS,
    original_replay::ReplaySession,
};
use crate::bytecode::ClassOrigin;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

pub(super) const GENERATOR: &str = "jdk-dynamic-proxy";
pub(super) const SOURCE: &str = "boom:jdk-proxy-v1";
pub(super) const HOST: &str = "java/lang/reflect/Proxy$ProxyBuilder";
pub(super) const PARENT: &str = "java/lang/reflect/Proxy";
pub(super) const LOADER: &str = "java/lang/ClassLoader";
pub(super) const NATIVE: &str = "(Ljava/lang/ClassLoader;Ljava/lang/String;[BIILjava/security/ProtectionDomain;Ljava/lang/String;)Ljava/lang/Class;";
pub(super) const ROUTE: [(&str, &str, &str, u16); 2] = [
    (
        "java/lang/System$2",
        "defineClass",
        "(Ljava/lang/ClassLoader;Ljava/lang/String;[BLjava/security/ProtectionDomain;Ljava/lang/String;)Ljava/lang/Class;",
        1,
    ),
    (
        HOST,
        "defineProxyClass",
        "(Ljava/lang/reflect/Proxy$ProxyBuilder$ProxyClassContext;Ljava/util/List;)Ljava/lang/Class;",
        10,
    ),
];
const CTOR: &str = "(Ljava/lang/reflect/InvocationHandler;)V";
const LOOKUP: &str =
    "(Ljava/lang/invoke/MethodHandles$Lookup;)Ljava/lang/invoke/MethodHandles$Lookup;";
const METHOD: &str = "Ljava/lang/reflect/Method;";
const KERNEL: &str = include_str!("../../native/kernels/client_proxy.asm.inc");

pub(super) fn native(c: &Catalog) -> Result<(usize, usize)> {
    member(c, LOADER, "defineClass1", NATIVE, 0x108)
}
pub(super) fn tagged(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PRXY")
}

fn valid_name(name: &str) -> bool {
    let Some((module, id)) = name
        .strip_prefix("jdk.proxy")
        .and_then(|s| s.split_once(".$Proxy"))
    else {
        return false;
    };
    let serial = |s: &str| s.parse::<u64>().is_ok_and(|n| n.to_string() == s);
    module != "0" && serial(module) && serial(id)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    pub module: usize,
    pub loader: usize,
    pub name: String,
    pub methods: usize,
}

impl Entry {
    pub(super) fn parse(bytes: &[u8]) -> Result<(Self, &[u8], ClassFile)> {
        ensure!(
            tagged(bytes) && (16..=MAX_CLASS).contains(&bytes.len()),
            "Invalid named proxy envelope"
        );
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        let (module, loader, length) = (word(4), word(8), word(12));
        ensure!(
            (1..CLIENT_MODULE_CAPACITY).contains(&module)
                && loader < LOADERS.len()
                && (18..=56).contains(&length)
                && bytes.len() >= 16 + length + 16,
            "Invalid proxy identity"
        );
        let (name, raw) = bytes[16..].split_at(length);
        let name = std::str::from_utf8(name)?;
        ensure!(
            valid_name(name) && raw.get(4..8) == Some(&[0, 0, 0, 65]),
            "Invalid proxy name or version"
        );
        let class = ClassFile::parse(raw)?;
        let methods = class.methods.len();
        ensure!(
            class.name == name.replace('.', "/")
                && class.access == 0x11
                && class.super_name == PARENT
                && class.nest_host.is_none()
                && class.nest_members.is_none()
                && class.module.is_none()
                && class.permitted_subclasses.is_none()
                && class.record_components.is_none()
                && !class.interface_names.is_empty()
                && class.interface_names.iter().collect::<BTreeSet<_>>().len()
                    == class.interface_names.len()
                && class.field_info.len() >= 3
                && methods == class.field_info.len() + 3,
            "Invalid public proxy hierarchy"
        );
        for (i, f) in class.field_info.iter().enumerate() {
            ensure!(
                f.name == format!("m{i}")
                    && f.access == 0x1a
                    && f.descriptor == METHOD
                    && f.constant_value.is_none(),
                "Invalid proxy reflection field"
            );
        }
        let mut signatures = BTreeSet::new();
        for m in &class.methods {
            let sig = (m.name.as_str(), m.descriptor.as_str());
            let expected = match sig {
                ("<init>", CTOR) => 1,
                ("<clinit>", "()V") => 8,
                ("proxyClassLookup", LOOKUP) => 10,
                _ if !m.name.starts_with('<') => 0x11,
                _ => anyhow::bail!("Invalid proxy initializer"),
            };
            ensure!(
                m.access == expected && m.code.is_some() && signatures.insert(sig),
                "Invalid proxy method"
            );
        }
        for sig in [
            ("<init>", CTOR),
            ("<clinit>", "()V"),
            ("proxyClassLookup", LOOKUP),
            ("hashCode", "()I"),
            ("equals", "(Ljava/lang/Object;)Z"),
            ("toString", "()Ljava/lang/String;"),
        ] {
            ensure!(signatures.contains(&sig), "Missing generated proxy member");
        }
        Ok((
            Self {
                module,
                loader,
                name: name.to_owned(),
                methods,
            },
            raw,
            class,
        ))
    }
    pub(super) fn loader_name(&self) -> &'static str {
        LOADERS[self.loader]
    }
}

// A generated source is outside the input JARs. Encode the dynamic slot in
// its unique path so rebuilding the Class table never creates a static module.
pub(super) fn module(c: &Catalog, origin: &ClassOrigin) -> Result<usize> {
    let g = origin
        .generated
        .as_deref()
        .context("Missing proxy identity")?;
    let host = &c.nodes[c.lookup("bootstrap", HOST)?];
    let slot: usize = origin
        .jar_entry
        .strip_prefix("proxy/")
        .and_then(|p| p.split_once('/'))
        .context("Missing dynamic module slot")?
        .0
        .parse()?;
    ensure!(
        origin.source_id == SOURCE
            && origin.java_class_major == 65
            && valid_name(&origin.binary_name)
            && LOADERS.contains(&origin.loader.as_str())
            && (1..CLIENT_MODULE_CAPACITY).contains(&slot)
            && origin.jar_entry == format!("proxy/{slot}/{}.class", g.site)
            && g.generator == GENERATOR
            && g.abi == 1
            && g.site != 0
            && g.host_loader == "bootstrap"
            && g.host_class == HOST
            && g.host_source_id == "jdk:java.base"
            && host.origin.source_id == g.host_source_id
            && host.origin.generated.is_none()
            && host.origin.sha256 == g.host_sha256,
        "Changed named proxy origin"
    );
    Ok(slot)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub native: (usize, usize),
    pub chain: [(usize, usize); 2],
    pub entries: BTreeMap<usize, Entry>,
    pub module_name: usize,
}
impl Plan {
    pub(super) fn read(session: &ReplaySession<'_>) -> Result<Self> {
        let c = session.catalog();
        let mut chain = [(0, 0); 2];
        for (pair, (class, name, sig, access)) in chain.iter_mut().zip(ROUTE) {
            *pair = member(c, class, name, sig, access)?;
        }
        Ok(Self {
            native: native(c)?,
            chain,
            entries: BTreeMap::new(),
            module_name: offset(
                session,
                c.lookup("bootstrap", "java/lang/Module")?,
                "name",
                "Ljava/lang/String;",
            )?,
        })
    }

    pub(super) fn validate(&self, sources: &[Vec<u8>]) -> Result<()> {
        let mut identities = BTreeSet::new();
        ensure!(
            self.entries.keys().all(|&i| i < sources.len())
                && self.module_name < 1024
                && self.module_name.is_multiple_of(8),
            "Invalid proxy slots or Module.name offset"
        );
        for (i, bytes) in sources.iter().enumerate() {
            if tagged(bytes) {
                let (entry, _, _) = Entry::parse(bytes)?;
                ensure!(
                    self.native.1 != 0
                        && self.entries.get(&i) == Some(&entry)
                        && identities.insert((entry.loader, entry.name)),
                    "Repeated or changed proxy definition"
                );
            } else {
                ensure!(!self.entries.contains_key(&i), "Proxy slot changed kind");
            }
        }
        Ok(())
    }

    pub(super) fn kernel(&self, base: usize, sources: &[Vec<u8>], array: usize) -> Result<String> {
        self.validate(sources)?;
        if self.native.1 == 0 {
            return Ok(String::new());
        }
        let mut route = String::new();
        for (cid, method) in self.chain {
            writeln!(route, " DWORD {method},{cid}")?;
        }
        let mut table = String::new();
        let mut data = String::new();
        for (&slot, entry) in &self.entries {
            let bytes = &sources[slot];
            let id = base + slot;
            writeln!(
                table,
                " QWORD OFFSET pf_bytes{slot},OFFSET boom_class{id}\n DWORD {},{id},{},{},{},{},{} ,0",
                bytes.len(),
                entry.module,
                entry.loader,
                entry.name.len(),
                1u32 << (slot % 32),
                8 * (slot / 32)
            )?;
            writeln!(data, "pf_bytes{slot} LABEL BYTE")?;
            for chunk in bytes.chunks(32) {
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
        let mut out = KERNEL
            .replace("@PF_ROUTE@", &route)
            .replace("@PF_TABLE@", &table)
            .replace("@PF_DATA@", &data);
        for (tag, value) in [
            ("COUNT", self.entries.len()),
            ("MODULE_NAME", self.module_name),
            ("NATIVE", self.native.1),
            ("BYTES_ID", array),
            ("LOADERS", LOADERS.len()),
            ("CALL_DEPTH", super::numeric::CLIENT_CALL_DEPTH),
        ] {
            out = out.replace(&format!("@PF_{tag}@"), &value.to_string());
        }
        ensure!(!out.contains("@PF_"), "Unfilled proxy binding");
        Ok(out)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::compiler::client_hidden::{self, Pending, Sources};
    // A synthetic generator shape. Throw-only bodies keep this parser fixture
    // independent of any captured java.base class and its implementation.
    pub(in crate::compiler) fn fixture() -> Vec<u8> {
        let mut out = b"PRXY".to_vec();
        let name = b"jdk.proxy7.$Proxy4";
        for word in [68u32, 0, name.len() as u32] {
            out.extend(word.to_le_bytes());
        }
        out.extend(name);
        fn words(out: &mut Vec<u8>, data: &[u16]) {
            for n in data {
                out.extend(n.to_be_bytes());
            }
        }
        let strings = [
            "jdk/proxy7/$Proxy4",
            PARENT,
            "test/Marker",
            "m0",
            "m1",
            "m2",
            METHOD,
            "Code",
            "<init>",
            CTOR,
            "hashCode",
            "()I",
            "equals",
            "(Ljava/lang/Object;)Z",
            "toString",
            "()Ljava/lang/String;",
            "<clinit>",
            "()V",
            "proxyClassLookup",
            LOOKUP,
        ];
        words(&mut out, &[0xcafe, 0xbabe, 0, 65, 24]);
        for s in strings {
            out.push(1);
            words(&mut out, &[s.len() as u16]);
            out.extend(s.as_bytes());
        }
        for id in 1..=3 {
            out.extend([7, 0, id]);
        }
        words(&mut out, &[0x11, 21, 22, 1, 23, 3]);
        for id in 4..=6 {
            words(&mut out, &[0x1a, id, 7, 0]);
        }
        words(&mut out, &[6]);
        for (i, flags) in [1, 17, 17, 17, 8, 10].into_iter().enumerate() {
            let id = 9 + 2 * i as u16;
            words(
                &mut out,
                &[flags, id, id + 1, 1, 8, 0, 14, 1, 2, 0, 2, 0x01bf, 0, 0],
            );
        }
        words(&mut out, &[0]);
        out
    }

    #[test]
    fn named_proxy_envelope_checks_class_and_loader() -> Result<()> {
        let bytes = fixture();
        let (entry, raw, class) = Entry::parse(&bytes)?;
        assert_eq!((entry.module, entry.loader, entry.methods), (68, 0, 6));
        assert_eq!(class.name, "jdk/proxy7/$Proxy4");
        assert_eq!(raw, &bytes[34..]);
        for (i, v) in [
            (0, 0),
            (4, 128),
            (8, 3),
            (12, 255),
            (25, b'8'),
            (33, b'5'),
            (41, 64),
        ] {
            let mut bad = bytes.clone();
            bad[i] = v;
            assert!(Entry::parse(&bad).is_err(), "accepted mutation at {i}");
        }
        for bad in [
            "jdk.proxy01.$Proxy0",
            "jdk.proxy1.$Proxy",
            "jdk.proxy1.$Proxy00",
            "jdk.proxy0.$Proxy1",
            "jdk.proxy1.$Proxy1.class",
        ] {
            assert!(!valid_name(bad));
        }
        for n in [0, 15, 16, 32, bytes.len() - 1] {
            assert!(Entry::parse(&bytes[..n]).is_err());
        }
        Ok(())
    }

    #[test]
    fn named_proxy_cannot_be_redefined_or_counted_as_two_methods() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut plan = client_hidden::Plan::default();
        plan.proxies.native = (5, 9);
        plan.first = 100;
        let bytes = fixture();
        let mut data = vec![0; client_hidden::TRAILER];
        data[..4].copy_from_slice(&client_hidden::MAGIC);
        data[4..8].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        data.extend(&bytes);
        let mut pending = Pending::default();
        let identity = "1".repeat(64);
        let mut sources = Sources::read(temp.path(), &identity)?;
        assert!(pending.observe(&data, &plan, &sources, false).is_err());
        assert!(pending.observe(&data, &plan, &sources, true)?.queued);
        let mut different = data.clone();
        different[client_hidden::TRAILER + 4] += 1;
        assert!(!pending.observe(&different, &plan, &sources, true)?.queued);
        assert_eq!(pending.publish(&sources)?, 1);
        sources = Sources::read(temp.path(), &identity)?;
        assert_eq!(sources.bytes, [bytes.clone()]);
        sources.bytes.push(client_hidden::tests::fixture());
        plan.forms = sources.fingerprints();
        plan.proxies.entries.insert(0, Entry::parse(&bytes)?.0);
        assert_eq!(plan.end()?, 108);
        data[8] = 1;
        assert!(
            !Pending::default()
                .observe(&data, &plan, &sources, true)?
                .queued
        );
        let kernel = plan.kernel(&sources)?;
        assert!(kernel.contains("pf_bytes0 LABEL BYTE") && kernel.contains("hf_bytes1 LABEL BYTE"));
        assert!(!kernel.contains("hf_bytes0 LABEL BYTE"));
        plan.proxies.entries.get_mut(&0).unwrap().methods = 7;
        assert!(plan.kernel(&sources).is_err());
        Ok(())
    }
}
