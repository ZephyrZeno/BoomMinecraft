//! Named classes generated at run time by java.base's ClassSpecializer.
//! The stored class is an AOT candidate. The original VM call publishes it.
use super::{
    batch_catalog::Catalog, classfile::ClassFile, client_hidden::MAX_CLASS,
    client_reflection::member,
};
use crate::{bytecode::ClassOrigin, files};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const GENERATOR: &str = "jdk-bound-species";
pub(super) const SOURCE: &str = "boom:bound-species-v1";
pub(super) const HOST: &str = "java/lang/invoke/BoundMethodHandle";
pub(super) const PREFIX: &str = "java/lang/invoke/BoundMethodHandle$Species_";
pub(super) const METHODS: usize = 9;
const FACTORY: &str = "java/lang/invoke/ClassSpecializer$Factory";
const DATA: &str = "java/lang/invoke/BoundMethodHandle$SpeciesData";
const SD: &str = "Ljava/lang/invoke/BoundMethodHandle$SpeciesData;";
const BMH: &str = "Ljava/lang/invoke/BoundMethodHandle;";
const HEAD: &str = "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/LambdaForm;";
const OBJ: &str = "Ljava/lang/Object;";
pub(super) const ROUTE: [(&str, &str, &str, u16); 5] = [
    (
        "java/lang/invoke/MethodHandles$Lookup$ClassDefiner",
        "defineClass",
        "(Z)Ljava/lang/Class;",
        0,
    ),
    (
        FACTORY,
        "generateConcreteSpeciesCode",
        "(Ljava/lang/String;Ljava/lang/invoke/ClassSpecializer$SpeciesData;)Ljava/lang/Class;",
        0,
    ),
    (
        FACTORY,
        "loadSpecies",
        "(Ljava/lang/invoke/ClassSpecializer$SpeciesData;)Ljava/lang/invoke/ClassSpecializer$SpeciesData;",
        0,
    ),
    (
        "java/lang/invoke/ClassSpecializer",
        "findSpecies",
        "(Ljava/lang/Object;)Ljava/lang/invoke/ClassSpecializer$SpeciesData;",
        17,
    ),
    (
        DATA,
        "extendWith",
        "(Ljava/lang/invoke/LambdaForm$BasicType;)Ljava/lang/invoke/BoundMethodHandle$SpeciesData;",
        0,
    ),
];

pub(super) fn tagged(bytes: &[u8]) -> bool {
    bytes.starts_with(b"SPCS")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    pub name: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(Default))]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub host: usize,
    pub chain: [(usize, usize); 7],
    pub entries: BTreeMap<usize, Entry>,
}

impl Plan {
    pub(super) fn read(c: &Catalog, shared: &[(usize, usize); 4]) -> Result<Self> {
        let host = c.lookup("bootstrap", HOST)?;
        let mut chain = [(0, 0); 7];
        chain[..2].copy_from_slice(&shared[..2]);
        for (pair, (owner, name, sig, access)) in chain[2..].iter_mut().zip(ROUTE) {
            *pair = member(c, owner, name, sig, access)?;
        }
        Ok(Self {
            host,
            chain,
            entries: BTreeMap::new(),
        })
    }

    pub(super) fn validate(&self, sources: &[Vec<u8>]) -> Result<()> {
        let mut names = BTreeSet::new();
        for (i, bytes) in sources.iter().enumerate().filter(|(_, b)| tagged(b)) {
            let (entry, _, _) = parse(bytes)?;
            ensure!(
                self.entries.get(&i) == Some(&entry) && names.insert(entry.name),
                "Changed or duplicate bound species"
            );
        }
        ensure!(
            names.len() == self.entries.len(),
            "Missing bound species source"
        );
        Ok(())
    }
}

pub(super) fn parent(c: &Catalog, origin: &ClassOrigin) -> Result<usize> {
    let g = origin
        .generated
        .as_deref()
        .context("Missing species origin")?;
    let id = c.lookup("bootstrap", HOST)?;
    let host = &c.nodes[id];
    ensure!(
        origin.source_id == SOURCE
            && origin.loader == "bootstrap"
            && origin.java_class_major == 65
            && origin.jar_entry == format!("species/{}.class", g.site)
            && g.generator == GENERATOR
            && g.abi == 1
            && g.site != 0
            && g.host_loader == "bootstrap"
            && g.host_class == HOST
            && g.host_source_id == "jdk:java.base"
            && host.origin.source_id == g.host_source_id
            && host.origin.generated.is_none()
            && host.origin.sha256 == g.host_sha256,
        "Different species host"
    );
    shape(&origin.binary_name.replace('.', "/"))?;
    Ok(id)
}

// The transform with a double or long suffix has to fit the JVM's
// 255-slot bound including the handle, MethodType and LambdaForm.
fn shape(name: &str) -> Result<&str> {
    let shape = name
        .strip_prefix(PREFIX)
        .context("Missing bound species prefix")?;
    ensure!(
        !shape.is_empty()
            && shape.bytes().all(|b| b"LIJFD".contains(&b))
            && slots(shape) + 5 <= 255,
        "Invalid bound species shape"
    );
    Ok(shape)
}
fn slots(shape: &str) -> usize {
    shape.len() + shape.bytes().filter(|b| matches!(b, b'J' | b'D')).count()
}
fn desc(kind: u8) -> &'static str {
    match kind {
        b'L' => OBJ,
        b'I' => "I",
        b'J' => "J",
        b'F' => "F",
        b'D' => "D",
        _ => unreachable!(),
    }
}
fn field_name(kind: u8, index: usize) -> String {
    format!("arg{}{index}", char::from(kind))
}

pub(super) fn parse(bytes: &[u8]) -> Result<(Entry, &[u8], ClassFile)> {
    ensure!(
        tagged(bytes) && (16..=MAX_CLASS).contains(&bytes.len()),
        "Invalid species envelope"
    );
    let length = u32::from_le_bytes(bytes[4..8].try_into()?) as usize;
    ensure!(length <= bytes.len() - 16, "Invalid species name length");
    let (name, raw) = bytes[8..].split_at(length);
    let name = std::str::from_utf8(name)?;
    let args = shape(name)?;
    ensure!(
        raw[4..8] == [0, 0, 0, 65],
        "Different species class version"
    );
    let c = ClassFile::parse(raw)?;
    ensure!(
        c.name == name
            && c.access == 0x30
            && c.super_name == HOST
            && c.interfaces == 0
            && c.nest_members.is_none()
            && c.nest_host.is_none()
            && c.enclosing_class.is_none()
            && c.declaring_class.is_none()
            && c.permitted_subclasses.is_none()
            && c.record_components.is_none()
            && c.declared_members.is_empty()
            && c.methods.len() == METHODS
            && c.field_info.len() == args.len() + 1,
        "Different generated species class"
    );
    for (i, f) in c.field_info.iter().enumerate() {
        let (key, ty, access) = if i == 0 {
            ("BMH_SPECIES".into(), SD, 8)
        } else {
            let kind = args.as_bytes()[i - 1];
            (field_name(kind, i - 1), desc(kind), 16)
        };
        ensure!(
            f.name == key && f.descriptor == ty && f.access == access && f.constant_value.is_none(),
            "Different species field {i}"
        );
    }
    verify_bodies(&c, args)?;
    Ok((
        Entry {
            name: name.into(),
            sha256: files::digest_bytes(raw).sha256,
        },
        raw,
        c,
    ))
}

// Match symbolic references, not constant-pool numbering. These checks do
// not generate any bytecode. The backend translates the supplied classfile.
struct Body<'a> {
    class: &'a ClassFile,
    bytes: &'a [u8],
}
impl<'a> Body<'a> {
    fn open(
        class: &'a ClassFile,
        index: usize,
        name: &str,
        sig: &str,
        access: u16,
        stack: usize,
        locals: usize,
    ) -> Result<Self> {
        let m = &class.methods[index];
        let code = m.code.as_ref().context("Missing species body")?;
        ensure!(
            m.name == name
                && m.descriptor == sig
                && m.access == access
                && code.handlers.is_empty()
                && usize::from(code.max_stack) >= stack
                && usize::from(code.max_locals) == locals,
            "Different bound species method {name}"
        );
        Ok(Self {
            class,
            bytes: &code.bytes,
        })
    }
    fn op(&mut self, op: u8) -> Result<()> {
        self.bytes = self
            .bytes
            .strip_prefix(&[op])
            .context("Different bound species instruction")?;
        Ok(())
    }
    fn index(&mut self, op: u8) -> Result<u16> {
        self.op(op)?;
        let (operand, rest) = self
            .bytes
            .split_at_checked(2)
            .context("Truncated species reference")?;
        self.bytes = rest;
        Ok(u16::from_be_bytes(operand.try_into()?))
    }
    fn member(&mut self, op: u8, owner: &str, name: &str, sig: &str) -> Result<()> {
        let i = self.index(op)?;
        let (c, m, d) = if matches!(op, 0xb2 | 0xb4 | 0xb5) {
            self.class.field_reference(i)?
        } else {
            self.class.method_reference(i)?
        };
        ensure!(
            c == owner && m == name && d == sig,
            "Different species reference {owner}.{name}"
        );
        Ok(())
    }
    fn ty(&mut self, op: u8, name: &str) -> Result<()> {
        let index = self.index(op)?;
        ensure!(
            self.class.constant_class(index)? == name,
            "Different species class reference"
        );
        Ok(())
    }
    fn load(&mut self, kind: u8, index: usize) -> Result<()> {
        let ty = b"IJFDL"
            .iter()
            .position(|&v| v == kind)
            .context("Unknown species type")? as u8;
        let index = u8::try_from(index)?;
        if index < 4 {
            self.op(0x1a + ty * 4 + index)
        } else {
            self.op(0x15 + ty)?;
            self.op(index)
        }
    }
    fn end(mut self, op: u8) -> Result<()> {
        self.op(op)?;
        ensure!(self.bytes.is_empty(), "Trailing species code");
        Ok(())
    }
}

fn verify_bodies(c: &ClassFile, args: &str) -> Result<()> {
    let fields = args.bytes().map(desc).collect::<String>();
    let n = slots(args);
    let constructor = format!("({HEAD}{fields})V");
    let mut data = Body::open(c, 0, "speciesData", &format!("(){SD}"), 16, 1, 1)?;
    data.member(0xb2, &c.name, "BMH_SPECIES", SD)?;
    data.end(0xb0)?;

    let mut init = Body::open(c, 1, "<init>", &constructor, 2, 3, n + 3)?;
    for i in 0..3 {
        init.load(b'L', i)?;
    }
    init.member(0xb7, HOST, "<init>", &format!("({HEAD})V"))?;
    let mut make = Body::open(
        c,
        2,
        "make",
        &format!("({HEAD}{fields}){BMH}"),
        8,
        n + 4,
        n + 2,
    )?;
    make.ty(0xbb, &c.name)?;
    make.op(0x59)?;
    make.load(b'L', 0)?;
    make.load(b'L', 1)?;
    let mut at = 2;
    for (i, k) in args.bytes().enumerate() {
        init.load(b'L', 0)?;
        init.load(k, at + 1)?;
        init.member(0xb5, &c.name, &field_name(k, i), desc(k))?;
        make.load(k, at)?;
        at += if matches!(k, b'J' | b'D') { 2 } else { 1 };
    }
    init.end(0xb1)?;
    make.member(0xb7, &c.name, "<init>", &constructor)?;
    make.end(0xb0)?;

    // ClassSpecializer assigns transform slots L, I, J, F, D, then copy.
    for (i, &k) in b"LIJFD".iter().chain([&0]).enumerate() {
        let (name, tail) = if k == 0 {
            ("copyWith".into(), "")
        } else {
            (format!("copyWithExtend{}", char::from(k)), desc(k))
        };
        let width = if k == 0 {
            0
        } else if matches!(k, b'J' | b'D') {
            2
        } else {
            1
        };
        let mut copy = Body::open(
            c,
            3 + i,
            &name,
            &format!("({HEAD}{tail}){BMH}"),
            16,
            n + 3 + width,
            3 + width,
        )?;
        copy.member(0xb2, &c.name, "BMH_SPECIES", SD)?;
        copy.op(3 + i as u8)?;
        copy.member(
            0xb6,
            DATA,
            "transformHelper",
            "(I)Ljava/lang/invoke/MethodHandle;",
        )?;
        copy.load(b'L', 1)?;
        copy.load(b'L', 2)?;
        for (j, kind) in args.bytes().enumerate() {
            copy.load(b'L', 0)?;
            copy.member(0xb4, &c.name, &field_name(kind, j), desc(kind))?;
        }
        if k != 0 {
            copy.load(k, 3)?;
        }
        copy.member(
            0xb6,
            "java/lang/invoke/MethodHandle",
            "invokeBasic",
            &format!("({OBJ}{OBJ}{fields}{tail}){OBJ}"),
        )?;
        copy.ty(0xc0, HOST)?;
        copy.end(0xb0)?;
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::compiler::client_hidden::{self, Pending, Sources};
    // Synthetic LI template. Pool order and metadata differ from the
    // on-demand JDK generator so no slot relies on a specific pool index.
    pub(crate) fn fixture() -> Vec<u8> {
        #[derive(Default)]
        struct Pool(Vec<Vec<u8>>);
        impl Pool {
            fn put(&mut self, v: Vec<u8>) -> u8 {
                self.0.push(v);
                u8::try_from(self.0.len()).unwrap()
            }
            fn text(&mut self, s: &str) -> u8 {
                let mut v = vec![1, 0, u8::try_from(s.len()).unwrap()];
                v.extend(s.as_bytes());
                self.put(v)
            }
            fn class(&mut self, s: &str) -> u8 {
                let n = self.text(s);
                self.put(vec![7, 0, n])
            }
            fn reference(&mut self, tag: u8, c: u8, n: u8, d: u8) -> u8 {
                let x = self.put(vec![12, 0, n, 0, d]);
                self.put(vec![tag, 0, c, 0, x])
            }
        }
        let name = format!("{PREFIX}LI");
        let mut p = Pool::default();
        let this = p.class(&name);
        let parent = p.class(HOST);
        let species = p.class(DATA);
        let mh = p.class("java/lang/invoke/MethodHandle");
        let code = p.text("Code");
        let mut body = vec![0, 48, 0, this, 0, parent, 0, 0, 0, 3];
        let mut refs = vec![];
        for (access, n, d) in [
            (8, "BMH_SPECIES", SD),
            (16, "argL0", OBJ),
            (16, "argI1", "I"),
        ] {
            let n = p.text(n);
            let d = p.text(d);
            refs.push(p.reference(9, this, n, d));
            body.extend([0, access, 0, n, 0, d, 0, 0]);
        }
        let [sd, l, i]: [u8; 3] = refs.try_into().unwrap();
        body.extend([0, 9]);
        let mut method =
            |p: &mut Pool, access: u8, name: &str, desc: &str, locals: u8, ops: &[u8]| {
                let len = ops.len() as u8;
                body.extend([
                    0,
                    access,
                    0,
                    p.text(name),
                    0,
                    p.text(desc),
                    0,
                    1,
                    0,
                    code,
                    0,
                    0,
                    0,
                    len + 12,
                    0,
                    7,
                    0,
                    locals,
                    0,
                    0,
                    0,
                    len,
                ]);
                body.extend(ops);
                body.extend([0; 4]);
            };
        // Code attributes follow the method count.
        let init = p.text("<init>");
        let sup = p.text(&format!("({HEAD})V"));
        let ctor = format!("({HEAD}{OBJ}I)V");
        let own = p.text(&ctor);
        let base_init = p.reference(10, parent, init, sup);
        let new_init = p.reference(10, this, init, own);
        method(
            &mut p,
            16,
            "speciesData",
            &format!("(){SD}"),
            1,
            &[0xb2, 0, sd, 0xb0],
        );
        method(
            &mut p,
            2,
            "<init>",
            &ctor,
            5,
            &[
                42, 43, 44, 183, 0, base_init, 42, 45, 181, 0, l, 42, 21, 4, 181, 0, i, 177,
            ],
        );
        method(
            &mut p,
            8,
            "make",
            &format!("({HEAD}{OBJ}I){BMH}"),
            4,
            &[187, 0, this, 89, 42, 43, 44, 29, 183, 0, new_init, 176],
        );
        let n = p.text("transformHelper");
        let d = p.text("(I)Ljava/lang/invoke/MethodHandle;");
        let helper = p.reference(10, species, n, d);
        let invoke = p.text("invokeBasic");
        for (slot, (suffix, ty, load, locals)) in [
            ("ExtendL", OBJ, 45, 4),
            ("ExtendI", "I", 29, 4),
            ("ExtendJ", "J", 33, 5),
            ("ExtendF", "F", 37, 4),
            ("ExtendD", "D", 41, 5),
            ("", "", 0, 3),
        ]
        .into_iter()
        .enumerate()
        {
            let d = p.text(&format!("({OBJ}{OBJ}{OBJ}I{ty}){OBJ}"));
            let target = p.reference(10, mh, invoke, d);
            let mut ops = vec![
                178,
                0,
                sd,
                3 + slot as u8,
                182,
                0,
                helper,
                43,
                44,
                42,
                180,
                0,
                l,
                42,
                180,
                0,
                i,
            ];
            if load != 0 {
                ops.push(load);
            }
            ops.extend([182, 0, target, 192, 0, parent, 176]);
            method(
                &mut p,
                16,
                &format!("copyWith{suffix}"),
                &format!("({HEAD}{ty}){BMH}"),
                locals,
                &ops,
            );
        }
        body.extend([0, 0]);
        let mut packet = b"SPCS".to_vec();
        packet.extend((name.len() as u32).to_le_bytes());
        packet.extend(name.as_bytes());
        packet.extend([202, 254, 186, 190, 0, 0, 0, 65, 0, p.0.len() as u8 + 1]);
        packet.extend(p.0.into_iter().flatten());
        packet.extend(body);
        packet
    }

    #[test]
    fn species_keep_nominal_identity_and_defer_initialization() -> Result<()> {
        let packet = fixture();
        let (entry, _, class) = parse(&packet)?;
        assert_eq!(class.name, format!("{PREFIX}LI"));
        let mut pending = Pending::default();
        let temp = tempfile::tempdir()?;
        let dir = temp.path().to_owned();
        let mut sources = Sources {
            directory: dir.clone(),
            bytes: vec![],
        };
        let mut plan = client_hidden::Plan::default();
        let mut wire = vec![0; client_hidden::TRAILER];
        wire[..4].copy_from_slice(&client_hidden::MAGIC);
        wire[4..8].copy_from_slice(&(packet.len() as u32).to_le_bytes());
        wire.extend(&packet);
        assert!(pending.observe(&wire, &plan, &sources, false).is_err());
        assert!(pending.observe(&wire, &plan, &sources, true)?.queued);
        assert!(!pending.observe(&wire, &plan, &sources, true)?.queued);
        assert_eq!(pending.publish(&sources)?, 1);
        sources.bytes.push(packet);
        plan.forms = sources.fingerprints();
        plan.species.entries.insert(0, entry);
        assert_eq!(plan.end()?, 9);
        let asm = plan.kernel(&sources)?;
        assert!(asm.contains("OFFSET boom_species_gate0"));
        wire[8] = 1;
        assert!(
            !Pending::default()
                .observe(&wire, &plan, &sources, true)?
                .queued
        );
        wire[12] = 1;
        assert!(
            Pending::default()
                .observe(&wire, &plan, &sources, true)
                .is_err()
        );
        plan.species.entries.get_mut(&0).unwrap().sha256.clear();
        assert!(plan.kernel(&sources).is_err());
        Ok(())
    }

    #[test]
    fn changed_binding_shape_and_bytecode_cannot_be_reused() -> Result<()> {
        for s in ["", "LX", "I/", "LI;", "L0", &"D".repeat(126)] {
            assert!(shape(&format!("{PREFIX}{s}")).is_err());
        }
        let x = fixture();
        let (_, raw, _) = parse(&x)?;
        let start = x.len() - raw.len();
        for (pat, off) in [
            (&b"argI1"[..], 4),
            (&[42, 21, 4, 181][..], 2),
            (&[192, 0][..], 0),
            (&b"transformHelper"[..], 2),
            (&b"copyWithExtendJ"[..], 14),
            (&[0xb2, 0][..], 0),
        ] {
            let mut changed = x.clone();
            let pos = raw.windows(pat.len()).position(|b| b == pat).unwrap();
            changed[start + pos + off] ^= 1;
            assert!(parse(&changed).is_err());
        }
        for i in [0, 4, 7, 8, start - 1, start + 7] {
            let mut changed = x.clone();
            changed[i] ^= 1;
            assert!(parse(&changed).is_err());
        }
        Ok(())
    }
}
