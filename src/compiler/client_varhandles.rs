//! Bind signature-polymorphic VarHandle instructions to JDK 21 guards.
//! The linker creates its own AccessDescriptor. Only a MemberName resolved
//! to the exact guard read from the locked JDK can invoke compiled code.
use super::{
    batch_catalog::Header,
    batch_metadata::descriptor_id,
    batch_types::{Binding, descriptor},
    client_calls,
    client_graph::LinkInputs,
    client_poly::compiled,
    client_process::java,
    client_reflection::{member, offset},
    original_replay::ReplaySession,
    symbolic::{JavaType, MethodType},
    translation_ir::Class,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const OWNER: &str = "java/lang/invoke/VarHandle";
const GUARDS: &str = "java/lang/invoke/VarHandleGuards";
const APPENDIX: &str = "java/lang/invoke/VarHandle$AccessDescriptor";
const NATIVES: &str = "java/lang/invoke/MethodHandleNatives";
const LINKER: &str = "varHandleOperationLinkerMethod";
const LINK_DESC: &str = "(Ljava/lang/String;Ljava/lang/invoke/MethodType;[Ljava/lang/Object;)Ljava/lang/invoke/MemberName;";
const TYPE: &str = "java/lang/invoke/MethodType";
const TYPE_DESC: &str = "(Ljava/lang/Class;[Ljava/lang/Class;)Ljava/lang/invoke/MethodType;";
const MEMBER: &str = "java/lang/invoke/MemberName";
const RECEIVER: &str = "(Ljava/lang/invoke/VarHandle;";
const ERASED: &str = "([Ljava/lang/Object;)";
type Names = BTreeSet<String>;

// VarForm resolves a static method by mode name at run time. Restrict these
// roots to original java.base classes and modes declared on VarHandle.
#[derive(Default)]
pub(super) struct Callbacks {
    modes: Names,
    candidates: Vec<(usize, String)>,
    methods: BTreeSet<usize>,
}
impl Callbacks {
    pub(super) fn capture(&mut self, h: &Header) {
        if h.origin.source_id != "jdk:java.base"
            || h.origin.generated.is_some()
            || !(h.name.starts_with(OWNER) || h.name == NATIVES || h.name == TYPE)
        {
            return;
        }
        for m in &h.methods {
            if h.name == OWNER && m.access == 0x191 && declaration(&m.descriptor).is_some() {
                self.modes.insert(m.name.clone());
            }
            if m.code_sha256.is_none() || m.access & 0x508 != 8 {
                continue;
            }
            match h.name.as_str() {
                NATIVES if m.name == LINKER && m.descriptor == LINK_DESC && m.access == 0xa => {
                    self.methods.insert(m.id);
                }
                TYPE if m.name == "methodType" && m.descriptor == TYPE_DESC && m.access == 9 => {
                    self.methods.insert(m.id);
                }
                GUARDS
                    if m.name.starts_with("guard_")
                        && m.descriptor.starts_with(RECEIVER)
                        && m.access == 0x18 =>
                {
                    self.methods.insert(m.id);
                }
                n if n.starts_with(OWNER) && m.descriptor.starts_with(RECEIVER) => {
                    self.candidates.push((m.id, m.name.clone()));
                }
                _ => {}
            }
        }
    }
    pub(super) fn finish(mut self) -> BTreeSet<usize> {
        for (uid, name) in self.candidates {
            if self.modes.contains(&name) {
                self.methods.insert(uid);
            }
        }
        self.methods
    }
}

fn declaration(d: &str) -> Option<&str> {
    d.strip_prefix(ERASED)
        .filter(|s| matches!(*s, "Z" | "V" | "Ljava/lang/Object;"))
}

// The JDK linker uses basic carriers except for modes with a fixed
// boolean or void result. E.g. get(...):boolean and compareAndSet(...)
// have different guards even though both produce a JVM int stack value.
fn guard(ty: &MethodType, result: &str) -> Option<(String, String)> {
    fn basic(t: &JavaType) -> char {
        match t {
            JavaType::Object(_) | JavaType::Array { .. } => 'L',
            JavaType::Long => 'J',
            JavaType::Float => 'F',
            JavaType::Double => 'D',
            JavaType::Void => 'V',
            _ => 'I',
        }
    }
    fn push(desc: &mut String, t: char) {
        if t == 'L' {
            desc.push_str("Ljava/lang/Object;")
        } else {
            desc.push(t)
        }
    }
    let ret = match (result, &ty.result) {
        ("Z", JavaType::Boolean) => 'Z',
        ("V", JavaType::Void) => 'V',
        ("Ljava/lang/Object;", r) => basic(r),
        _ => return None,
    };
    let mut name = "guard_".to_owned();
    let mut desc = RECEIVER.to_owned();
    for p in &ty.parameters {
        let kind = basic(p);
        name.push(kind);
        push(&mut desc, kind);
    }
    name.push('_');
    name.push(ret);
    desc.push_str("Ljava/lang/invoke/VarHandle$AccessDescriptor;)");
    push(&mut desc, ret);
    Some((name, desc))
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Site {
    caller: usize,
    source: String,
    constant: u16,
    declaration: usize,
    name: String,
    result: String,
    descriptor: String,
    types: Vec<usize>,
    guard: usize,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Uses {
    site: Site,
    callers: BTreeSet<usize>,
}
#[derive(Default)]
pub(super) struct Requests {
    sites: BTreeMap<String, Uses>,
}

impl Requests {
    pub(super) fn capture(
        &mut self,
        session: &ReplaySession<'_>,
        class: &Class,
        b: &Binding,
        sha: String,
        name: String,
        desc: String,
    ) -> Result<()> {
        let c = session.catalog();
        let owner = java(c, OWNER)?;
        let node = &c.nodes[owner];
        let uid = b.resolved_method.context("Missing VarHandle declaration")?;
        let slot = node
            .method_ids
            .iter()
            .position(|&i| i == uid)
            .context("Different VarHandle provider")?;
        let m = &node.methods[slot];
        ensure!(
            b.opcode == 182
                && b.descriptor == desc
                && name == m.name
                && m.access == 0x191
                && sha == class.origin.sha256
                && class.methods.iter().any(|m| m.id == b.caller_method),
            "Changed VarHandle call {}",
            b.label
        );
        let result = declaration(&m.descriptor).context("Invalid VarHandle erasure")?;
        let ty = MethodType::parse(&desc)?;
        let Some((method, signature)) = guard(&ty, result) else {
            return Ok(());
        };
        let guards = java(c, GUARDS)?;
        if !c.nodes[guards]
            .methods
            .iter()
            .any(|m| m.name == method && m.descriptor == signature)
        {
            // Some foreign-memory shapes require a generated linker.
            return Ok(());
        }
        let target = member(c, GUARDS, &method, &signature, 0x18)?.1;
        let ids = std::iter::once(&ty.result)
            .chain(&ty.parameters)
            .map(|t| descriptor_id(c, session.universe(), &class.origin.loader, &descriptor(t)))
            .collect::<Result<Vec<_>>>();
        let Ok(types) = ids else { return Ok(()) };
        let site = Site {
            caller: class.class_id,
            source: sha,
            constant: b.constant,
            declaration: uid,
            name,
            result: result.into(),
            descriptor: desc,
            types,
            guard: target,
        };
        if let Some(old) = self.sites.get_mut(&b.label) {
            ensure!(old.site == site, "Conflicting VarHandle constant");
            old.callers.insert(b.caller_method);
        } else {
            self.sites.insert(
                b.label.clone(),
                Uses {
                    site,
                    callers: BTreeSet::from([b.caller_method]),
                },
            );
        }
        Ok(())
    }
    pub(super) fn build(
        mut self,
        s: &ReplaySession<'_>,
        link: &LinkInputs,
    ) -> Result<Option<Plan>> {
        self.sites.retain(|label, u| {
            link.imports(label) && !link.defines(label) && compiled(link, u.site.guard)
        });
        if self.sites.is_empty() {
            return Ok(None);
        }
        let c = s.catalog();
        let linker = member(c, NATIVES, LINKER, LINK_DESC, 0xa)?.1;
        let factory = member(c, TYPE, "methodType", TYPE_DESC, 9)?.1;
        let member_id = java(c, MEMBER)?;
        let appendix = java(c, APPENDIX)?;
        Ok(Some(Plan {
            sites: self.sites,
            handle: java(c, OWNER)?,
            guards: java(c, GUARDS)?,
            linker,
            factory,
            member: member_id,
            appendix,
            object_array: descriptor_id(c, s.universe(), "bootstrap", "[Ljava/lang/Object;")?,
            exact: offset(
                s,
                appendix,
                "symbolicMethodTypeExact",
                "Ljava/lang/invoke/MethodType;",
            )?,
            method: offset(
                s,
                member_id,
                "method",
                "Ljava/lang/invoke/ResolvedMethodName;",
            )?,
            resolution: offset(s, member_id, "resolution", "Ljava/lang/Object;")?,
            flags: offset(s, member_id, "flags", "I")?,
            owner: offset(s, member_id, "clazz", "Ljava/lang/Class;")?,
        }))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    sites: BTreeMap<String, Uses>,
    handle: usize,
    guards: usize,
    linker: usize,
    factory: usize,
    member: usize,
    appendix: usize,
    object_array: usize,
    exact: usize,
    method: usize,
    resolution: usize,
    flags: usize,
    owner: usize,
}

impl Plan {
    pub(super) fn verify(
        &self,
        link: &LinkInputs,
        requested: &Names,
        seen: &mut Names,
        methods: usize,
        primitives: usize,
        expected: &mut Names,
    ) -> Result<()> {
        ensure!(
            !self.sites.is_empty() && compiled(link, self.factory) && compiled(link, self.linker),
            "Missing VarHandle linker or type factory"
        );
        let mut guards = BTreeMap::new();
        let mut declarations = BTreeMap::new();
        for (label, u) in &self.sites {
            let s = &u.site;
            let ty = MethodType::parse(&s.descriptor)?;
            let key = guard(&ty, &s.result).context("Unsupported VarHandle result")?;
            let d = (&s.name, &s.result);
            ensure!(
                guards.insert(s.guard, key.clone()).is_none_or(|v| v == key)
                    && declarations.insert(s.declaration, d).is_none_or(|v| v == d)
                    && s.declaration < methods
                    && s.guard < methods
                    && compiled(link, s.guard)
                    && !s.name.is_empty()
                    && s.name.bytes().all(|b| b.is_ascii_alphabetic())
                    && s.caller < primitives
                    && s.constant != 0
                    && s.source.len() == 64
                    && s.source.bytes().all(|b| b.is_ascii_hexdigit())
                    && !u.callers.is_empty()
                    && u.callers.iter().all(|&m| compiled(link, m))
                    && s.types.len() == ty.parameters.len() + 1
                    && s.types.len() <= 255
                    && s.types
                        .iter()
                        .zip(std::iter::once(&ty.result).chain(&ty.parameters))
                        .all(|(&id, t)| {
                            if id < primitives {
                                matches!(t, JavaType::Array { .. } | JavaType::Object(_))
                            } else {
                                super::batch_metadata::PRIMITIVES
                                    .get(id - primitives)
                                    .is_some_and(|p| *p == descriptor(t))
                            }
                        })
                    && *label == client_calls::label(s.caller, s.constant, 182)
                    && requested.contains(label)
                    && seen.insert(label.clone())
                    && expected.insert(label.clone()),
                "Invalid VarHandle adapter {label}"
            );
        }
        Ok(())
    }

    pub(super) fn emit(&self, body: &mut String) -> Result<()> {
        let mut kernel = include_str!("../../native/kernels/client_varhandles.asm.inc").to_owned();
        for (token, id) in [
            ("TYPE", self.factory),
            ("LINKER", self.linker),
            ("HANDLE", self.handle),
            ("MEMBER", self.member),
            ("OBJECTS", self.object_array),
            ("APPENDIX", self.appendix),
            ("GUARDS", self.guards),
            ("EXACT", self.exact),
            ("METHOD", self.method),
            ("RESOLUTION", self.resolution),
            ("FLAGS", self.flags),
            ("OWNER", self.owner),
        ] {
            kernel = kernel.replace(&format!("@{token}@"), &id.to_string());
        }
        ensure!(!kernel.contains('@'), "Missing VarHandle offsets");
        body.push_str(&kernel);
        for (i, (label, u)) in self.sites.iter().enumerate() {
            let s = &u.site;
            let target = s.guard;
            let argc = s.types.len() - 1;
            body.push_str(&format!(".data?\nALIGN 8\nvh_cache{i} QWORD ?\n.const\nALIGN 8\nvh_site{i} DWORD {argc},{target},{}\n DWORD 0\n QWORD OFFSET boom_m{target},OFFSET vh_cache{i},OFFSET vh_name{i}\n",s.name.len()));
            for chunk in s.types.chunks(20) {
                body.push_str(&format!(
                    " DWORD {}\n",
                    chunk
                        .iter()
                        .map(usize::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
            let words = s
                .name
                .encode_utf16()
                .map(|k| k.to_string())
                .collect::<Vec<_>>()
                .join(",");
            body.push_str(&format!("vh_name{i} WORD {words}\n.code\n{label} PROC\n lea r8,vh_site{i}\n jmp vh_execute\n{label} ENDP\n"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guard_selection_follows_erased_coordinates_and_declared_results() -> Result<()> {
        let parsed = |d: &str, r: &str| guard(&MethodType::parse(d).unwrap(), r);
        let cas = parsed("(Ljava/lang/String;[II)Z", "Z").unwrap();
        assert_eq!(cas.0, "guard_LLI_Z");
        assert_eq!(
            cas.1,
            "(Ljava/lang/invoke/VarHandle;Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/invoke/VarHandle$AccessDescriptor;)Z"
        );
        assert_eq!(
            parsed("(Ljava/lang/String;)Z", "Ljava/lang/Object;")
                .unwrap()
                .0,
            "guard_L_I"
        );
        assert_eq!(parsed("([BIS)V", "V").unwrap().0, "guard_LII_V");
        assert_eq!(
            parsed("()Ljava/lang/String;", "Ljava/lang/Object;")
                .unwrap()
                .0,
            "guard__L"
        );
        assert_eq!(
            parsed("(Ljava/lang/Object;JJ)Z", "Z").unwrap().0,
            "guard_LJJ_Z"
        );
        assert!(parsed("(J)I", "V").is_none());
        assert!(parsed("(I)V", "Z").is_none());
        assert_eq!(declaration("([Ljava/lang/Object;)Z"), Some("Z"));
        assert!(declaration("(Ljava/lang/Object;)Z").is_none());
        Ok(())
    }
}
