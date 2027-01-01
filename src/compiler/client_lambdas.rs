//! Client LambdaMetafactory expansion. The compiler derives ordinary class
//! bytes from original constants and sends their methods through the same
//! symbolic decoder, verifier, MASM emitter and receiver tables as the caller.
use super::{
    batch_catalog::Catalog,
    batch_compile::{ASSEMBLY_BODY_BUDGET, AssemblyBodies, Symbols, write_unit},
    batch_types::{Binding, Environment},
    classfile::{ClassFile, DynamicSite, MethodHandle},
    client_calls::{self, Expansion},
    client_graph::LinkInputs,
    client_metadata::{AssemblyPass, Group},
    hierarchy,
    lambdas::{self, Plan},
    original_replay::ReplaySession,
    symbolic::Constant,
    translation_ir::{self, Class},
};
use crate::{
    bytecode::{ClassArchives, ClassOrigin},
    files,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Cursor, Write},
    path::Path,
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

type Ids = BTreeSet<usize>;
type Names = BTreeSet<String>;
const OWNER: &str = "java/lang/invoke/LambdaMetafactory";
const DIR: &str = "lambda-factories";

pub(super) fn matches_handle(
    h: &MethodHandle,
    owner: &str,
    name: &str,
    descriptor: &str,
    interface: bool,
    opcode: u8,
) -> bool {
    h.owner == owner
        && h.name == name
        && h.descriptor == descriptor
        && h.interface == interface
        && matches!(
            (h.reference_kind, opcode),
            (5, 182) | (6, 184) | (7 | 8, 183) | (9, 185)
        )
}

pub(super) fn recognizes(b: &Binding) -> bool {
    b.kind == "invokedynamic"
        && b.protocol
            .as_deref()
            .is_some_and(|p| p.starts_with("java/lang/invoke/LambdaMetafactory."))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    pub caller: usize,
    pub constant: u16,
    pub bootstrap: usize,
    pub class: usize,
    pub constructor: usize,
    pub factory: usize,
    pub sam: usize,
    pub initializer: Option<usize>,
}
impl Entry {
    pub(super) fn methods(&self) -> impl Iterator<Item = usize> {
        [self.constructor, self.factory, self.sam]
            .into_iter()
            .chain(self.initializer)
    }
    pub(super) fn classes(&self) -> [usize; 2] {
        [self.bootstrap, self.class]
    }
    fn label(&self) -> String {
        client_calls::label(self.caller, self.constant, 186)
    }
}

pub(super) struct Generated {
    pub entry: Entry,
    pub ir: Class,
    pub raw: ClassFile,
    pub plan: Plan,
    interface: usize,
    source: DynamicSite,
}

#[derive(Default)]
pub(super) struct Pool {
    generated: BTreeMap<usize, Generated>,
    entries: BTreeMap<(usize, u16), usize>,
    rejected: BTreeMap<(usize, u16), String>,
    bootstrap_method: usize,
    bootstrap_sha256: String,
}

fn template(
    session: &ReplaySession<'_>,
    host: &Class,
    original: &ClassFile,
    constant: u16,
    bootstrap: usize,
    id: usize,
    first: usize,
) -> Result<Generated> {
    let catalog = session.catalog();
    let caller = host.class_id;
    let loader = &host.origin.loader;
    let source = original.dynamic_site(constant)?;
    let plan = Plan::parse(original, constant)?;
    ensure!(
        catalog.find(loader, &plan.class_name).is_none(),
        "Lambda name collision"
    );
    let interface = catalog.lookup(loader, &plan.interface)?;
    let iface = &catalog.nodes[interface];
    ensure!(
        iface.access & 0x200 != 0
            && (iface.access & 1 != 0 || catalog.same_package(caller, interface)?),
        "Inaccessible lambda interface"
    );
    catalog.ancestors(interface)?;
    let sam =
        hierarchy::resolve_method(catalog, interface, &plan.method, &plan.sam_descriptor, true)?;
    ensure!(
        sam.access & 0x409 == 0x401,
        "Lambda declaration is not a public abstract instance method"
    );
    let h = &plan.implementation;
    let symbolic = catalog.lookup(loader, &h.owner)?;
    let target = hierarchy::resolve_method(catalog, symbolic, &h.name, &h.descriptor, h.interface)?;
    catalog.accessible(caller, symbolic, &target)?;
    ensure!(
        (target.access & 8 != 0) == (h.reference_kind == 6)
            && (h.name == "<init>") == (h.reference_kind == 8)
            && h.name != "<clinit>"
            && (h.reference_kind != 8 || symbolic == target.owner)
            && (h.reference_kind != 5 || !h.interface)
            && (h.reference_kind != 9 || h.interface),
        "Incompatible lambda implementation handle"
    );
    let env = Environment::new(catalog, session.universe(), session.layouts(), caller, 0);
    plan.validate_types(|a, b| env.lambda_assignable(&a.0, &b.0))?;
    let (bytes, origin) = plan.definition(&host.origin)?;
    let ir = translation_ir::lower_lambda(&bytes, id, &origin, first)?;
    let raw = ClassFile::parse(&bytes)?;
    ensure!(
        ir.methods
            .iter()
            .all(|m| m.diagnostic.is_none() && m.body.is_some() && m.code_sha256.is_some()),
        "Invalid generated method IR"
    );
    let ctor = ir.methods.first().context("Lambda constructor missing")?;
    let factory = ir.methods.get(1).context("Lambda factory missing")?;
    let sam = ir.methods.get(2).context("Lambda SAM missing")?;
    ensure!(
        ctor.name == "<init>"
            && factory.name == lambdas::FACTORY
            && factory.descriptor == plan.factory_descriptor
            && sam.name == plan.method
            && sam.descriptor == plan.sam_descriptor
            && ir.methods.len()
                == if plan.factory_descriptor.starts_with("()") {
                    4
                } else {
                    3
                }
            && ir
                .methods
                .get(3)
                .is_none_or(|m| m.name == "<clinit>" && m.descriptor == "()V"),
        "Wrong lambda template methods"
    );
    let entry = Entry {
        caller,
        constant,
        bootstrap,
        class: id,
        constructor: ctor.id,
        factory: factory.id,
        sam: sam.id,
        initializer: ir.methods.get(3).map(|m| m.id),
    };
    Ok(Generated {
        entry,
        ir,
        raw,
        plan,
        interface,
        source,
    })
}

impl Pool {
    pub(super) fn discover(session: &ReplaySession<'_>, hosts: &Ids) -> Result<Self> {
        let catalog = session.catalog();
        let bootstrap = catalog.lookup("bootstrap", OWNER)?;
        let node = &catalog.nodes[bootstrap];
        let pos = node
            .methods
            .iter()
            .position(|m| {
                m.name == "metafactory" && m.descriptor == lambdas::BOOTSTRAP && m.access == 9
            })
            .context("Standard metafactory declaration missing")?;
        ensure!(
            node.origin.source_id == "jdk:java.base" && node.origin.generated.is_none(),
            "Non-JDK metafactory"
        );
        let mut out = Self {
            bootstrap_method: node.method_ids[pos],
            bootstrap_sha256: node.origin.sha256.clone(),
            ..Self::default()
        };
        let mut next = catalog.methods;
        // Establish a deterministic nominal world before assigning array IDs.
        // No factory executes, and methods enter the graph only via call edges.
        session.visit_classes(hosts, &ClassArchives::default(), |host, raw| {
            ensure!(
                host.origin.generated.is_none(),
                "Unexpected generated lambda host"
            );
            for (&cp, value) in &host.constants {
                let Constant::InvokeDynamic(site) = value else {
                    continue;
                };
                if site.bootstrap.owner != OWNER {
                    continue;
                }
                let key = (host.class_id, cp);
                let id = catalog.nodes.len() + out.generated.len();
                match template(session, host, raw, cp, bootstrap, id, next) {
                    Ok(g) => {
                        ensure!(
                            g.source == *site && out.entries.insert(key, id).is_none(),
                            "Inconsistent lambda source"
                        );
                        next += g.ir.methods.len();
                        out.generated.insert(id, g);
                    }
                    Err(e) => {
                        out.rejected.insert(key, format!("{e:#}"));
                    }
                }
            }
            Ok(())
        })?;
        eprintln!(
            "Automatic lambda catalog: {} derived classes, {} methods, {} source diagnostics",
            out.generated.len(),
            next - catalog.methods,
            out.rejected.len()
        );
        Ok(out)
    }
    pub(super) fn extend(&self, catalog: &mut Catalog) -> Result<()> {
        for g in self.generated.values() {
            catalog.append_lambda(&g.ir, g.entry.caller, g.interface)?;
        }
        Ok(())
    }
    pub(super) fn generated(&self, id: usize) -> Option<&Generated> {
        self.generated.get(&id)
    }
    fn get(&self, b: &Binding) -> Option<&Generated> {
        self.generated(*self.entries.get(&(b.caller_class, b.constant))?)
    }
}

#[derive(Default)]
pub(super) struct Requests(BTreeMap<String, Request>);
struct Request {
    binding: Binding,
    sha: String,
    methods: Ids,
}

impl Requests {
    pub(super) fn add(&mut self, b: &Binding, sha: &str) -> Result<()> {
        ensure!(
            b.opcode == 186 && b.resolved_method.is_none(),
            "Invalid lambda invocation"
        );
        let row = self.0.entry(b.label.clone()).or_insert_with(|| Request {
            binding: b.clone(),
            sha: sha.into(),
            methods: Ids::new(),
        });
        ensure!(
            row.sha == sha
                && row.binding.descriptor == b.descriptor
                && row.binding.protocol == b.protocol,
            "Conflicting lambda invocation"
        );
        row.methods.insert(b.caller_method);
        Ok(())
    }
    pub(super) fn selected(&self, session: &ReplaySession<'_>, imports: &Names) -> Vec<Entry> {
        imports
            .iter()
            .filter_map(|name| self.0.get(name))
            .filter_map(|r| session.lambdas.get(&r.binding))
            .map(|g| g.entry.clone())
            .collect()
    }
}

// Hidden classes created by other mechanisms have their own binding rules.
// A generated name or loader alone cannot establish a bootstrap domain.
fn inherits_bootstrap(host: &ClassOrigin, class: &ClassOrigin, owner: &str, site: u16) -> bool {
    host.generated.is_none()
        && host.loader == "bootstrap"
        && host.source_id.starts_with("jdk:")
        && host.binary_name == owner.replace('/', ".")
        && class.loader == host.loader
        && class.source_id == "boom:lambda-v1"
        && class.binary_name == format!("{}{}{site:04x}", host.binary_name, lambdas::MARKER)
        && class.generated.as_deref().is_some_and(|g| {
            g.generator == "boom-lambda"
                && g.abi == 1
                && g.site == site
                && g.host_loader == host.loader
                && g.host_class == owner
                && g.host_source_id == host.source_id
                && g.host_sha256 == host.sha256
        })
}

// Use only sites selected by real imports. The class state generator runs
// before these objects enter LinkInputs. The factory verifier checks both
// class states at link time, and here we require all translated bodies.
pub(super) fn bootstrap_domains(
    s: &ReplaySession<'_>,
    entries: &[Entry],
    link: &LinkInputs,
) -> Result<Vec<(usize, usize)>> {
    let c = s.catalog();
    let mut domains = Vec::new();
    for e in entries {
        let host = c
            .nodes
            .get(e.caller)
            .context("Missing lambda domain host")?;
        if host.origin.loader != "bootstrap" || !host.origin.source_id.starts_with("jdk:") {
            continue;
        }
        let class = c
            .nodes
            .get(e.class)
            .context("Missing lambda domain class")?;
        let g = s
            .lambdas
            .generated(e.class)
            .context("Missing generated lambda")?;
        ensure!(
            &g.entry == e
                && e.caller < e.class
                && g.plan.site == e.constant
                && g.plan.host == host.key.name
                && g.plan.class_name == class.key.name
                && g.ir.class_id == e.class
                && g.ir.origin == class.origin
                && inherits_bootstrap(&host.origin, &class.origin, &g.plan.host, e.constant)
                && g.source.bootstrap.owner == OWNER
                && g.source.bootstrap.name == "metafactory"
                && g.source.bootstrap.descriptor == lambdas::BOOTSTRAP
                && g.source.bootstrap.reference_kind == 6
                && !g.source.bootstrap.interface,
            "Inconsistent lambda protection domain origin"
        );
        if e.methods()
            .all(|id| link.defines(&format!("boom_m{id}_body")))
        {
            domains.push((e.class, e.caller));
        }
    }
    Ok(domains)
}

// A factory is an ordinary Java static entry. Both initialization barriers
// precede allocation or reading a stateless instance. Preserve the original
// argument vector and pending-exception contract across both calls.
fn thunk(e: &Entry) -> String {
    let label = e.label();
    let mut out = format!(
        ".code
{label} PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],rdx
 test rcx,rcx
 jz {label}_zero
 cmp DWORD PTR [rcx],0
 jne {label}_zero
 cmp QWORD PTR [rcx+16],0
 jne {label}_zero\n"
    );
    for owner in e.classes() {
        out.push_str(&format!(
            " mov rdx,QWORD PTR [rsp+32]
 lea rcx,boom_class{owner}
 call boom_class_ensure32
 test eax,eax
 jnz {label}_zero
 mov rcx,QWORD PTR [rsp+32]
 cmp DWORD PTR [rcx],0
 jne {label}_zero
 cmp QWORD PTR [rcx+16],0
 jne {label}_zero\n"
        ));
    }
    out.push_str(&format!(
        " mov rdx,QWORD PTR [rsp+40]
 call boom_m{}
 jmp {label}_done
{label}_zero:
 xor eax,eax
{label}_done:
 add rsp,56
 ret
{label} ENDP\n",
        e.factory
    ));
    out
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    group: Group,
    bootstrap_method: usize,
    bootstrap_sha256: String,
    classes: usize,
    methods: usize,
}
#[derive(Serialize, Deserialize)]
struct Definition {
    entry: Entry,
    source: DynamicSite,
    host: crate::bytecode::ClassOrigin,
    plan: Plan,
    class_sha256: String,
    class_bytes: Vec<u8>,
    interface: usize,
}
#[derive(Serialize, Deserialize)]
struct Site {
    label: String,
    caller_class: usize,
    caller_methods: Ids,
    class_sha256: String,
    descriptor: String,
    constant: u16,
    opcode: u8,
    class: Option<usize>,
    assembly_unit: Option<usize>,
    diagnostic: Option<String>,
}

impl Requests {
    pub(super) fn build(
        self,
        session: &ReplaySession<'_>,
        assembly: &mut AssemblyPass<'_>,
        link: &LinkInputs,
    ) -> Result<Option<Manifest>> {
        let dir = assembly.root;
        let pool = &session.lambdas;
        if pool.generated.is_empty() && self.0.is_empty() {
            return Ok(None);
        }
        let required = link.unresolved();
        let mut sites = vec![];
        let mut bodies = AssemblyBodies::new(ASSEMBLY_BODY_BUDGET);
        for (label, r) in self.0 {
            if !required.contains(&label) {
                continue;
            }
            let b = r.binding;
            let host = &session.catalog().nodes[b.caller_class];
            ensure!(
                r.sha == host.origin.sha256
                    && r.methods.iter().all(|m| host.method_ids.contains(m)),
                "Changed lambda host"
            );
            let (class, assembly_unit, diagnostic) = if let Some(g) = pool.get(&b) {
                let e = &g.entry;
                ensure!(
                    e.label() == label
                        && b.descriptor == g.plan.factory_descriptor
                        && b.protocol == Some(format!("{OWNER}.metafactory{}", lambdas::BOOTSTRAP)),
                    "Changed lambda descriptor"
                );
                let missing = e
                    .methods()
                    .filter(|m| !link.defines(&format!("boom_m{m}_body")))
                    .collect::<Vec<_>>();
                let classes = e
                    .classes()
                    .into_iter()
                    .all(|id| link.defines(&format!("boom_class{id}")));
                if missing.is_empty() && classes {
                    (Some(e.class), Some(bodies.push(&thunk(e))), None)
                } else {
                    (
                        Some(e.class),
                        None,
                        Some(format!(
                            "Lambda requires methods {missing:?}, class state ready: {classes}"
                        )),
                    )
                }
            } else {
                let error = pool
                    .rejected
                    .get(&(b.caller_class, b.constant))
                    .context("Missing lambda source decision")?;
                (None, None, Some(error.clone()))
            };
            sites.push(Site {
                label,
                caller_class: b.caller_class,
                caller_methods: r.methods,
                class_sha256: r.sha,
                descriptor: b.descriptor,
                constant: b.constant,
                opcode: b.opcode,
                class,
                assembly_unit,
                diagnostic,
            });
        }
        let dir = dir.join(DIR);
        fs::create_dir_all(&dir)?;
        let path = dir.join("index.zip");
        let mut temp = tempfile::NamedTempFile::new_in(&dir)?;
        let mut methods = 0;
        {
            let mut zip = ZipWriter::new(temp.as_file_mut());
            let opt =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            zip.start_file("classes.jsonl", opt)?;
            for g in pool.generated.values() {
                methods += g.ir.methods.len();
                let d = Definition {
                    entry: g.entry.clone(),
                    source: g.source.clone(),
                    host: session.catalog().nodes[g.entry.caller].origin.clone(),
                    plan: g.plan.clone(),
                    class_sha256: g.ir.origin.sha256.clone(),
                    class_bytes: g
                        .plan
                        .definition(&session.catalog().nodes[g.entry.caller].origin)?
                        .0,
                    interface: g.interface,
                };
                serde_json::to_writer(&mut zip, &d)?;
                zip.write_all(b"\n")?;
            }
            zip.start_file("sites.jsonl", opt)?;
            for s in &sites {
                serde_json::to_writer(&mut zip, s)?;
                zip.write_all(b"\n")?;
            }
            zip.finish()?;
        }
        temp.persist(&path).map_err(|e| e.error)?;
        let mut units = Vec::new();
        let symbols = Symbols::new()?;
        for (id, part) in bodies.parts.into_iter().enumerate() {
            units.push(write_unit(
                &symbols,
                &dir.join(format!("{id:04}.asm")),
                id,
                &part,
                false,
            )?);
        }
        eprintln!(
            "Automatic lambda factories: {} of {} call sites with assembled constructor and callback",
            sites.iter().filter(|s| s.assembly_unit.is_some()).count(),
            sites.len()
        );
        Ok(Some(Manifest {
            group: assembly.assemble(&dir, files::digest(&path)?, units)?,
            bootstrap_method: pool.bootstrap_method,
            bootstrap_sha256: pool.bootstrap_sha256.clone(),
            classes: pool.generated.len(),
            methods,
        }))
    }
}
impl Manifest {
    pub(super) fn inspect(
        &self,
        dir: &Path,
        link: &mut LinkInputs,
        requested: &Names,
        seen: &mut Names,
        expansions: Option<&[Expansion]>,
    ) -> Result<usize> {
        let (index, defs, refs) = self.group.objects(&dir.join(DIR), "index.zip", link)?;
        let mut zip = ZipArchive::new(Cursor::new(index))?;
        ensure!(
            zip.len() == 2 && self.bootstrap_sha256.len() == 64,
            "Missing lambda provenance"
        );
        let mut declared = BTreeMap::new();
        let mut methods = Ids::new();
        let mut bootstrap = None;
        client_calls::rows(&mut zip, "classes.jsonl", |d: Definition| {
            let e = d.entry;
            let p = &d.plan;
            ensure!(
                p.site == e.constant
                    && p.host.replace('/', ".") == d.host.binary_name
                    && p.class_name == format!("{}{}{:04x}", p.host, lambdas::MARKER, e.constant)
                    && p.factory_descriptor == d.source.descriptor
                    && p.method == d.source.name
                    && d.source.bootstrap.owner == OWNER
                    && d.source.bootstrap.name == "metafactory"
                    && d.source.bootstrap.descriptor == lambdas::BOOTSTRAP
                    && d.source.bootstrap.reference_kind == 6
                    && !d.source.bootstrap.interface
                    && d.source.arguments.len() == 3
                    && d.host.generated.is_none()
                    && (5..=9).contains(&p.implementation.reference_kind)
                    && e.caller < e.class
                    && d.interface < e.class
                    && e.bootstrap < e.class
                    && e.initializer.is_some() == p.factory_descriptor.starts_with("()")
                    && e.methods()
                        .enumerate()
                        .all(|(i, m)| m == e.constructor + i && methods.insert(m))
                    && *bootstrap.get_or_insert(e.bootstrap) == e.bootstrap,
                "Inconsistent lambda definition"
            );
            link.lambda_hosts.verify_host(e.class, e.caller, &d.host)?;
            let (bytes, origin) = p.definition(&d.host)?;
            ensure!(
                bytes == d.class_bytes
                    && origin.sha256 == d.class_sha256
                    && declared
                        .insert(e.class, (e, d.host.sha256, p.factory_descriptor.clone()))
                        .is_none(),
                "Changed or repeated lambda template"
            );
            Ok(())
        })?;
        ensure!(
            declared.len() == self.classes
                && methods.len() == self.methods
                && !methods.contains(&self.bootstrap_method),
            "Incorrect lambda class or method coverage"
        );
        let mut activations = BTreeMap::new();
        for wave in expansions.unwrap_or_default() {
            for e in &wave.lambdas {
                ensure!(
                    wave.imports.contains(&e.label()) && activations.insert(e.class, e).is_none(),
                    "Unrequested lambda expansion"
                );
            }
        }
        let mut exports = Names::new();
        let mut imports = Names::new();
        client_calls::rows(&mut zip, "sites.jsonl", |s: Site| {
            ensure!(
                s.opcode == 186
                    && s.constant != 0
                    && s.label == client_calls::label(s.caller_class, s.constant, 186)
                    && requested.contains(&s.label)
                    && seen.insert(s.label.clone())
                    && !s.caller_methods.is_empty()
                    && s.caller_methods
                        .iter()
                        .all(|m| link.defines(&format!("boom_m{m}_body")))
                    && s.diagnostic.is_none() == s.assembly_unit.is_some(),
                "Invalid lambda site"
            );
            let Some(id) = s.class else {
                ensure!(s.assembly_unit.is_none(), "Rejected lambda has code");
                return Ok(());
            };
            let (e, sha, desc) = declared.get(&id).context("Unknown lambda class")?;
            ensure!(
                e.label() == s.label
                    && s.class_sha256 == *sha
                    && s.descriptor == *desc
                    && (expansions.is_none() || activations.remove(&id) == Some(e)),
                "Wrong lambda activation"
            );
            let ready = e
                .methods()
                .all(|m| link.defines(&format!("boom_m{m}_body")))
                && e.classes()
                    .into_iter()
                    .all(|c| link.defines(&format!("boom_class{c}")));
            ensure!(
                ready == s.assembly_unit.is_some(),
                "Lambda factory availability changed"
            );
            if let Some(unit) = s.assembly_unit {
                ensure!(
                    unit < self.group.unit_count(),
                    "Unknown lambda assembly unit"
                );
                exports.insert(s.label);
                imports.extend(e.classes().into_iter().map(|c| format!("boom_class{c}")));
                imports.insert(format!("boom_m{}", e.factory));
                imports.insert("boom_class_ensure32".into());
            }
            Ok(())
        })?;
        ensure!(
            activations.is_empty() && defs == exports && refs == imports,
            "Different lambda providers or imports"
        );
        let count = defs.len();
        link.extend(defs, refs)?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bootstrap_domain_requires_the_exact_metafactory_host_and_site() {
        let mut host = ClassOrigin {
            loader: "bootstrap".into(),
            binary_name: "java.example.Holder".into(),
            source_id: "jdk:java.base".into(),
            jar_entry: "java/example/Holder.class".into(),
            java_class_major: 65,
            sha256: "ba".repeat(32),
            generated: None,
        };
        let name = "java/example/Holder";
        let mut class = ClassOrigin {
            binary_name: format!("{}{}001f", host.binary_name, lambdas::MARKER),
            source_id: "boom:lambda-v1".into(),
            generated: Some(Box::new(crate::bytecode::GeneratedOrigin {
                generator: "boom-lambda".into(),
                abi: 1,
                host_loader: host.loader.clone(),
                host_class: name.into(),
                host_source_id: host.source_id.clone(),
                host_sha256: host.sha256.clone(),
                site: 31,
            })),
            ..host.clone()
        };
        assert!(inherits_bootstrap(&host, &class, name, 31));
        assert!(!inherits_bootstrap(&host, &class, name, 30));
        assert!(!inherits_bootstrap(&host, &class, "java/other/Holder", 31));
        for bad in [0, 1, 2, 3, 4] {
            let mut altered = class.clone();
            let g = altered.generated.as_mut().unwrap();
            match bad {
                0 => g.generator = "hidden-class".into(),
                1 => g.host_sha256 = "bc".repeat(32),
                2 => g.host_source_id = "jdk:other".into(),
                3 => g.abi = 2,
                _ => altered.generated = None,
            }
            assert!(!inherits_bootstrap(&host, &altered, name, 31));
        }
        class.loader = "application".into();
        assert!(!inherits_bootstrap(&host, &class, name, 31));
        host.loader = class.loader.clone();
        class.generated.as_mut().unwrap().host_loader = host.loader.clone();
        assert!(!inherits_bootstrap(&host, &class, name, 31));
    }

    #[test]
    fn lookup_is_confined_to_the_exact_handle() {
        let h = MethodHandle {
            reference_kind: 7,
            owner: "x".into(),
            name: "run".into(),
            descriptor: "()V".into(),
            interface: false,
        };
        assert!(matches_handle(&h, "x", "run", "()V", false, 183));
        assert!(!matches_handle(&h, "x", "run", "()V", false, 182));
        assert!(!matches_handle(&h, "z", "run", "()V", false, 183));
        assert!(!matches_handle(&h, "x", "run", "(J)V", false, 183));
        assert!(!matches_handle(&h, "x", "other", "()V", false, 183));
        assert!(!matches_handle(&h, "x", "run", "()V", true, 183));
    }
    #[test]
    fn initialization_precedes_factory_and_pending_exceptions_stop_it() {
        let e = Entry {
            caller: 8,
            constant: 9,
            bootstrap: 3,
            class: 12,
            constructor: 21,
            factory: 22,
            sam: 23,
            initializer: Some(24),
        };
        let asm = thunk(&e);
        assert_eq!(e.methods().collect::<Vec<_>>(), [21, 22, 23, 24]);
        assert_eq!(asm.matches("call boom_class_ensure32").count(), 2);
        assert_eq!(asm.matches("cmp QWORD PTR [rcx+16],0").count(), 3);
        assert!(asm.find("boom_class3\n").unwrap() < asm.find("boom_class12\n").unwrap());
        assert!(asm.contains("mov rdx,QWORD PTR [rsp+40]\n call boom_m22\n"));
        assert!(!asm.contains("boom_m23"));
    }
}
