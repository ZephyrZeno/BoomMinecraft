//! Bind each source to the original code location. The signed client has
//! an explicit verified certificate chain. Other signed inputs stay unbound.
use super::{
    batch_catalog::{Catalog, Header},
    batch_compile::Symbols,
    client_metadata::Group,
    client_process::{CALLBACKS, java},
    client_reflection::words,
    client_services, client_signers,
};
use crate::{files, lock::LockedFile};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub(super) const CLASS: &str = "java/lang/Class";
pub(super) const NAME: &str = "getProtectionDomain0";
pub(super) const DESC: &str = "()Ljava/security/ProtectionDomain;";
pub(super) const NATIVE: (&str, &str, &str, u16, u32) = (CLASS, NAME, DESC, 0x102, 0);
pub(super) const URI: &str = "java/net/URI";
pub(super) const SOURCE: &str = "java/security/CodeSource";
pub(super) const LOADER: &str = "java/security/SecureClassLoader";
pub(super) const SERVICE: &str = "boom_client_class_domain";
pub(super) const TABLE: &str = "boom_client_domain_table";
pub(super) const CALLBACK_RANGE: std::ops::Range<usize> = 37..41;
const APPLICATION: &str = "vanilla-application";
const KERNEL: &str = include_str!("../../native/kernels/client_domains.asm.inc");

// Include signature-related entries even if a JAR has incomplete signer
// metadata. The unsigned path does not perform signature verification.
pub(super) fn signature_entry(name: &str) -> bool {
    let upper = name.replace('\\', "/").to_ascii_uppercase();
    let Some(member) = upper.trim_start_matches('/').strip_prefix("META-INF/") else {
        return false;
    };
    member.starts_with("SIG-")
        || [".SF", ".RSA", ".DSA", ".EC"]
            .iter()
            .any(|s| member.ends_with(s))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    id: String,
    sha256: String,
    uri: String,
    signer: Option<client_signers::Signer>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    sources: Vec<Source>,
    // Indexed by the original class id. Zero denies construction. Derived
    // classes outside the source catalog cannot acquire a domain by name.
    slots: Vec<u32>,
}

// Only activated factories can inherit a domain. Recompute this map from
// the actual method providers both on a fresh build and on a cache hit.
#[derive(Default)]
pub(super) struct LambdaHosts {
    targets: BTreeMap<usize, usize>,
    identities: BTreeMap<usize, (String, String, String)>,
}

impl LambdaHosts {
    pub(super) fn collect(
        roots: &super::client_lookup::Roots,
        expansions: &[super::client_calls::Expansion],
        link: &super::client_graph::LinkInputs,
    ) -> Result<Self> {
        let mut hosts = Self::default();
        let plan = &roots.domains;
        let application =
            client_services::slot(APPLICATION).context("Missing application loader")?;
        for e in expansions.iter().flat_map(|wave| &wave.lambdas) {
            let Some(source) = plan
                .slots
                .get(e.caller)
                .and_then(|slot| slot.checked_sub(1))
            else {
                continue;
            };
            if !e
                .methods()
                .all(|id| link.defines(&format!("boom_m{id}_body")))
            {
                continue;
            }
            let source = plan
                .sources
                .get(source as usize)
                .context("Unknown lambda source")?;
            let (loader, name, digest) = roots
                .builtin_names
                .get(&e.caller)
                .context("Missing lambda host identity")?;
            ensure!(
                *loader == application
                    && (plan.slots.len()..1_048_576).contains(&e.class)
                    && e.constant != 0
                    && hosts.targets.insert(e.class, e.caller).is_none(),
                "Invalid application lambda host"
            );
            hosts
                .identities
                .entry(e.caller)
                .or_insert_with(|| (name.clone(), digest.clone(), source.id.clone()));
        }
        Ok(hosts)
    }

    // Bind the factory's regenerated definition to the original IR header.
    // A class name alone cannot authorize borrowing an application's domain.
    pub(super) fn verify_host(
        &self,
        class: usize,
        caller: usize,
        host: &crate::bytecode::ClassOrigin,
    ) -> Result<()> {
        if let Some(&owner) = self.targets.get(&class) {
            let (name, digest, source) = self
                .identities
                .get(&owner)
                .context("Missing lambda origin")?;
            ensure!(
                caller == owner
                    && host.generated.is_none()
                    && host.loader == APPLICATION
                    && host.binary_name == *name
                    && host.sha256 == *digest
                    && host.source_id == *source,
                "Wrong application lambda origin"
            );
        }
        Ok(())
    }

    // Store host + 1 for the generated suffix only. Entry zero is the
    // length, and an empty or rejected site must remain unresolvable.
    fn rows(&self, originals: usize) -> Result<Vec<u32>> {
        let mut words = vec![0];
        for (&class, &host) in &self.targets {
            ensure!(
                host < originals && (originals..1_048_576).contains(&class),
                "Invalid lambda class range"
            );
            words.resize(class - originals + 2, 0);
            words[class - originals + 1] = u32::try_from(host + 1)?;
        }
        words[0] = u32::try_from(words.len() - 1)?;
        Ok(words)
    }
}

impl Plan {
    pub(super) fn archive(&mut self, file: &LockedFile, signed: bool) -> Result<()> {
        let signer = if file.id == client_signers::GAME {
            ensure!(signed, "Missing client signature metadata");
            Some(client_signers::Signer::read(file)?)
        } else if !signed && file.role == "library" {
            None
        } else {
            return Ok(());
        };
        let uri = reqwest::Url::from_file_path(&file.path)
            .map_err(|_| anyhow::anyhow!("Invalid client code source path"))?;
        ensure!(
            uri.host_str().is_none()
                && uri.to_file_path().ok().as_ref() == Some(&file.path)
                && !self.sources.iter().any(|s| s.id == file.id)
                && files::digest(&file.path)? == file.digest,
            "Ambiguous or changed client code source"
        );
        self.sources.push(Source {
            id: file.id.clone(),
            sha256: file.digest.sha256.clone(),
            uri: uri.to_string(),
            signer,
        });
        Ok(())
    }

    pub(super) fn capture(&mut self, header: &Header) -> Result<()> {
        ensure!(
            header.class_id == self.slots.len(),
            "Noncontiguous domain class ids"
        );
        let origin = &header.origin;
        let mut slot = 0;
        if origin.loader == APPLICATION
            && origin.generated.is_none()
            && header.access & 0x8000 == 0
            && header.name != "module-info"
            && let Some(i) = self.sources.iter().position(|s| s.id == origin.source_id)
        {
            ensure!(
                origin.binary_name == header.name.replace('/', "."),
                "Changed application class identity"
            );
            slot = u32::try_from(i + 1)?;
        }
        self.slots.push(slot);
        Ok(())
    }

    pub(super) fn signed_client(&self, id: usize) -> bool {
        self.slots
            .get(id)
            .and_then(|n| n.checked_sub(1))
            .and_then(|n| self.sources.get(n as usize))
            .is_some_and(|s| s.id == client_signers::GAME && s.signer.is_some())
    }

    pub(super) fn has_source(&self, id: usize) -> bool {
        self.slots.get(id).is_some_and(|&slot| {
            slot != 0 && (slot as usize) <= self.sources.len() && !self.signed_client(id)
        })
    }

    pub(super) fn table(&self, hosts: &LambdaHosts) -> Result<String> {
        let loader = client_services::slot(APPLICATION).context("Missing application loader")?;
        ensure!(
            self.slots.len() <= 1_048_576
                && self.slots.iter().all(|&i| i as usize <= self.sources.len()),
            "Invalid code source slot"
        );
        let mut text = format!(
            ".const\nALIGN 8\nPUBLIC {TABLE}\n{TABLE} LABEL QWORD\n DWORD {},{}\n QWORD OFFSET cd_sources\n",
            self.slots.len(),
            self.sources.len()
        );
        words(&mut text, "boom_client_domain_slots", &self.slots)?;
        words(
            &mut text,
            "boom_client_lambda_hosts",
            &hosts.rows(self.slots.len())?,
        )?;
        text.push_str("ALIGN 8\ncd_sources LABEL QWORD\n");
        for (i, source) in self.sources.iter().enumerate() {
            ensure!(
                source.uri.is_ascii() && (1..=65535).contains(&source.uri.len()),
                "Invalid file URI"
            );
            writeln!(
                text,
                " QWORD OFFSET cd_uri_{i}\n DWORD {},{loader}",
                source.uri.len()
            )?;
            ensure!(
                source.signer.is_some() == (source.id == client_signers::GAME),
                "Changed client source kind"
            );
            if source.signer.is_some() {
                text.push_str(" QWORD OFFSET cd_client_chain\n");
            } else {
                text.push_str(" QWORD 0\n");
            }
        }
        for signer in self.sources.iter().filter_map(|s| s.signer.as_ref()) {
            signer.emit(&mut text)?;
        }
        for (i, source) in self.sources.iter().enumerate() {
            writeln!(text, "cd_uri_{i} LABEL WORD")?;
            for chunk in source.uri.as_bytes().chunks(16) {
                text.push_str(" WORD ");
                for (k, c) in chunk.iter().enumerate() {
                    if k != 0 {
                        text.push(',');
                    }
                    write!(text, "{c}")?;
                }
                text.push('\n');
            }
        }
        Ok(text)
    }

    pub(super) fn verify(&self, group: &Group, hosts: &LambdaHosts) -> Result<()> {
        let (expected, _, _) = Symbols::new()?.module(&self.table(hosts)?);
        ensure!(
            group.unit_count() == super::client_process::UNITS && group.matches_unit(2, &expected),
            "Changed client code source table"
        );
        Ok(())
    }
}

pub(super) fn kernel(c: &Catalog, ids: &[usize; CALLBACKS.len()]) -> Result<String> {
    let targets = c
        .nodes
        .iter()
        .filter(|n| super::client_injected::application_source(&n.origin.source_id))
        .map(|n| Ok((super::client_injected::host_id(c, n)?, n.id)))
        .collect::<Result<Vec<_>>>()?;
    render(
        [java(c, URI)?, java(c, SOURCE)?, java(c, LOADER)?],
        &ids[CALLBACK_RANGE],
        &targets,
    )
}

fn render(classes: [usize; 3], callbacks: &[usize], targets: &[(usize, usize)]) -> Result<String> {
    ensure!(
        callbacks.len() == 4,
        "Expected four protection domain callbacks"
    );
    let mut body = format!(
        ".const\nALIGN 4\ncd_invoker_targets DWORD {}\n",
        targets.len()
    );
    for (lookup, target) in targets {
        writeln!(body, " DWORD {lookup},{target}")?;
    }
    body.push_str(KERNEL);
    for (key, id) in ["URI", "SOURCE", "LOADER"].into_iter().zip(classes) {
        body = body.replace(&format!("@CD_{key}@"), &id.to_string());
    }
    for (name, id) in ["NEW_URI", "TO_URL", "NEW_SOURCE", "GET_DOMAIN"]
        .into_iter()
        .zip(callbacks)
    {
        body = body.replace(&format!("@CD_{name}@"), &id.to_string());
    }
    ensure!(
        !body.contains("@CD_"),
        "Incomplete client protection domain kernel"
    );
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn signer_files_exclude_the_entire_archive() {
        for entry in [
            "META-INF/MOJANGCS.SF",
            "meta-inf/test.Rsa",
            "/META-INF/ec.EC",
            "META-INF/SIG-special",
            "META-INF\\name.DSA",
        ] {
            assert!(signature_entry(entry), "{entry}");
        }
        assert!(!signature_entry("META-INF/services/com.example.Reader"));
        assert!(!signature_entry("com/example/Sig-Reader.class"));
    }

    fn header() -> Result<Header> {
        Ok(serde_json::from_value(serde_json::json!({
            "schema":1, "class_id":0,
            "origin":{"loader":APPLICATION, "binary_name":"sample.Library", "source_id":"library",
                "jar_entry":"sample/Library.class", "java_class_major":65, "sha256":"abc"},
            "name":"sample/Library", "access":33, "superclass":"java/lang/Object",
            "interfaces":[], "fields":[], "nest_members":[], "methods":[]
        }))?)
    }

    #[test]
    fn application_domains_require_an_original_host_and_linked_lambda() -> Result<()> {
        use super::super::{
            client_calls::Expansion, client_graph::LinkInputs, client_lambdas::Entry,
            client_lookup::Roots,
        };
        let h = header()?;
        let mut roots = Roots::default();
        roots.domains.sources.push(Source {
            id: h.origin.source_id.clone(),
            sha256: "12".repeat(32),
            uri: "file:/library.jar".into(),
            signer: None,
        });
        roots.domains.capture(&h)?;
        roots.domains.slots.push(0);
        let app = client_services::slot(APPLICATION).unwrap();
        roots.builtin_names.insert(
            0,
            (app, h.origin.binary_name.clone(), h.origin.sha256.clone()),
        );
        let mut link = LinkInputs::default();
        let active = Entry {
            caller: 0,
            class: 3,
            constant: 13,
            bootstrap: 1,
            constructor: 7,
            factory: 8,
            sam: 9,
            initializer: Some(10),
        };
        let wave = |e: Entry| {
            [Expansion {
                lambdas: vec![e],
                ..Default::default()
            }]
        };
        let select = |e: Entry, link: &LinkInputs| LambdaHosts::collect(&roots, &wave(e), link);
        link.extend(
            (7..10).map(|id| format!("boom_m{id}_body")).collect(),
            Default::default(),
        )?;
        assert_eq!(select(active.clone(), &link)?.rows(2)?, [0]);
        link.extend(["boom_m10_body".to_string()].into(), Default::default())?;
        let hosts = select(active.clone(), &link)?;
        assert_eq!(hosts.rows(2)?, [2, 0, 1]);
        hosts.verify_host(3, 0, &h.origin)?;
        assert!(hosts.verify_host(3, 1, &h.origin).is_err());
        for bad in 0..4 {
            let mut changed = h.origin.clone();
            match bad {
                0 => changed.sha256 = "other".into(),
                1 => changed.binary_name = "other".into(),
                2 => changed.source_id = "other".into(),
                _ => changed.loader = "bootstrap".into(),
            }
            assert!(hosts.verify_host(3, 0, &changed).is_err());
        }
        assert_eq!(
            select(
                Entry {
                    caller: 1,
                    ..active.clone()
                },
                &link
            )?
            .rows(2)?,
            [0]
        );
        for class in [0, 1, 1_048_576, usize::MAX] {
            assert!(
                select(
                    Entry {
                        class,
                        ..active.clone()
                    },
                    &link
                )
                .is_err()
            );
        }
        let repeated = Expansion {
            lambdas: vec![active.clone(), active.clone()],
            ..Default::default()
        };
        assert!(LambdaHosts::collect(&roots, &[repeated], &link).is_err());
        roots.builtin_names.get_mut(&0).unwrap().0 = 0;
        assert!(LambdaHosts::collect(&roots, &wave(active), &link).is_err());
        Ok(())
    }

    #[test]
    fn code_sources_are_bound_to_the_archive_and_original_loader() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("a #中%.jar");
        fs::write(&path, b"test")?;
        let mut library = LockedFile {
            id: "library".into(),
            role: "library".into(),
            digest: files::digest(&path)?,
            path,
        };
        let mut domains = Plan::default();
        domains.archive(&library, true)?;
        library.role = "client-game".into();
        domains.archive(&library, false)?;
        assert!(domains.sources.is_empty());
        library.role = "library".into();
        domains.archive(&library, false)?;
        assert_eq!(domains.sources.len(), 1);
        assert!(domains.sources[0].uri.ends_with("a%20%23%E4%B8%AD%25.jar"));
        assert!(domains.archive(&library, false).is_err());
        fs::write(&library.path, b"changed")?;
        assert!(Plan::default().archive(&library, false).is_err());

        let mut h = header()?;
        domains.capture(&h)?;
        assert!(domains.capture(&h).is_err());
        h.class_id = 1;
        h.origin.loader = "platform".into();
        domains.capture(&h)?;
        h.class_id = 2;
        h.origin.loader = APPLICATION.into();
        h.origin.binary_name = "sample.Other".into();
        assert!(domains.capture(&h).is_err());
        h.origin.source_id = "missing".into();
        domains.capture(&h)?;
        assert_eq!(domains.slots, [1, 0, 0]);
        let serialized = serde_json::to_vec(&domains)?;
        let mut replay: Plan = serde_json::from_slice(&serialized)?;
        let hosts = LambdaHosts::default();
        assert_eq!(replay.table(&hosts)?, domains.table(&hosts)?);
        replay.slots[1] = 2;
        assert!(replay.table(&hosts).is_err());
        Ok(())
    }

    #[test]
    fn injected_roots_require_the_correct_unsigned_application_host() -> Result<()> {
        use super::super::{client_hidden, client_injected, client_lookup};
        let mut lookup = client_lookup::Roots::default();
        let mut hidden = client_hidden::Plan::default();
        hidden.forms.push(files::digest_bytes(b"candidate"));
        hidden.invokers.insert(
            0,
            client_injected::Host {
                id: 0,
                name: "sample/Library".into(),
            },
        );
        let app = client_services::slot(APPLICATION).unwrap();
        let mut origins = Plan::default();
        origins.slots.push(1);
        assert!(!origins.has_source(0));
        origins.sources.push(Source {
            id: "library".into(),
            sha256: "abc".into(),
            uri: "file:/lib.jar".into(),
            signer: None,
        });
        lookup.domains = origins;
        for (slot, loader, name) in [
            (0, app, "sample.Library"),
            (2, app, "sample.Library"),
            (1, 0, "sample.Library"),
            (1, app, "sample.Other"),
        ] {
            lookup.domains.slots[0] = slot;
            lookup
                .builtin_names
                .insert(0, (loader, name.into(), "abc".into()));
            assert!(hidden.roots(&mut lookup).is_err());
            assert!(lookup.hidden_methods.is_empty());
        }
        lookup
            .builtin_names
            .insert(0, (app, "sample.Library".into(), "abc".into()));
        hidden.roots(&mut lookup)?;
        assert_eq!(lookup.hidden_methods.len(), 2);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn the_domain_service_assembles_with_the_process_access_pool() -> Result<()> {
        use super::super::batch_compile::write_unit;
        let temp = tempfile::tempdir()?;
        let symbols = Symbols::new()?;
        let mut body = String::from("CLIENT_ACCESS_DOMAINS EQU 1\n");
        for line in include_str!("../../native/providers/normal_access.asm.inc").lines() {
            if !line.starts_with("EXTERN boom_") {
                body.push_str(line);
                body.push('\n');
            }
        }
        body.push_str(&render([23, 24, 25], &[31, 32, 33, 34], &[(7, 89)])?);
        body.push_str(&client_signers::render(
            [41, 42, 43],
            [44, 45, 46],
            &[47, 48, 49, 50],
        )?);
        body.push_str(&super::super::batch_frames::client_native_adapter(
            80,
            4,
            "boom_provider_access_pool",
            SERVICE,
            0,
        ));
        let mut plan = Plan::default();
        plan.sources.push(Source {
            id: "library".into(),
            sha256: "abc".into(),
            uri: "file:///F:/lib.jar".into(),
            signer: None,
        });
        plan.capture(&header()?)?;
        let mut symbols_seen = Vec::new();
        for (i, text) in [body, plan.table(&LambdaHosts::default())?]
            .iter()
            .enumerate()
        {
            let file = temp.path().join(format!("{i:04}.asm"));
            write_unit(&symbols, &file, i, text, false)?;
            let log = file.with_extension("log");
            let run =
                crate::assembly_cache::assemble(&file, &file.with_extension("obj"), &log, None)?;
            ensure!(run.success, "Assembly failed: {}", fs::read_to_string(log)?);
            symbols_seen.push(crate::assembly_cache::coff_symbols(&fs::read(
                file.with_extension("obj"),
            )?)?);
        }
        let (exports, refs) = &symbols_seen[0];
        assert!(exports.contains(SERVICE) && exports.contains("boom_m80_native"));
        assert!(exports.contains(super::super::client_injected::DOMAIN));
        for name in [
            TABLE,
            "boom_client_domain_slots",
            "boom_client_lambda_hosts",
        ] {
            assert!(
                refs.contains(name) && symbols_seen[1].0.contains(name),
                "{name}"
            );
        }
        for name in [
            "boom_java_class_typeid",
            "boom_java_class_load",
            "boom_trace_method80",
            "boom_m31",
            "boom_m32",
            "boom_m33",
            "boom_m34",
            "boom_m47",
            "boom_m48",
            "boom_m49",
            "boom_m50",
            "boom_t44",
            "boom_t45",
            "boom_t46",
            "boom_typed_multi_new",
            "boom_t25",
            "boom_layout23",
            "boom_layout24",
        ] {
            assert!(refs.contains(name), "{name}");
        }
        assert!(symbols_seen[1].1.is_empty());
        Ok(())
    }
}
