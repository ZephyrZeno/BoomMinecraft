//! ServiceLoader reaches named module providers through reflection. Retain the
//! declared code without registering a service, instantiating it or replacing
//! the JDK's runtime checks on visibility, assignability and selection order.
use super::{
    batch_catalog::{Header, MethodHeader},
    client_services,
};
use crate::{
    boot_modules::{Loader, Snapshot},
    bytecode::ClassOrigin,
    jdk_classes::{self, ClassInputs},
    lock::InputLock,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    pub module: String,
    pub services: BTreeSet<String>,
    pub method: usize,
    pub factory: bool,
}

pub(super) type Targets = BTreeMap<usize, Target>;

struct Candidate {
    origin: ClassOrigin,
    services: BTreeSet<String>,
    owner: Option<usize>,
}

#[derive(Default)]
pub(super) struct Scan {
    candidates: BTreeMap<String, Candidate>,
    targets: Targets,
}

impl Scan {
    pub fn read(catalog: &Path, input: &InputLock, fingerprint: &str) -> Result<Self> {
        let (classes, snapshot) = ClassInputs::read_with_snapshot(catalog, input)?;
        ensure!(classes.fingerprint() == fingerprint, "Different client JDK");
        let mut scan = Self::default();
        if let Some(snapshot) = snapshot {
            scan.resolve(&snapshot, classes.classes())?;
        }
        Ok(scan)
    }

    fn resolve(
        &mut self,
        snapshot: &Snapshot,
        classes: &BTreeMap<String, ClassOrigin>,
    ) -> Result<()> {
        // Snapshot::read has already checked the image, descriptors, loader
        // table and service bindings. Ignore modules outside the resolved layer.
        for binding in &snapshot.graph.service_bindings {
            for module in &binding.providers {
                let resolved = snapshot
                    .graph
                    .resolved
                    .get(module)
                    .context("Unresolved service module")?;
                let declaration = snapshot
                    .modules
                    .get(module)
                    .and_then(|m| {
                        m.descriptor
                            .provides
                            .iter()
                            .find(|p| p.service == binding.service)
                    })
                    .context("Missing provides declaration")?;
                for name in &declaration.providers {
                    let origin = classes
                        .get(&name.replace('/', "."))
                        .with_context(|| format!("Missing JDK service provider {module}/{name}"))?;
                    self.declare(module, resolved.loader, &binding.service, name, origin)?;
                }
            }
        }
        Ok(())
    }

    fn declare(
        &mut self,
        module: &str,
        loader: Loader,
        service: &str,
        name: &str,
        origin: &ClassOrigin,
    ) -> Result<()> {
        ensure!(
            origin.source_id.strip_prefix("jdk:") == Some(module)
                && origin.loader == jdk_classes::loader_name(loader)
                && origin.binary_name == name.replace('/', ".")
                && origin.generated.is_none(),
            "Different JDK service provider source for {module}/{name}"
        );
        let candidate = self
            .candidates
            .entry(name.into())
            .or_insert_with(|| Candidate {
                origin: origin.clone(),
                services: BTreeSet::new(),
                owner: None,
            });
        ensure!(
            &candidate.origin == origin,
            "Conflicting module provider {name}"
        );
        candidate.services.insert(service.into());
        Ok(())
    }

    pub fn capture(&mut self, h: &Header) -> Result<()> {
        let Some(c) = self.candidates.get_mut(&h.name) else {
            return Ok(());
        };
        // An unrelated application loader can have the same binary name.
        if !jdk_classes::is_system(&h.origin) {
            return Ok(());
        }
        ensure!(
            h.origin == c.origin && h.diagnostic.is_none() && c.owner.is_none(),
            "Different or duplicate module provider {}",
            h.name
        );
        let (method, factory) = entry(h.access, &h.methods)
            .with_context(|| format!("Invalid entry for module provider {}", h.name))?;
        let target = Target {
            module: h
                .origin
                .source_id
                .strip_prefix("jdk:")
                .context("Non-JDK service module")?
                .into(),
            services: std::mem::take(&mut c.services),
            method,
            factory,
        };
        ensure!(
            self.targets.insert(h.class_id, target).is_none(),
            "Duplicate service class id"
        );
        c.owner = Some(h.class_id);
        Ok(())
    }

    pub fn finish(self) -> Result<Targets> {
        for (name, candidate) in self.candidates {
            ensure!(
                candidate.owner.is_some(),
                "Missing module provider IR for {name}"
            );
        }
        Ok(self.targets)
    }
}

// A public static provider() on a named module takes precedence over the
// default constructor. Never silently substitute one when the other is invalid.
fn entry(access: u16, methods: &[MethodHeader]) -> Result<(usize, bool)> {
    ensure!(access & 1 != 0, "Non-public provider class");
    let mut factories = methods
        .iter()
        .filter(|m| m.name == "provider" && m.access & 0xf == 9 && m.descriptor.starts_with("()"));
    if let Some(m) = factories.next() {
        ensure!(
            factories.next().is_none()
                && m.access & 0x500 == 0
                && m.code_sha256.is_some()
                && (m.descriptor.starts_with("()L") || m.descriptor.starts_with("()[")),
            "Ambiguous or unsupported service provider factory"
        );
        return Ok((m.id, true));
    }
    let ctor =
        client_services::constructor(access, methods).context("No public service constructor")?;
    Ok((ctor, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn method(id: usize, name: &str, desc: &str, access: u16) -> MethodHeader {
        MethodHeader {
            id,
            name: name.into(),
            descriptor: desc.into(),
            access,
            code_sha256: Some("code".into()),
        }
    }

    fn provider() -> Header {
        Header {
            schema: 1,
            class_id: 94,
            origin: ClassOrigin {
                loader: "platform".into(),
                binary_name: "p.Impl".into(),
                source_id: "jdk:example.module".into(),
                jar_entry: "example.module/p/Impl.class".into(),
                java_class_major: 65,
                sha256: "1".repeat(64),
                generated: None,
            },
            name: "p/Impl".into(),
            access: 0x21,
            superclass: "java/lang/Object".into(),
            interfaces: vec!["p/Spi".into()],
            fields: vec![],
            nest_host: None,
            nest_members: None,
            methods: vec![method(12, "<init>", "()V", 1)],
            diagnostic: None,
            constants: Default::default(),
        }
    }

    #[test]
    fn repeated_consumers_share_one_real_provider() -> Result<()> {
        let mut scan = Scan::default();
        let h = provider();
        for service in ["p/Spi", "p/Alternate", "p/Spi"] {
            scan.declare(
                "example.module",
                Loader::Platform,
                service,
                &h.name,
                &h.origin,
            )?;
        }
        let mut shadow = provider();
        shadow.origin.loader = "vanilla-application".into();
        shadow.origin.source_id = "other.jar".into();
        scan.capture(&shadow)?;
        scan.capture(&h)?;
        assert!(scan.capture(&h).is_err());
        let found = scan.finish()?;
        assert_eq!(found.len(), 1);
        let target = &found[&h.class_id];
        assert_eq!(target.method, 12);
        assert!(!target.factory);
        assert_eq!(
            target.services,
            BTreeSet::from(["p/Spi".into(), "p/Alternate".into()])
        );
        Ok(())
    }

    #[test]
    fn missing_or_changed_provider_is_not_a_cache_hit() -> Result<()> {
        let mut scan = Scan::default();
        let mut h = provider();
        assert!(
            scan.declare("other", Loader::Platform, "p/Spi", &h.name, &h.origin)
                .is_err()
        );
        assert!(
            scan.declare(
                "example.module",
                Loader::Bootstrap,
                "p/Spi",
                &h.name,
                &h.origin
            )
            .is_err()
        );
        scan.declare(
            "example.module",
            Loader::Platform,
            "p/Spi",
            &h.name,
            &h.origin,
        )?;
        h.origin.sha256 = "2".repeat(64);
        assert!(scan.capture(&h).is_err());
        assert!(scan.finish().is_err());
        Ok(())
    }

    #[test]
    fn named_factory_precedes_constructor_and_cannot_fall_back_on_error() -> Result<()> {
        let mut h = provider();
        h.methods.push(method(13, "provider", "(I)Lp/Spi;", 9));
        assert_eq!(entry(h.access, &h.methods)?, (12, false));
        h.methods.push(method(14, "provider", "()Lp/Spi;", 9));
        assert_eq!(entry(h.access, &h.methods)?, (14, true));
        assert!(entry(0x20, &h.methods).is_err());
        h.methods.push(method(15, "provider", "()Lp/Other;", 9));
        assert!(entry(h.access, &h.methods).is_err());
        h.methods.pop();
        h.methods[2].code_sha256 = None;
        assert!(entry(h.access, &h.methods).is_err());
        h.methods.pop();
        h.methods[0].access = 2;
        assert!(entry(h.access, &h.methods).is_err());
        Ok(())
    }
}
