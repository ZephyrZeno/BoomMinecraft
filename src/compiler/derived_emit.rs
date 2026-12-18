//! Context32 emission for explicitly linked captured Classfiles.
//!
//! The existing symbolic verifier and numeric MASM emitter perform translation.
//! This sparse adapter never indexes the dense original Catalog, renumbers its
//! arrays, selects Java methods, or turns a missing provider into a stub.
use super::{
    classfile::ClassFile,
    hierarchy::{self, Member},
    numeric::{self, Signature, StaticLinker, SymbolicReference, Type},
    symbolic, translation_ir,
};
use crate::{
    bytecode::ClassOrigin,
    derived_source::{self, Artifact, Definition, Template},
    files,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalType {
    pub runtime_type_id: u32,
    pub class_file: Artifact,
}

#[path = "derived_arrays.rs"]
mod arrays;

/// An existing array identity, independently bound to its original
/// runtime metadata. Arrays do not have an ordinary Classfile or fixed LOUT.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedArray {
    pub descriptor: String,
    pub runtime_type_id: u32,
    pub component_type_id: u32,
    pub source_proof: Artifact,
    /// JSON pointer to the exact array row in source_proof.
    pub metadata_pointer: String,
    /// A non-bootstrap initiating loader must bind its delegated resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loader_resolution: Option<Artifact>,
}

/// The metadata adapter supplies a locked, independently source-derived field
/// row. Its JSON pointer must identify this exact FieldID/holder/slot/offset.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceField {
    pub constant: u16,
    pub holder: u32,
    pub declared_slot: u32,
    pub field_id: u32,
    pub offset: u32,
    pub storage_bytes: u32,
    pub metadata: Artifact,
    pub metadata_pointer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Binding {
    ClassLiteral {
        constant: u16,
        represented_type: u32,
        class_type: u32,
        label: String,
    },
    /// Exact normal String literal getter; construction/roots are separate
    /// runtime metadata obligations, never a host String or opaque constant.
    StringLiteral {
        constant: u16,
        string_type: u32,
        label: String,
        source_proof: Artifact,
    },
    InstanceField(InstanceField),
    /// A field declared by this captured definition, never an original Class.
    /// metadata_pointer identifies the entire reserved slot, including LOUT.
    OwnInstanceField {
        constant: u16,
        declared_slot: u32,
        field_id: u32,
        offset: u32,
        storage_bytes: u32,
        metadata: Artifact,
        metadata_pointer: String,
    },
    OwnStaticField {
        constant: u16,
        declared_slot: u32,
        field_id: u32,
    },
    /// Read an existing original static storage cell. Its initializer and
    /// loader/module-qualified access remain runtime/source obligations.
    OriginalStaticField {
        constant: u16,
        holder: u32,
        declared_slot: u32,
        field_id: u32,
        source_proof: Artifact,
        metadata_pointer: String,
    },
    NormalStatic {
        constant: u16,
        holder: u32,
        declared_slot: u32,
        method_uid: u32,
        code_sha256: String,
        source_proof: Artifact,
    },
    /// An original public constructor with a real provided entry and body.
    /// The existing verifier owns uninitialized-receiver and parent checks.
    NormalConstructor {
        constant: u16,
        holder: u32,
        declared_slot: u32,
        method_uid: u32,
        code_sha256: String,
        source_proof: Artifact,
    },
    /// Invokespecial targeting this exact definition's original constructor.
    OwnConstructor {
        constant: u16,
        declared_slot: u32,
        method_uid: u32,
    },
    /// An inherited implementation on a final symbolic receiver. Keep the
    /// verifier constraint on the symbolic class, not on its superclass.
    FinalReceiverVirtual {
        constant: u16,
        receiver: u32,
        holder: u32,
        declared_slot: u32,
        method_uid: u32,
        source_proof: Artifact,
    },
    /// Ordinary virtual/interface metadata and its complete dispatcher.
    /// An abstract declaration is provenance, never a direct body target.
    NormalVirtual {
        constant: u16,
        holder: u32,
        declared_slot: u32,
        declaration_uid: u32,
        label: String,
        source_proof: Artifact,
    },
    SignaturePolymorphic {
        constant: u16,
        holder: u32,
        declared_slot: u32,
        declaration_uid: u32,
        label: String,
        source_proof: Artifact,
    },
    /// An original invokevirtual invokeExact, independently bound to mode1.
    ExactSignaturePolymorphic {
        constant: u16,
        holder: u32,
        declared_slot: u32,
        declaration_uid: u32,
        label: String,
        source_proof: Artifact,
    },
    /// A separately bound original static signature-polymorphic invocation.
    /// Its descriptor contains every raw argument, including the terminal MN.
    StaticSignaturePolymorphic {
        constant: u16,
        holder: u32,
        declared_slot: u32,
        declaration_uid: u32,
        label: String,
        source_proof: Artifact,
    },
    /// Static linkToSpecial source seam using an immutable full kind3 key.
    /// Its descriptor already includes the real receiver and terminal MN.
    StaticSpecialSignaturePolymorphic {
        constant: u16,
        holder: u32,
        declared_slot: u32,
        declaration_uid: u32,
        label: String,
        source_proof: Artifact,
    },
    /// Original static linkToVirtual with a full kind1 signature key.
    /// The existing receiver is explicit; the native declaration has no Code.
    StaticVirtualSignaturePolymorphic {
        constant: u16,
        holder: u32,
        declared_slot: u32,
        declaration_uid: u32,
        label: String,
        source_proof: Artifact,
    },
    /// Original invokestatic linkToInterface. The receiver is the first
    /// explicit argument and the trailing MemberName carries the REF9 target.
    StaticInterfaceSignaturePolymorphic {
        constant: u16,
        holder: u32,
        declared_slot: u32,
        declaration_uid: u32,
        label: String,
        source_proof: Artifact,
    },
    /// Original static linkToStatic with an immutable full kind2 signature key.
    /// Every user argument is explicit; no MethodHandle receiver is inserted.
    StaticKeySignaturePolymorphic {
        constant: u16,
        holder: u32,
        declared_slot: u32,
        declaration_uid: u32,
        label: String,
        source_proof: Artifact,
    },
}
impl Binding {
    fn constant(&self) -> u16 {
        match self {
            Self::ClassLiteral { constant, .. }
            | Self::StringLiteral { constant, .. }
            | Self::OwnInstanceField { constant, .. }
            | Self::OwnStaticField { constant, .. }
            | Self::OriginalStaticField { constant, .. }
            | Self::NormalStatic { constant, .. }
            | Self::NormalConstructor { constant, .. }
            | Self::OwnConstructor { constant, .. }
            | Self::FinalReceiverVirtual { constant, .. }
            | Self::NormalVirtual { constant, .. }
            | Self::SignaturePolymorphic { constant, .. }
            | Self::ExactSignaturePolymorphic { constant, .. }
            | Self::StaticSignaturePolymorphic { constant, .. }
            | Self::StaticSpecialSignaturePolymorphic { constant, .. }
            | Self::StaticVirtualSignaturePolymorphic { constant, .. }
            | Self::StaticInterfaceSignaturePolymorphic { constant, .. }
            | Self::StaticKeySignaturePolymorphic { constant, .. } => *constant,
            Self::InstanceField(row) => row.constant,
        }
    }
}

/// All runtime identities are stable caller-supplied reservations. The logical
/// verifier ClassID is retained separately and is never emitted as a TypeID.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkPlan {
    pub schema: u32,
    pub template_key: String,
    pub definition_key: String,
    pub object_type: u32,
    pub original_types: Vec<OriginalType>,
    #[serde(default)]
    pub retained_arrays: Vec<RetainedArray>,
    pub bindings: Vec<Binding>,
    pub domain_contract: Artifact,
    /// Build-only named-Class emission may report unresolved bodies explicitly.
    /// This never authorizes linking/VM admission and is rejected for hidden profiles.
    #[serde(default)]
    pub allow_pending_provider_dependencies: bool,
}

#[derive(Serialize)]
pub struct MethodOutput {
    pub ordinal: u32,
    pub method_uid: u32,
    pub name: String,
    pub descriptor: String,
    pub access: u16,
    pub original_code_sha256: String,
    pub original_pcs: Vec<u16>,
    pub instruction_count: usize,
    pub reference_maps: Vec<numeric::ReferenceMap>,
    pub assembly: String,
    pub assembly_sha256: String,
    pub clinit_uses_body_entry: bool,
}

#[derive(Serialize)]
pub struct Emission {
    pub schema: u32,
    pub template_key: String,
    pub definition: Definition,
    pub logical_class_id: u32,
    pub runtime_type_id: u32,
    pub methods: Vec<MethodOutput>,
    pub assembly: String,
    pub assembly_sha256: String,
    pub inputs: Vec<Artifact>,
    pub bindings: Vec<Binding>,
    pub bytecode_type_verified: bool,
    pub assembly_emitted: bool,
    pub native_providers_linked: bool,
    pub runtime_admission_complete: bool,
    pub pending_provider_methods: Vec<u32>,
    pub remaining: Vec<String>,
}

struct Environment<'a> {
    template: &'a Template,
    definition: &'a Definition,
    plan: &'a LinkPlan,
    classes: BTreeMap<u32, ClassFile>,
    names: BTreeMap<String, u32>,
    arrays: BTreeMap<String, (usize, Type)>,
    bindings: BTreeMap<u16, &'a Binding>,
}
fn symbol(label: &str) -> Result<()> {
    ensure!(
        label.starts_with("boom_")
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "Invalid compiler provider symbol"
    );
    Ok(())
}
fn type_width(descriptor: &str) -> Result<usize> {
    Ok(match symbolic::JavaType::field(descriptor)? {
        symbolic::JavaType::Boolean | symbolic::JavaType::Byte => 1,
        symbolic::JavaType::Char | symbolic::JavaType::Short => 2,
        symbolic::JavaType::Int | symbolic::JavaType::Float => 4,
        _ => 8,
    })
}
impl<'a> Environment<'a> {
    fn new(template: &'a Template, definition: &'a Definition, plan: &'a LinkPlan) -> Result<Self> {
        ensure!(
            plan.schema == 1
                && plan.template_key == template.key
                && plan.definition_key == definition.key,
            "Link plan identity differs from reservation"
        );
        ensure!(
            definition.template == template.key
                && definition.methods.len() == template.methods.len()
                && definition.fields.len() == template.fields.len(),
            "Definition members differ from captured Classfile"
        );
        ensure!(
            definition.loader == template.provenance.loader
                && definition.loader_generation == template.provenance.loader_generation
                && definition.class_data_present == template.provenance.class_data_present,
            "Definition loader identity differs"
        );
        ensure!(
            definition
                .methods
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .len()
                == definition.methods.len()
                && definition
                    .fields
                    .iter()
                    .copied()
                    .collect::<BTreeSet<_>>()
                    .len()
                    == definition.fields.len(),
            "Definition reuses a method or field identity"
        );
        let domain: serde_json::Value =
            serde_json::from_slice(&plan.domain_contract.read_verified()?)?;
        ensure!(
            domain["template_key"] == template.key
                && domain["loader"] == template.provenance.loader
                && domain["module"] == template.provenance.module
                && domain["lookup_host_sha256"] == template.provenance.lookup_host.digest.sha256,
            "Source-domain contract does not bind template/loader/module/host"
        );
        ensure!(
            domain["definition_flags"].as_u64()
                == Some(u64::from(template.provenance.definition_flags)),
            "Source-domain flags differ"
        );
        let mut classes = BTreeMap::new();
        let mut names = BTreeMap::new();
        names.insert(template.name.clone(), definition.runtime_type_id);
        for row in &plan.original_types {
            let class = ClassFile::parse(&row.class_file.read_verified()?)?;
            ensure!(
                row.runtime_type_id != definition.runtime_type_id
                    && classes.insert(row.runtime_type_id, class).is_none(),
                "Duplicate/runtime definition TypeID collision"
            );
            let class = &classes[&row.runtime_type_id];
            ensure!(
                names
                    .insert(class.name.clone(), row.runtime_type_id)
                    .is_none(),
                "Ambiguous source name in explicit loader mapping"
            );
        }
        ensure!(
            classes
                .get(&plan.object_type)
                .is_some_and(|c| c.name == "java/lang/Object" && c.super_name.is_empty()),
            "Root Object source identity is missing"
        );
        let arrays = arrays::validate(template, definition.runtime_type_id, plan, &classes)?;
        let mut bindings = BTreeMap::new();
        for row in &plan.bindings {
            ensure!(
                bindings.insert(row.constant(), row).is_none(),
                "Duplicate CP binding"
            );
        }
        let env = Self {
            template,
            definition,
            plan,
            classes,
            names,
            arrays,
            bindings,
        };
        // Detect loops without assuming dense IDs, including the new definition.
        for &id in env.names.values() {
            env.ancestors(id)?;
        }
        Ok(env)
    }
    fn id(&self, name: &str) -> Result<u32> {
        self.names
            .get(name)
            .copied()
            .with_context(|| format!("Unbound stable runtime type: {name}"))
    }
    fn ty(&self, ty: &symbolic::JavaType) -> Result<Type> {
        use symbolic::JavaType as J;
        Ok(match ty {
            J::Boolean | J::Byte | J::Char | J::Short | J::Int => Type::I32,
            J::Long => Type::I64,
            J::Float => Type::F32,
            J::Double => Type::F64,
            J::Void => Type::Void,
            J::Object(name) => Type::LinkedObject(self.id(name)? as usize),
            J::Array {
                dimensions: 1,
                element,
            } => self.array_type(&arrays::descriptor(element)?)?.1,
            J::Array { .. } => bail!("Unbound multidimensional array in captured descriptor"),
        })
    }
    fn array_type(&self, descriptor: &str) -> Result<(usize, Type)> {
        self.arrays
            .get(descriptor)
            .copied()
            .with_context(|| format!("Missing retained array TypeID for {descriptor}"))
    }
    fn descriptor(&self, descriptor: &str, receiver: Option<u32>) -> Result<Signature> {
        let mt = symbolic::MethodType::parse(descriptor)?;
        let mut arguments = Vec::new();
        if let Some(id) = receiver {
            arguments.push(Type::LinkedObject(id as usize));
        }
        for ty in &mt.parameters {
            arguments.push(self.ty(ty)?);
        }
        Ok(Signature {
            arguments,
            result: self.ty(&mt.result)?,
        })
    }
    fn ancestors(&self, id: u32) -> Result<BTreeSet<u32>> {
        let mut seen = BTreeSet::new();
        let mut active = BTreeSet::new();
        fn visit(
            env: &Environment<'_>,
            id: u32,
            seen: &mut BTreeSet<u32>,
            active: &mut BTreeSet<u32>,
        ) -> Result<()> {
            ensure!(active.insert(id), "Cycle in explicit sparse type mapping");
            if !seen.insert(id) {
                active.remove(&id);
                return Ok(());
            }
            let (parent, interfaces) = if id == env.definition.runtime_type_id {
                (&env.template.superclass, &env.template.interfaces)
            } else {
                let c = env.classes.get(&id).context("Unknown sparse TypeID")?;
                (&c.super_name, &c.interface_names)
            };
            for name in std::iter::once(parent).chain(interfaces.iter()) {
                if !name.is_empty() {
                    // A missing ancestor cannot authorize assignability. It may
                    // remain outside this method's finite source environment.
                    if let Some(&next) = env.names.get(name) {
                        visit(env, next, seen, active)?;
                    }
                }
            }
            active.remove(&id);
            Ok(())
        }
        visit(self, id, &mut seen, &mut active)?;
        Ok(seen)
    }
    fn named_layout(&self) -> Result<hierarchy::Layout> {
        let owner = self.definition.runtime_type_id;
        let mut chain = Vec::new();
        let mut parent = self.template.superclass.as_str();
        while !parent.is_empty() {
            ensure!(chain.len() < 127, "Named instance hierarchy too deep");
            let id = self.id(parent)?;
            let class = self.classes.get(&id).context("Missing named superclass")?;
            ensure!(class.access & 0x210 == 0, "Invalid named superclass");
            chain.push((id, class));
            parent = &class.super_name;
        }
        ensure!(
            chain.last().map(|(id, _)| *id) == Some(self.plan.object_type),
            "Named layout requires complete original Object ancestry"
        );
        let mut fields = Vec::new();
        for (id, class) in chain.into_iter().rev() {
            for (index, field) in class.field_info.iter().enumerate() {
                if field.access & 8 == 0 {
                    fields.push(Member {
                        owner: id as usize,
                        index,
                        name: field.name.clone(),
                        descriptor: field.descriptor.clone(),
                        access: field.access,
                    });
                }
            }
        }
        for (index, field) in self.template.fields.iter().enumerate() {
            if field.access & 8 == 0 {
                fields.push(Member {
                    owner: owner as usize,
                    index,
                    name: field.name.clone(),
                    descriptor: field.descriptor.clone(),
                    access: field.access,
                });
            }
        }
        hierarchy::compact_members(owner as usize, fields)
    }

    fn own_field_metadata(
        &self,
        declared_slot: u32,
        field_id: u32,
        offset: u32,
        storage_bytes: u32,
        metadata: &Artifact,
        pointer: &str,
    ) -> Result<()> {
        let document: serde_json::Value = serde_json::from_slice(&metadata.read_verified()?)?;
        let slot = document
            .pointer(pointer)
            .context("Derived instance-field slot metadata missing")?;
        ensure!(
            slot["type_id"] == self.definition.runtime_type_id
                && slot["class_id"] == self.definition.runtime_type_id
                && slot["source_sha256"] == self.template.input.class_file.digest.sha256,
            "Derived instance-field metadata belongs to another definition/source"
        );
        if !self.template.provenance.hidden {
            ensure!(
                self.template.access & 0x10 != 0 && slot["abi"] == 2,
                "Named fixed-offset field needs a final receiver and compact ABI"
            );
            let layout = self.named_layout()?;
            ensure!(
                slot["layout"] == serde_json::to_value(&layout)?,
                "Named layout must match all inherited and declared instance fields"
            );
            let field = layout
                .fields
                .iter()
                .find(|f| {
                    f.member.owner == layout.class && f.member.index == declared_slot as usize
                })
                .context("Named instance field absent from packed layout")?;
            ensure!(
                self.definition.fields.get(declared_slot as usize) == Some(&field_id)
                    && field.offset == offset as usize
                    && field.storage_bytes == storage_bytes as usize,
                "Named instance field reservation or offset differs"
            );
            return Ok(());
        }
        let rows = slot["fields"]
            .as_array()
            .context("Derived instance-field records missing")?;
        let layout = &slot["layout"];
        let payload = layout["payload_bytes"]
            .as_u64()
            .filter(|n| *n <= u64::from(u32::MAX))
            .context("Invalid derived instance payload size")?;
        let prefix = layout["reference_prefix"]
            .as_u64()
            .filter(|n| *n <= payload / 8)
            .context("Invalid derived reference prefix")?;
        ensure!(
            layout["abi"] == 2
                && layout["fields"] == slot["fields"]
                && rows.len() == self.template.fields.len()
                && rows.len() == self.definition.fields.len(),
            "Derived instance layout/member coverage differs"
        );
        let mut spans = Vec::new();
        let mut references = BTreeSet::new();
        for (ordinal, ((row, field), &reserved)) in rows
            .iter()
            .zip(&self.template.fields)
            .zip(&self.definition.fields)
            .enumerate()
        {
            ensure!(
                field.access & 8 == 0
                    && row["id"] == reserved
                    && row["class_id"] == self.definition.runtime_type_id
                    && row["index"].as_u64() == Some(ordinal as u64)
                    && row["name"] == field.name
                    && row["descriptor"] == field.descriptor
                    && row["access"].as_u64() == Some(u64::from(field.access)),
                "Derived instance field declaration/reservation differs"
            );
            let start = row["offset"]
                .as_u64()
                .context("Derived field offset missing")?;
            let width = type_width(&field.descriptor)? as u64;
            let end = start
                .checked_add(width)
                .context("Derived field extent overflow")?;
            let reference = self
                .ty(&symbolic::JavaType::field(&field.descriptor)?)?
                .is_reference();
            ensure!(
                row["width"].as_u64() == Some(width)
                    && row["reference"].as_bool() == Some(reference)
                    && end <= payload
                    && spans.iter().all(|&(lo, hi)| end <= lo || start >= hi),
                "Derived instance field width, reference kind or extent differs"
            );
            if reference {
                ensure!(
                    start % 8 == 0 && start / 8 < prefix && references.insert(start / 8),
                    "Derived reference field is outside the GC prefix"
                );
            } else {
                ensure!(start >= prefix * 8, "Scalar field overlaps the GC prefix");
            }
            spans.push((start, end));
        }
        ensure!(
            references.len() as u64 == prefix,
            "Derived reference prefix contains an undeclared root"
        );
        let row = rows
            .get(declared_slot as usize)
            .context("Derived instance field slot is missing")?;
        ensure!(
            row["id"] == field_id && row["offset"] == offset && row["width"] == storage_bytes,
            "Derived instance-field binding differs from its reserved layout"
        );
        Ok(())
    }
    fn original_member(
        &self,
        holder: u32,
        slot: u32,
        owner: &str,
        name: &str,
    ) -> Result<&super::classfile::Method> {
        let class = self
            .classes
            .get(&holder)
            .context("Original method holder is not source-bound")?;
        ensure!(
            class.name == owner,
            "CP symbolic method owner differs from original holder"
        );
        let method = class
            .methods
            .get(slot as usize)
            .context("Original method slot is missing")?;
        ensure!(method.name == name, "Original method name differs");
        Ok(method)
    }

    fn same_bootstrap_package(&self, owner: &str, proof: &serde_json::Value) -> bool {
        let provenance = &self.template.provenance;
        !provenance.hidden
            && provenance.loader == "bootstrap"
            && provenance.module == "java.base"
            && provenance.loader_generation == 0
            && proof["same_runtime_package_access"] == true
            && proof["loader"] == provenance.loader
            && proof["module"] == provenance.module
            && proof["template_key"] == self.template.key
            && owner.rsplit_once('/').map(|v| v.0)
                == self.template.name.rsplit_once('/').map(|v| v.0)
    }

    fn caller_frame_contract(
        &self,
        method: &super::classfile::Method,
        proof: &serde_json::Value,
    ) -> Result<()> {
        if method
            .runtime_visible_annotations
            .iter()
            .any(|a| a == "Ljdk/internal/reflect/CallerSensitive;")
        {
            ensure!(
                proof["preserve_original_caller_sensitive_Code"] == true
                    && proof["caller_frame_abi"] == 3
                    && proof["caller_type_id"] == self.definition.runtime_type_id,
                "Caller-sensitive invocation requires its own generated caller Frame contract"
            );
        }
        Ok(())
    }
}
impl StaticLinker for Environment<'_> {
    fn context_bytes(&self) -> usize {
        32
    }
    fn initializer_source_abi(&self) -> u32 {
        2
    }
    fn normal_class_mirrors(&self) -> bool {
        true
    }
    fn runtime_frames(&self) -> bool {
        true
    }
    fn runtime_stack_probe(&self) -> bool {
        true
    }
    fn class_id(&self, class: &ClassFile) -> Result<usize> {
        ensure!(
            class.name == self.template.name,
            "Derived owner identity differs"
        );
        Ok(self.definition.runtime_type_id as usize)
    }
    fn object_class(&self, _: &ClassFile, name: &str) -> Result<usize> {
        Ok(self.id(name)? as usize)
    }
    fn allocate_class(&self, caller: &ClassFile, name: &str) -> Result<usize> {
        let id = self.object_class(caller, name)?;
        let access = if id == self.definition.runtime_type_id as usize {
            self.template.access
        } else {
            self.classes[&u32::try_from(id)?].access
        };
        ensure!(
            access & 0x600 == 0,
            "Derived allocation of abstract/interface type requires an instantiation-error provider"
        );
        Ok(id)
    }
    fn signature(&self, _: &ClassFile, method: &super::classfile::Method) -> Result<Signature> {
        self.descriptor(
            &method.descriptor,
            (method.access & 8 == 0).then_some(self.definition.runtime_type_id),
        )
    }
    fn constructor_parent(&self, child: usize, parent: usize) -> Result<bool> {
        let name = if child == self.definition.runtime_type_id as usize {
            &self.template.superclass
        } else {
            &self
                .classes
                .get(&u32::try_from(child)?)
                .context("Unbound constructor receiver")?
                .super_name
        };
        Ok(!name.is_empty() && self.id(name)? as usize == parent)
    }
    fn type_target(&self, _: &ClassFile, name: &str) -> Result<(usize, Type)> {
        if name.starts_with('[') {
            return self.array_type(name);
        }
        let id = self.id(name)? as usize;
        Ok((id, Type::LinkedObject(id)))
    }
    fn assignable(&self, from: Type, to: Type) -> Result<bool> {
        if from == to || from == Type::Null && to.is_reference() {
            return Ok(true);
        }
        Ok(match (from, to) {
            (Type::Array(kind), Type::LinkedObject(b)) => {
                b == self.plan.object_type as usize && self.arrays.contains_key(kind.descriptor())
            }
            (Type::MetadataReference(a), Type::MetadataReference(b)) => {
                let component = |id| {
                    self.plan
                        .retained_arrays
                        .iter()
                        .find(|r| {
                            r.runtime_type_id as usize == id && r.descriptor.starts_with("[L")
                        })
                        .map(|r| Type::LinkedObject(r.component_type_id as usize))
                };
                match (component(a), component(b)) {
                    (Some(a), Some(b)) => self.assignable(a, b)?,
                    _ => false,
                }
            }
            (Type::MetadataReference(_), Type::LinkedObject(b)) => {
                b == self.plan.object_type as usize && self.is_array(from)?
            }
            (Type::LinkedObject(a), Type::LinkedObject(b)) => self
                .ancestors(u32::try_from(a)?)?
                .contains(&u32::try_from(b)?),
            _ => false,
        })
    }
    fn covariant_arrays(&self) -> bool {
        !self.plan.retained_arrays.is_empty()
    }
    fn typed_array(
        &self,
        _: &ClassFile,
        descriptor: &str,
        dimensions: u8,
    ) -> Result<(usize, Type)> {
        ensure!(
            dimensions == 1,
            "Generated array allocation needs one source-bound dimension"
        );
        self.array_type(descriptor)
    }
    fn is_array(&self, ty: Type) -> Result<bool> {
        Ok(self.arrays.values().any(|&(_, array)| ty == array))
    }
    fn array_component(&self, ty: Type) -> Result<Option<Type>> {
        Ok(if let Type::MetadataReference(id) = ty {
            self.plan
                .retained_arrays
                .iter()
                .find(|r| r.runtime_type_id as usize == id && r.descriptor.starts_with("[L"))
                .map(|r| Type::LinkedObject(r.component_type_id as usize))
        } else {
            None
        })
    }
    fn reference_join(&self, a: Type, b: Type) -> Result<Option<Type>> {
        if self.assignable(a, b)? {
            return Ok(Some(b));
        }
        if self.assignable(b, a)? {
            return Ok(Some(a));
        }
        if let (Type::LinkedObject(left), Type::LinkedObject(right)) = (a, b) {
            let right_ancestors = self.ancestors(u32::try_from(right)?)?;
            let mut current = Some(u32::try_from(left)?);
            while let Some(id) = current {
                let (access, parent) = if id == self.definition.runtime_type_id {
                    (self.template.access, self.template.superclass.as_str())
                } else {
                    let source = self
                        .classes
                        .get(&id)
                        .context("Sparse reference join has no source Class")?;
                    (source.access, source.super_name.as_str())
                };
                if access & 0x200 == 0 && right_ancestors.contains(&id) {
                    return Ok(Some(Type::LinkedObject(id as usize)));
                }
                current = if parent.is_empty() {
                    None
                } else {
                    self.names.get(parent).copied()
                };
            }
        }
        Ok((a.is_reference() && b.is_reference())
            .then_some(Type::LinkedObject(self.plan.object_type as usize)))
    }
    fn resolve(&self, _: &ClassFile, _: u16) -> Result<(usize, Signature)> {
        bail!("Derived calls require exact symbolic CP bindings")
    }
    fn symbolic_reference(
        &self,
        value: &symbolic::Constant,
        cp: u16,
        opcode: u8,
    ) -> Result<SymbolicReference> {
        use symbolic::Constant as C;
        let binding = *self
            .bindings
            .get(&cp)
            .with_context(|| format!("Unbound captured CP{cp}/opcode{opcode:02x}"))?;
        Ok(match (value, binding) {
            (
                C::StringUtf16(units),
                Binding::StringLiteral {
                    string_type,
                    label,
                    source_proof,
                    ..
                },
            ) => {
                ensure!(
                    matches!(opcode, 0x12 | 0x13),
                    "String literal requires ldc/ldc_w"
                );
                ensure!(
                    self.classes
                        .get(string_type)
                        .is_some_and(|c| c.name == "java/lang/String"),
                    "String literal result is not original String"
                );
                let proof: serde_json::Value =
                    serde_json::from_slice(&source_proof.read_verified()?)?;
                ensure!(
                    proof["verified"] == true
                        && proof["schema"] == "source_bound_generated_String_literal_v1"
                        && proof["template_key"] == self.template.key
                        && proof["class_file_sha256"]
                            == self.template.input.class_file.digest.sha256
                        && proof["constant"] == cp
                        && proof["utf16_units"] == serde_json::to_value(units)?
                        && proof["string_type"] == *string_type
                        && proof["label"] == *label,
                    "Normal String literal source binding differs"
                );
                symbol(label)?;
                SymbolicReference::ExternalCall(
                    label.clone(),
                    Signature {
                        arguments: vec![],
                        result: Type::LinkedObject(*string_type as usize),
                    },
                    false,
                )
            }
            (
                C::Class(name),
                Binding::ClassLiteral {
                    represented_type,
                    class_type,
                    label,
                    ..
                },
            ) => {
                ensure!(
                    matches!(opcode, 0x12 | 0x13)
                        && if name.starts_with('[') {
                            self.array_type(name)?.0 == *represented_type as usize
                        } else {
                            self.id(name)? == *represented_type
                        },
                    "Class literal source mismatch"
                );
                ensure!(
                    self.classes
                        .get(class_type)
                        .is_some_and(|c| c.name == "java/lang/Class"),
                    "Class literal result is not original Class"
                );
                symbol(label)?;
                SymbolicReference::ExternalCall(
                    label.clone(),
                    Signature {
                        arguments: vec![],
                        result: Type::LinkedObject(*class_type as usize),
                    },
                    false,
                )
            }
            (
                C::Field {
                    owner,
                    name,
                    descriptor,
                },
                Binding::InstanceField(row),
            ) => {
                ensure!(
                    matches!(opcode, 0xb4 | 0xb5),
                    "Instance field CP used by wrong opcode"
                );
                let class = self
                    .classes
                    .get(&row.holder)
                    .context("Field holder source missing")?;
                ensure!(class.name == *owner, "Field symbolic holder differs");
                let field = class
                    .field_info
                    .get(row.declared_slot as usize)
                    .context("Original field slot missing")?;
                ensure!(
                    field.name == *name && field.descriptor == *descriptor && field.access & 8 == 0,
                    "Original field declaration differs"
                );
                let meta: serde_json::Value =
                    serde_json::from_slice(&row.metadata.read_verified()?)?;
                let meta = meta
                    .pointer(&row.metadata_pointer)
                    .context("Original field metadata row missing")?;
                for (key, expected) in [
                    ("field_id", row.field_id),
                    ("holder", row.holder),
                    ("declared_slot", row.declared_slot),
                    ("offset", row.offset),
                    ("storage_bytes", row.storage_bytes),
                ] {
                    ensure!(
                        meta[key].as_u64() == Some(u64::from(expected)),
                        "Original field metadata {key} mismatch"
                    );
                }
                ensure!(
                    row.storage_bytes as usize == type_width(descriptor)?,
                    "Field width differs from exact descriptor"
                );
                let mut receiver = row.holder;
                if !self.template.provenance.hidden && field.access & 1 == 0 {
                    let package =
                        |name: &str| name.rsplit_once('/').map(|p| p.0).unwrap_or("").to_owned();
                    if field.access & 4 != 0
                        && field.access & 2 == 0
                        && package(owner) != package(&self.template.name)
                    {
                        ensure!(
                            self.ancestors(self.definition.runtime_type_id)?
                                .contains(&row.holder)
                                && meta["protected_receiver"] == self.definition.runtime_type_id,
                            "Named generated protected field requires its subclass receiver constraint"
                        );
                        receiver = self.definition.runtime_type_id;
                    } else {
                        ensure!(
                            field.access & 2 == 0
                                && package(owner) == package(&self.template.name)
                                && meta["same_runtime_package_access"] == true,
                            "Named generated nonpublic field access is not source-authorized"
                        );
                    }
                }
                let mapping = if self.template.provenance.hidden {
                    None
                } else {
                    ensure!(
                        meta["address_map_id"].as_u64() == Some(u64::from(row.field_id)),
                        "Named generated inherited fields require their exact subclass address map"
                    );
                    Some(row.field_id as usize)
                };
                SymbolicReference::InstanceField(numeric::LinkedInstanceField {
                    owner: row.holder as usize,
                    index: row.declared_slot as usize,
                    offset: row.offset as usize,
                    ty: self.ty(&symbolic::JavaType::field(descriptor)?)?,
                    access: field.access,
                    narrow: descriptor.as_bytes()[0],
                    receiver: Type::LinkedObject(receiver as usize),
                    mapping,
                    storage_bytes: row.storage_bytes as usize,
                })
            }
            (
                C::Field {
                    owner,
                    name,
                    descriptor,
                },
                Binding::OwnInstanceField {
                    declared_slot,
                    field_id,
                    offset,
                    storage_bytes,
                    metadata,
                    metadata_pointer,
                    ..
                },
            ) => {
                ensure!(
                    matches!(opcode, 0xb4 | 0xb5) && owner == &self.template.name,
                    "Derived instance field used by another owner/opcode"
                );
                let field = self
                    .template
                    .fields
                    .get(*declared_slot as usize)
                    .context("Derived instance field declaration missing")?;
                ensure!(
                    field.name == *name && field.descriptor == *descriptor && field.access & 8 == 0,
                    "Derived instance field declaration differs"
                );
                self.own_field_metadata(
                    *declared_slot,
                    *field_id,
                    *offset,
                    *storage_bytes,
                    metadata,
                    metadata_pointer,
                )?;
                SymbolicReference::InstanceField(numeric::LinkedInstanceField {
                    owner: self.definition.runtime_type_id as usize,
                    index: *declared_slot as usize,
                    offset: *offset as usize,
                    ty: self.ty(&symbolic::JavaType::field(descriptor)?)?,
                    access: field.access,
                    narrow: descriptor.as_bytes()[0],
                    receiver: Type::LinkedObject(self.definition.runtime_type_id as usize),
                    mapping: None,
                    storage_bytes: *storage_bytes as usize,
                })
            }
            (
                C::Field {
                    owner,
                    name,
                    descriptor,
                },
                Binding::OwnStaticField {
                    declared_slot,
                    field_id,
                    ..
                },
            ) => {
                ensure!(
                    matches!(opcode, 0xb2 | 0xb3) && owner == &self.template.name,
                    "Static field source owner differs"
                );
                let field = self
                    .template
                    .fields
                    .get(*declared_slot as usize)
                    .context("Derived static field slot missing")?;
                ensure!(
                    field.name == *name
                        && field.descriptor == *descriptor
                        && field.access & 8 != 0
                        && self.definition.fields.get(*declared_slot as usize) == Some(field_id),
                    "Derived static field declaration/reservation mismatch"
                );
                SymbolicReference::StaticField(numeric::LinkedField {
                    owner: self.definition.runtime_type_id as usize,
                    index: *declared_slot as usize,
                    ty: self.ty(&symbolic::JavaType::field(descriptor)?)?,
                    access: field.access,
                    narrow: descriptor.as_bytes()[0],
                })
            }
            (
                C::Field {
                    owner,
                    name,
                    descriptor,
                },
                Binding::OriginalStaticField {
                    holder,
                    declared_slot,
                    field_id,
                    source_proof,
                    metadata_pointer,
                    ..
                },
            ) => {
                ensure!(opcode == 0xb2, "Original static binding is read-only getstatic");
                let class = self.classes.get(holder).context("Original static holder is not source-bound")?;
                let field = class.field_info.get(*declared_slot as usize).context("Original static field slot missing")?;
                ensure!(class.name == *owner && field.name == *name && field.descriptor == *descriptor && field.access & 8 != 0,
                        "Original static declaration differs");
                let original = self.plan.original_types.iter().find(|r|r.runtime_type_id == *holder).unwrap();
                let proof: serde_json::Value = serde_json::from_slice(&source_proof.read_verified()?)?;
                let row = proof.pointer(metadata_pointer).context("Original static metadata row missing")?;
                let storage = format!("boom_s{holder}_{declared_slot}");
                ensure!(proof["verified"] == true
                    && proof["schema"] == "source_bound_original_static_field_read_v1"
                    && proof["template_key"] == self.template.key
                    && proof["source_epoch"] == self.template.parent.source_epoch
                    && proof["class_file_sha256"] == self.template.input.class_file.digest.sha256
                    && proof["initiating_loader"] == self.template.provenance.loader
                    && proof["initiating_module"] == self.template.provenance.module
                    && proof["defining_loader"] == "bootstrap" && proof["defining_module"] == "java.base"
                    && proof["original_Class_SHA256"] == original.class_file.digest.sha256
                    && proof["normal_static_storage_provided"] == true
                    && proof["Class_state_provided"] == true
                    && proof["read_only"] == true
                    && row["constant"] == cp && row["holder"] == *holder
                    && row["declared_slot"] == *declared_slot && row["field_id"] == *field_id
                    && row["name"] == *name && row["descriptor"] == *descriptor
                    && row["access"].as_u64() == Some(u64::from(field.access))
                    && row["storage_symbol"] == storage
                    && row["Class_state_symbol"] == format!("boom_class{holder}"),
                    "Original static storage, Class state or source domain differs");
                ensure!(field.access & 2 == 0, "Private original static fields need a separate nest contract");
                if class.access & 1 == 0 || field.access & 1 == 0 {
                    let package = |s: &str| s.rsplit_once('/').map_or("", |v|v.0).to_owned();
                    ensure!(package(owner) == package(&self.template.name)
                        && self.template.provenance.loader == "bootstrap"
                        && self.template.provenance.module == "java.base"
                        && proof["same_runtime_package_access"] == true,
                        "Nonpublic original static access requires the same defining runtime package");
                }
                SymbolicReference::StaticField(numeric::LinkedField {
                    owner: *holder as usize,
                    index: *declared_slot as usize,
                    ty: self.ty(&symbolic::JavaType::field(descriptor)?)?,
                    access: field.access,
                    narrow: descriptor.as_bytes()[0],
                })
            }
            (
                C::Method {
                    owner,
                    name,
                    descriptor,
                    interface,
                },
                Binding::NormalStatic {
                    holder,
                    declared_slot,
                    method_uid,
                    code_sha256,
                    source_proof,
                    ..
                },
            ) => {
                ensure!(
                    opcode == 0xb8 && !interface,
                    "Normal static binding used by other invocation"
                );
                let method = self.original_member(*holder, *declared_slot, owner, name)?;
                ensure!(
                    method.descriptor == *descriptor
                        && method.access & 8 != 0
                        && method.access & 0x500 == 0,
                    "Normal static declaration differs"
                );
                let code = method
                    .code
                    .as_ref()
                    .context("Normal static target has no Java Code")?;
                ensure!(
                    files::digest_bytes(&code.bytes).sha256 == *code_sha256,
                    "Normal static Code changed"
                );
                let proof: serde_json::Value =
                    serde_json::from_slice(&source_proof.read_verified()?)?;
                self.caller_frame_contract(method, &proof)?;
                ensure!(
                    proof["method_uid"].as_u64() == Some(u64::from(*method_uid))
                        && proof["code_sha256"] == *code_sha256
                        && proof["normal_entry_provided"] == true
                        && proof["normal_body_provided"] == true,
                    "Normal static entry/body source binding missing"
                );
                SymbolicReference::DirectCall {
                    method: *method_uid as usize,
                    signature: self.descriptor(descriptor, None)?,
                    is_static: true,
                    constructor: false,
                    protected_receiver: None,
                }
            }
            (
                C::Method {
                    owner,
                    name,
                    descriptor,
                    interface,
                },
                Binding::OwnConstructor {
                    declared_slot,
                    method_uid,
                    ..
                },
            ) => {
                let ordinal = *declared_slot as usize;
                let ctor = self
                    .template
                    .methods
                    .get(ordinal)
                    .context("Unknown own constructor")?;
                ensure!(
                    opcode == 0xb7
                        && !interface
                        && owner == &self.template.name
                        && name == "<init>"
                        && ctor.name == *name
                        && ctor.descriptor == *descriptor
                        && ctor.ordinal == *declared_slot
                        && ctor.body.is_some()
                        && ctor.access & 0x508 == 0
                        && symbolic::MethodType::parse(descriptor)?.result
                            == symbolic::JavaType::Void
                        && self.definition.methods.get(ordinal) == Some(method_uid),
                    "Own constructor requires its exact reserved invokespecial declaration"
                );
                SymbolicReference::DirectCall {
                    method: *method_uid as usize,
                    signature: self
                        .descriptor(descriptor, Some(self.definition.runtime_type_id))?,
                    is_static: false,
                    constructor: true,
                    protected_receiver: None,
                }
            }
            (
                C::Method {
                    owner,
                    name,
                    descriptor,
                    interface,
                },
                Binding::FinalReceiverVirtual {
                    receiver,
                    holder,
                    declared_slot,
                    method_uid,
                    source_proof,
                    ..
                },
            ) => {
                let class = self
                    .classes
                    .get(receiver)
                    .context("Original receiver missing")?;
                ensure!(
                    opcode == 0xb6
                        && !interface
                        && !name.starts_with('<')
                        && class.name == *owner
                        && class.access & 0x610 == 0x10
                        && self.id(&class.super_name)? == *holder
                        && !class
                            .methods
                            .iter()
                            .any(|m| m.name == *name && m.descriptor == *descriptor),
                    "Final receiver must inherit the exact direct-parent virtual target"
                );
                let parent = self
                    .classes
                    .get(holder)
                    .context("Missing original direct parent")?;
                let method = self.original_member(*holder, *declared_slot, &parent.name, name)?;
                let proof: serde_json::Value =
                    serde_json::from_slice(&source_proof.read_verified()?)?;
                let code = method
                    .code
                    .as_ref()
                    .context("Inherited target missing original Code")?;
                self.caller_frame_contract(method, &proof)?;
                let hash = |id: &u32| {
                    &self
                        .plan
                        .original_types
                        .iter()
                        .find(|t| t.runtime_type_id == *id)
                        .unwrap()
                        .class_file
                        .digest
                        .sha256
                };
                ensure!(
                    method.descriptor == *descriptor
                        && method.access & 0x50a == 0
                        && !method
                            .runtime_visible_annotations
                            .iter()
                            .any(|a| a == "Ljava/lang/invoke/MethodHandle$PolymorphicSignature;")
                        && self.same_bootstrap_package(owner, &proof)
                        && self.same_bootstrap_package(&parent.name, &proof)
                        && proof["receiver"] == *receiver
                        && proof["holder"] == *holder
                        && proof["receiver_sha256"] == *hash(receiver)
                        && proof["class_sha256"] == *hash(holder)
                        && proof["method_uid"] == *method_uid
                        && proof["declared_slot"] == *declared_slot
                        && proof["name"] == *name
                        && proof["descriptor"] == *descriptor
                        && proof["code_sha256"] == files::digest_bytes(&code.bytes).sha256
                        && proof["entry_symbol"] == format!("boom_m{method_uid}")
                        && proof["normal_entry_provided"] == true
                        && proof["normal_body_provided"] == true,
                    "Inherited final-receiver target needs exact original Code and domain"
                );
                SymbolicReference::DirectCall {
                    method: *method_uid as usize,
                    signature: self.descriptor(descriptor, Some(*receiver))?,
                    is_static: false,
                    constructor: false,
                    protected_receiver: None,
                }
            }
            (
                C::Method {
                    owner,
                    name,
                    descriptor,
                    interface,
                },
                Binding::NormalConstructor {
                    holder,
                    declared_slot,
                    method_uid,
                    code_sha256,
                    source_proof,
                    ..
                },
            ) => {
                ensure!(
                    opcode == 0xb7 && !interface && name == "<init>",
                    "Normal constructor requires original invokespecial <init>"
                );
                let method = self.original_member(*holder, *declared_slot, owner, name)?;
                let protected_super = method.access & (1 | 2 | 4 | 8 | 0x500) == 4
                    && self.template.superclass == *owner;
                let proof: serde_json::Value =
                    serde_json::from_slice(&source_proof.read_verified()?)?;
                let package_super = method.access & (1 | 2 | 4 | 8 | 0x500) == 0
                    && self.template.superclass == *owner
                    && self.same_bootstrap_package(owner, &proof);
                ensure!(
                    method.descriptor == *descriptor
                        && (method.access & (1 | 2 | 4 | 8 | 0x500) == 1
                            || protected_super
                            || package_super)
                        && symbolic::MethodType::parse(descriptor)?.result
                            == symbolic::JavaType::Void,
                    "Normal constructor must be public or accessible on the exact direct superclass"
                );
                let code = method
                    .code
                    .as_ref()
                    .context("Normal constructor has no Java Code")?;
                ensure!(
                    files::digest_bytes(&code.bytes).sha256 == *code_sha256,
                    "Normal constructor Code changed"
                );
                let original = self
                    .plan
                    .original_types
                    .iter()
                    .find(|row| row.runtime_type_id == *holder)
                    .unwrap();
                ensure!(
                    proof["holder"] == *holder
                        && proof["declared_slot"] == *declared_slot
                        && proof["method_uid"] == *method_uid
                        && proof["name"] == "<init>"
                        && proof["descriptor"] == *descriptor
                        && proof["code_sha256"] == *code_sha256
                        && proof["class_sha256"] == original.class_file.digest.sha256
                        && proof["entry_symbol"] == format!("boom_m{method_uid}")
                        && proof["normal_entry_provided"] == true
                        && proof["normal_body_provided"] == true,
                    "Normal constructor entry/body source binding missing"
                );
                ensure!(
                    !(protected_super || package_super)
                        || proof["direct_super_constructor"] == true
                            && proof["generated_superclass"] == self.template.superclass,
                    "Nonpublic constructor needs its direct-super source contract"
                );
                SymbolicReference::DirectCall {
                    method: *method_uid as usize,
                    signature: self.descriptor(descriptor, Some(*holder))?,
                    is_static: false,
                    constructor: true,
                    protected_receiver: (protected_super || package_super)
                        .then_some(self.definition.runtime_type_id as usize),
                }
            }
            (
                C::Method {
                    owner,
                    name,
                    descriptor,
                    interface,
                },
                Binding::NormalVirtual {
                    holder,
                    declared_slot,
                    declaration_uid,
                    label,
                    source_proof,
                    ..
                },
            ) => {
                ensure!(
                    ((opcode == 0xb6 && !interface) || (opcode == 0xb9 && *interface))
                        && !name.starts_with('<'),
                    "Ordinary dispatch binding requires original virtual/interface invocation"
                );
                ensure!(
                    (self.classes[holder].access & 0x200 != 0) == *interface,
                    "Original dispatch owner kind differs from invocation constant"
                );
                let method = self.original_member(*holder, *declared_slot, owner, name)?;
                ensure!(
                    method.access & (2 | 8) == 0 && method.descriptor == *descriptor,
                    "Private, static or different virtual declaration"
                );
                ensure!(
                    !method.runtime_visible_annotations.iter().any(
                        |value| value == "Ljava/lang/invoke/MethodHandle$PolymorphicSignature;"
                    ),
                    "Special adaptation cannot be replaced by ordinary virtual dispatch"
                );
                let proof: serde_json::Value =
                    serde_json::from_slice(&source_proof.read_verified()?)?;
                self.caller_frame_contract(method, &proof)?;
                ensure!(
                    proof["declaration_uid"].as_u64() == Some(u64::from(*declaration_uid))
                        && proof["symbolic_owner"].as_u64() == Some(u64::from(*holder))
                        && proof["receiver_constraint"].as_u64() == Some(u64::from(*holder))
                        && proof["invocation_descriptor"] == *descriptor
                        && proof["source_opcode"] == opcode
                        && proof["label"] == *label
                        && proof["complete_ordinary_virtual_dispatch"] == true
                        && proof["abstract_declaration_called_directly"] == false,
                    "Complete ordinary virtual dispatcher source binding missing"
                );
                if proof["all_concrete_target_entry_and_body_sources_provided"] != true {
                    ensure!(
                        self.plan.allow_pending_provider_dependencies
                            && !self.template.provenance.hidden,
                        "Incomplete dispatcher bodies require explicit build-only named-Class dependency tracking"
                    );
                    let missing = proof["missing_target_methods"]
                        .as_array()
                        .context("Missing dispatcher dependency list")?;
                    let rows = proof["projection"]["rows"]
                        .as_array()
                        .context("Missing complete dispatcher rows")?;
                    let declarations = proof["projection"]["target_declarations"]
                        .as_array()
                        .context("Missing target declarations")?;
                    ensure!(
                        !missing.is_empty(),
                        "Incomplete dispatch must retain its exact nonempty dependency set"
                    );
                    for target in missing {
                        let uid = target
                            .as_u64()
                            .filter(|id| *id <= u32::MAX as u64)
                            .context("Invalid pending method identity")?;
                        ensure!(
                            rows.iter().any(|r| r["target"] == uid)
                                && declarations.iter().any(|d| d["method"] == uid),
                            "Pending method is not in the complete source dispatcher"
                        );
                    }
                }
                ensure!(
                    method.access & 1 != 0 || proof["same_runtime_package_access"] == true,
                    "Nonpublic ordinary virtual access is not source-bound"
                );
                symbol(label)?;
                SymbolicReference::ExternalCall(
                    label.clone(),
                    self.descriptor(descriptor, Some(*holder))?,
                    true,
                )
            }
            (
                C::Method {
                    owner,
                    name,
                    descriptor,
                    interface,
                },
                Binding::SignaturePolymorphic {
                    holder,
                    declared_slot,
                    declaration_uid,
                    label,
                    source_proof,
                    ..
                },
            ) => {
                ensure!(
                    opcode == 0xb6 && !interface,
                    "Signature-polymorphic binding requires original invokevirtual"
                );
                let method = self.original_member(*holder, *declared_slot, owner, name)?;
                ensure!(
                    method.access & 0x188 == 0x180
                        && method.code.is_none()
                        && method
                            .runtime_visible_annotations
                            .iter()
                            .any(|s| s == "Ljava/lang/invoke/MethodHandle$PolymorphicSignature;"),
                    "Target is not an original native varargs signature-polymorphic declaration"
                );
                let proof: serde_json::Value =
                    serde_json::from_slice(&source_proof.read_verified()?)?;
                ensure!(
                    proof["declaration_uid"].as_u64() == Some(u64::from(*declaration_uid))
                        && proof["invocation_descriptor"] == *descriptor
                        && proof["source_opcode"] == 0xb6
                        && proof["label"] == *label,
                    "Signature-polymorphic source-site binding differs"
                );
                symbol(label)?;
                SymbolicReference::ExternalCall(
                    label.clone(),
                    self.descriptor(descriptor, Some(*holder))?,
                    true,
                )
            }
            (
                C::Method {
                    owner,
                    name,
                    descriptor,
                    interface,
                },
                Binding::ExactSignaturePolymorphic {
                    holder,
                    declared_slot,
                    declaration_uid,
                    label,
                    source_proof,
                    ..
                },
            ) => {
                ensure!(
                    opcode == 0xb6
                        && !interface
                        && owner == "java/lang/invoke/MethodHandle"
                        && name == "invokeExact",
                    "Exact sigpoly binding requires original MethodHandle.invokeExact invokevirtual"
                );
                let method = self.original_member(*holder, *declared_slot, owner, name)?;
                ensure!(
                    method.access & 0x188 == 0x180
                        && method.code.is_none()
                        && method
                            .runtime_visible_annotations
                            .iter()
                            .any(|s| s == "Ljava/lang/invoke/MethodHandle$PolymorphicSignature;"),
                    "invokeExact declaration is not original native varargs signature-polymorphic source"
                );
                let proof: serde_json::Value =
                    serde_json::from_slice(&source_proof.read_verified()?)?;
                ensure!(
                    proof["declaration_uid"].as_u64() == Some(u64::from(*declaration_uid))
                        && proof["invocation_descriptor"] == *descriptor
                        && proof["source_opcode"] == 182
                        && proof["source_callsite_mode"] == 1
                        && proof["label"] == *label
                        && proof["entry_point"] == "boom_mhn_invoke_exact_external",
                    "invokeExact mode1 source binding differs"
                );
                symbol(label)?;
                SymbolicReference::ExternalCall(
                    label.clone(),
                    self.descriptor(descriptor, Some(*holder))?,
                    true,
                )
            }
            (
                C::Method {
                    owner,
                    name,
                    descriptor,
                    interface,
                },
                Binding::StaticSignaturePolymorphic {
                    holder,
                    declared_slot,
                    declaration_uid,
                    label,
                    source_proof,
                    ..
                },
            ) => {
                ensure!(
                    opcode == 0xb8 && !interface,
                    "Static signature-polymorphic binding requires original invokestatic"
                );
                let method = self.original_member(*holder, *declared_slot, owner, name)?;
                ensure!(
                    method.access & 0x188 == 0x188
                        && method.code.is_none()
                        && method.runtime_visible_annotations.iter().any(|s| {
                            s == "Ljava/lang/invoke/MethodHandle$PolymorphicSignature;"
                        }),
                    "Target is not an original static native varargs signature-polymorphic declaration"
                );
                let proof: serde_json::Value =
                    serde_json::from_slice(&source_proof.read_verified()?)?;
                ensure!(
                    proof["declaration_uid"].as_u64() == Some(u64::from(*declaration_uid))
                        && proof["invocation_descriptor"] == *descriptor
                        && proof["source_opcode"] == 0xb8
                        && proof["source_callsite_mode"] == 3
                        && proof["label"] == *label,
                    "Static signature-polymorphic source-site binding differs"
                );
                let signature = self.descriptor(descriptor, None)?;
                ensure!(
                    !signature.arguments.is_empty()
                        && signature.arguments.len() <= 32
                        && signature
                            .arguments
                            .iter()
                            .all(|ty| { matches!(ty, Type::I32 | Type::LinkedObject(_)) })
                        && matches!(signature.result, Type::LinkedObject(_) | Type::Void),
                    "Static signature-polymorphic emission currently supports reference/I arguments and a reference or void result"
                );
                let method_type = symbolic::MethodType::parse(descriptor)?;
                ensure!(
                    method_type.parameters.iter().all(|ty| {
                        matches!(ty, symbolic::JavaType::Int | symbolic::JavaType::Object(_))
                    }),
                    "Static signature-polymorphic primitive arguments currently require exact I descriptors"
                );
                ensure!(
                    matches!(method_type.parameters.last(), Some(symbolic::JavaType::Object(name))
                        if name == "java/lang/invoke/MemberName"),
                    "Static signature-polymorphic invocation requires its original terminal MemberName"
                );
                symbol(label)?;
                SymbolicReference::ExternalCall(label.clone(), signature, false)
            }
            (
                C::Method {
                    owner,
                    name,
                    descriptor,
                    interface,
                },
                Binding::StaticSpecialSignaturePolymorphic {
                    holder,
                    declared_slot,
                    declaration_uid,
                    label,
                    source_proof,
                    ..
                }
                | Binding::StaticVirtualSignaturePolymorphic {
                    holder,
                    declared_slot,
                    declaration_uid,
                    label,
                    source_proof,
                    ..
                }
                | Binding::StaticInterfaceSignaturePolymorphic {
                    holder,
                    declared_slot,
                    declaration_uid,
                    label,
                    source_proof,
                    ..
                }
                | Binding::StaticKeySignaturePolymorphic {
                    holder,
                    declared_slot,
                    declaration_uid,
                    label,
                    source_proof,
                    ..
                },
            ) => {
                let virtual_entry =
                    matches!(binding, Binding::StaticVirtualSignaturePolymorphic { .. });
                let static_key = matches!(binding, Binding::StaticKeySignaturePolymorphic { .. });
                let interface_key =
                    matches!(binding, Binding::StaticInterfaceSignaturePolymorphic { .. });
                let signature_kind = if interface_key {
                    4
                } else if virtual_entry {
                    1
                } else if static_key {
                    2
                } else {
                    3
                };
                ensure!(
                    opcode == 0xb8 && !interface,
                    "Static signature-polymorphic binding requires original invokestatic"
                );
                let method = self.original_member(*holder, *declared_slot, owner, name)?;
                ensure!(
                    !interface_key
                        || (owner == "java/lang/invoke/MethodHandle"
                            && name == "linkToInterface"
                            && method.descriptor == "([Ljava/lang/Object;)Ljava/lang/Object;"),
                    "Interface signature key requires the original MethodHandle.linkToInterface declaration"
                );
                ensure!(
                    !virtual_entry
                        || (owner == "java/lang/invoke/MethodHandle"
                            && name == "linkToVirtual"
                            && method.descriptor == "([Ljava/lang/Object;)Ljava/lang/Object;"),
                    "Virtual signature key requires the original MethodHandle.linkToVirtual declaration"
                );
                ensure!(
                    !static_key
                        || (owner == "java/lang/invoke/MethodHandle"
                            && name == "linkToStatic"
                            && method.descriptor == "([Ljava/lang/Object;)Ljava/lang/Object;"),
                    "Static signature key requires the original MethodHandle.linkToStatic declaration"
                );
                ensure!(
                    method.access & 0x188 == 0x188
                        && method.code.is_none()
                        && method.runtime_visible_annotations.iter().any(|s| {
                            s == "Ljava/lang/invoke/MethodHandle$PolymorphicSignature;"
                        }),
                    "Target is not an original static native varargs signature-polymorphic declaration"
                );
                let proof: serde_json::Value =
                    serde_json::from_slice(&source_proof.read_verified()?)?;
                ensure!(
                    proof["declaration_uid"].as_u64() == Some(u64::from(*declaration_uid))
                        && proof["invocation_descriptor"] == *descriptor
                        && proof["source_opcode"] == 0xb8
                        && proof["source_signature_kind"] == signature_kind
                        && proof.get("source_callsite_mode").is_none()
                        && proof["entry_point"] == "boom_mhn_intrinsic_signature_invoke"
                        && proof["label"] == *label,
                    "Static Special signature-polymorphic source-site binding differs"
                );
                let signature = self.descriptor(descriptor, None)?;
                ensure!(
                    !virtual_entry
                        || (signature.arguments.len() >= 2
                            && matches!(signature.arguments.first(), Some(Type::LinkedObject(_)))),
                    "Virtual signature-polymorphic call requires its explicit reference receiver"
                );
                let method_type = symbolic::MethodType::parse(descriptor)?;
                if interface_key {
                    use symbolic::JavaType;
                    let basic = |ty: &JavaType| {
                        matches!(
                            ty,
                            JavaType::Int | JavaType::Long | JavaType::Float | JavaType::Double
                        ) || matches!(ty, JavaType::Object(name) if name == "java/lang/Object")
                    };
                    let args = &method_type.parameters;
                    ensure!(
                        (2..=32).contains(&args.len())
                            && matches!(&args[0], JavaType::Object(name) if name == "java/lang/Object")
                            && args[1..args.len() - 1].iter().all(basic)
                            && matches!(args.last(), Some(JavaType::Object(name))
                                if name == "java/lang/invoke/MemberName")
                            && (basic(&method_type.result) || method_type.result == JavaType::Void),
                        "linkToInterface requires an explicit Object receiver, basic types and a terminal MemberName"
                    );
                    symbol(label)?;
                    return Ok(SymbolicReference::ExternalCall(
                        label.clone(),
                        signature,
                        false,
                    ));
                }
                // A special call already carries its receiver. MemberName is
                // control data in the last slot, never the receiver itself.
                let special_wide = signature_kind == 3
                    && (matches!(signature.result, Type::I64 | Type::F64)
                        || method_type.parameters.iter().any(|ty| {
                            matches!(ty, symbolic::JavaType::Long | symbolic::JavaType::Double)
                        }));
                if matches!(signature.result, Type::F64) || special_wide {
                    ensure!(
                        signature_kind == 3
                            && owner == "java/lang/invoke/MethodHandle"
                            && name == "linkToSpecial"
                            && method.descriptor == "([Ljava/lang/Object;)Ljava/lang/Object;"
                            && (matches!(
                                method_type.result,
                                symbolic::JavaType::Double
                                    | symbolic::JavaType::Long
                                    | symbolic::JavaType::Int
                                    | symbolic::JavaType::Void
                            ) || matches!(&method_type.result, symbolic::JavaType::Object(name)
                                if name == "java/lang/Object"))
                            && method_type.parameters.len() >= 2
                            && matches!(method_type.parameters.first(),
                                Some(symbolic::JavaType::Object(name)) if name == "java/lang/Object")
                            && method_type.parameters[1..method_type.parameters.len() - 1]
                                .iter()
                                .all(|ty| {
                                    matches!(
                                        ty,
                                        symbolic::JavaType::Int
                                            | symbolic::JavaType::Long
                                            | symbolic::JavaType::Double
                                    ) || matches!(ty, symbolic::JavaType::Object(name)
                                            if name == "java/lang/Object")
                                }),
                        "Wide special argument or result requires linkToSpecial with an explicit Object receiver"
                    );
                }
                ensure!(
                    !signature.arguments.is_empty()
                        && signature.arguments.len() <= 32
                        && signature.arguments.iter().all(|ty| {
                            matches!(ty, Type::I32 | Type::LinkedObject(_))
                                || special_wide && matches!(ty, Type::I64 | Type::F64)
                                || static_key && matches!(ty, Type::I64 | Type::F32 | Type::F64)
                        })
                        && (matches!(
                            signature.result,
                            Type::LinkedObject(_) | Type::Void | Type::I32 | Type::F64
                        ) || (static_key || special_wide)
                            && matches!(signature.result, Type::I64)),
                    "Signature keys support reference/I arguments, exact F arguments only for kind2, and J/D arguments for static or special keys"
                );
                ensure!(
                    !matches!(signature.result, Type::I32)
                        || matches!(method_type.result, symbolic::JavaType::Int),
                    "Static Special primitive result requires an exact I descriptor"
                );
                ensure!(
                    !matches!(signature.result, Type::I64)
                        || (static_key || special_wide)
                            && matches!(method_type.result, symbolic::JavaType::Long),
                    "Long result requires a static or special key and an exact J descriptor"
                );
                ensure!(
                    method_type.parameters.iter().all(|ty| {
                        matches!(ty, symbolic::JavaType::Int | symbolic::JavaType::Object(_))
                            || special_wide
                                && matches!(
                                    ty,
                                    symbolic::JavaType::Long | symbolic::JavaType::Double
                                )
                            || static_key
                                && matches!(
                                    ty,
                                    symbolic::JavaType::Long
                                        | symbolic::JavaType::Float
                                        | symbolic::JavaType::Double
                                )
                    }),
                    "Signature-key primitive arguments require exact I, or exact J/F/D for kind2 or J/D for linkToSpecial"
                );
                ensure!(
                    matches!(method_type.parameters.last(), Some(symbolic::JavaType::Object(name))
                        if name == "java/lang/invoke/MemberName"),
                    "Static Special signature-polymorphic invocation requires its original terminal MemberName"
                );
                symbol(label)?;
                SymbolicReference::ExternalCall(label.clone(), signature, false)
            }
            _ => bail!("Captured CP{cp} binding kind does not match original symbolic operand"),
        })
    }
}

/// Translate exact original Code through the existing verifier/emitter. This is
/// an offline compilation result; required native providers and metadata remain
/// explicit independent admission obligations.
pub fn emit(template: &Template, definition: &Definition, plan: &LinkPlan) -> Result<Emission> {
    let actual = derived_source::replay_template(template)?;
    ensure!(
        serde_json::to_value(&actual)? == serde_json::to_value(template)?,
        "Captured template was modified after intake"
    );
    ensure!(
        template.symbolic_decode_complete,
        "Captured Code is not symbolically complete"
    );
    let class = ClassFile::parse(&template.input.class_file.read_verified()?)?;
    let links = Environment::new(template, definition, plan)?;
    let unit = translation_ir::Class {
        schema: symbolic::SCHEMA,
        class_id: definition.logical_class_id as usize,
        origin: ClassOrigin {
            loader: template.provenance.loader.clone(),
            binary_name: template.name.replace('/', "."),
            source_id: format!("captured-derived:{}", template.key),
            jar_entry: String::new(),
            java_class_major: template.major,
            sha256: template.input.class_file.digest.sha256.clone(),
            generated: None,
        },
        name: template.name.clone(),
        access: template.access,
        superclass: template.superclass.clone(),
        interfaces: template.interfaces.clone(),
        fields: template
            .fields
            .iter()
            .map(|f| translation_ir::Field {
                name: f.name.clone(),
                descriptor: f.descriptor.clone(),
                access: f.access,
                constant_value: f.constant_value,
            })
            .collect(),
        nest_host: template.raw_nest_host.clone(),
        nest_members: template.raw_nest_members.clone(),
        record_components: None,
        source_file: None,
        constants: template
            .constants
            .iter()
            .filter_map(|c| c.used_symbol.clone().map(|s| (c.index, s)))
            .collect(),
        methods: template
            .methods
            .iter()
            .zip(&definition.methods)
            .map(|(m, &id)| {
                Ok(translation_ir::Method {
                    id: id as usize,
                    name: m.name.clone(),
                    descriptor: m.descriptor.clone(),
                    access: m.access,
                    signature: Some(symbolic::MethodType::parse(&m.descriptor)?),
                    code_sha256: m.code_sha256.clone(),
                    body_kind: "original_captured_Java_Code".into(),
                    body: m.body.clone(),
                    line_numbers: vec![],
                    diagnostic: m.diagnostic.clone(),
                })
            })
            .collect::<Result<_>>()?,
        diagnostic: None,
        type_layout_and_link_verified: false,
        assembly_emitted: false,
    };
    let mut methods = Vec::new();
    let mut assembly = String::new();
    for (ordinal, (&uid, method)) in definition.methods.iter().zip(&template.methods).enumerate() {
        // The ordinary selector performs these final-field checks during its
        // dependency pass. This offline adapter does not invoke that selector;
        // preserve the same source predicates before prepared emission.
        for instruction in &method
            .body
            .as_ref()
            .context("Missing captured Java body")?
            .instructions
        {
            if instruction.effective_opcode() == 0xb3 {
                let cp = instruction
                    .constant()
                    .context("Static store has no CP operand")?;
                if let Some(Binding::OwnStaticField { declared_slot, .. }) =
                    links.bindings.get(&cp).copied()
                {
                    let field = template
                        .fields
                        .get(*declared_slot as usize)
                        .context("Final-field store declaration slot missing")?;
                    ensure!(
                        field.access & 0x10 == 0 || method.name == "<clinit>",
                        "Final static fields may only be assigned by their declaring class initializer"
                    );
                }
            }
            if instruction.effective_opcode() == 0xb5 {
                let cp = instruction
                    .constant()
                    .context("Instance store has no CP operand")?;
                if let Some(Binding::InstanceField(row)) = links.bindings.get(&cp).copied() {
                    let field = links
                        .classes
                        .get(&row.holder)
                        .and_then(|class| class.field_info.get(row.declared_slot as usize))
                        .context("Final instance store declaration slot missing")?;
                    ensure!(
                        field.access & 0x10 == 0
                            || method.name == "<init>" && row.holder == definition.runtime_type_id,
                        "Final instance fields may only be assigned by their declaring constructor"
                    );
                }
                if let Some(Binding::OwnInstanceField { declared_slot, .. }) =
                    links.bindings.get(&cp).copied()
                {
                    let field = template
                        .fields
                        .get(*declared_slot as usize)
                        .context("Derived final instance field declaration missing")?;
                    ensure!(
                        field.access & 0x10 == 0 || method.name == "<init>",
                        "Final instance fields may only be assigned by their declaring constructor"
                    );
                }
            }
        }
        let prepared = numeric::prepare_symbolic_method(&class, ordinal, &unit, &links)
            .with_context(|| {
                format!(
                    "Verify generated method {ordinal}: {}{}",
                    method.name, method.descriptor
                )
            })?;
        let (raw, count) = numeric::emit_prepared_linked_function(
            &class,
            ordinal,
            uid as usize,
            &links,
            &prepared,
        )?;
        ensure!(
            count == prepared.instruction_count(),
            "Numeric emission instruction count differs"
        );
        // Identical to batch_compile::context32_initialization_calls. Keep the
        // original emitter/default ABI unchanged for all existing consumers.
        let body = raw.replace("call boom_class_ensure\n", "call boom_class_ensure32\n");
        let sha = files::digest_bytes(body.as_bytes()).sha256;
        assembly.push_str(&body);
        methods.push(MethodOutput {
            ordinal: ordinal as u32,
            method_uid: uid,
            name: method.name.clone(),
            descriptor: method.descriptor.clone(),
            access: method.access,
            original_code_sha256: method
                .code_sha256
                .clone()
                .context("Native/abstract captured methods require an independent provider")?,
            original_pcs: method
                .body
                .as_ref()
                .unwrap()
                .instructions
                .iter()
                .map(|i| i.pc)
                .collect(),
            instruction_count: count,
            reference_maps: prepared.reference_maps(),
            assembly: body,
            assembly_sha256: sha,
            clinit_uses_body_entry: method.name == "<clinit>",
        });
    }
    let mut inputs = vec![
        template.input.class_file.clone(),
        template.input.capture.clone(),
        template.input.provenance.clone(),
        template.parent.source_seal.clone(),
        template.provenance.lookup_host.clone(),
        template.provenance.generator.clone(),
        plan.domain_contract.clone(),
    ];
    inputs.extend(plan.original_types.iter().map(|t| t.class_file.clone()));
    inputs.extend(plan.retained_arrays.iter().map(|t| t.source_proof.clone()));
    inputs.extend(
        plan.retained_arrays
            .iter()
            .filter_map(|t| t.loader_resolution.clone()),
    );
    if let Some(name) = &template.definition_name {
        inputs.push(name.source_proof.clone());
    }
    for binding in &plan.bindings {
        match binding {
            Binding::InstanceField(f) => inputs.push(f.metadata.clone()),
            Binding::OwnInstanceField { metadata, .. } => inputs.push(metadata.clone()),
            Binding::StringLiteral { source_proof, .. }
            | Binding::OriginalStaticField { source_proof, .. }
            | Binding::NormalStatic { source_proof, .. }
            | Binding::NormalConstructor { source_proof, .. }
            | Binding::FinalReceiverVirtual { source_proof, .. }
            | Binding::NormalVirtual { source_proof, .. }
            | Binding::SignaturePolymorphic { source_proof, .. }
            | Binding::ExactSignaturePolymorphic { source_proof, .. }
            | Binding::StaticSignaturePolymorphic { source_proof, .. }
            | Binding::StaticSpecialSignaturePolymorphic { source_proof, .. }
            | Binding::StaticVirtualSignaturePolymorphic { source_proof, .. }
            | Binding::StaticInterfaceSignaturePolymorphic { source_proof, .. }
            | Binding::StaticKeySignaturePolymorphic { source_proof, .. } => {
                inputs.push(source_proof.clone())
            }
            _ => (),
        }
    }
    for input in &inputs {
        if input == &template.parent.source_seal {
            template.parent.verify_source_seal()?;
        } else {
            input.read_verified()?;
        }
    }
    let mut pending_provider_methods = BTreeSet::new();
    for binding in &plan.bindings {
        if let Binding::NormalVirtual { source_proof, .. } = binding {
            let proof: serde_json::Value = serde_json::from_slice(&source_proof.read_verified()?)?;
            if proof["all_concrete_target_entry_and_body_sources_provided"] != true {
                for target in proof["missing_target_methods"]
                    .as_array()
                    .context("Missing pending provider list")?
                {
                    pending_provider_methods.insert(u32::try_from(
                        target.as_u64().context("Invalid pending method")?,
                    )?);
                }
            }
        }
    }
    Ok(Emission {
        schema: 1,
        template_key: template.key.clone(),
        definition: definition.clone(),
        logical_class_id: definition.logical_class_id,
        runtime_type_id: definition.runtime_type_id,
        methods,
        assembly_sha256: files::digest_bytes(assembly.as_bytes()).sha256,
        assembly,
        inputs,
        bindings: plan.bindings.clone(),
        bytecode_type_verified: true,
        assembly_emitted: true,
        native_providers_linked: false,
        runtime_admission_complete: false,
        pending_provider_methods: pending_provider_methods.into_iter().collect(),
        remaining: vec![
            "actual ASM/COFF and native provider imports/definitions".into(),
            "per-definition expanded Class/TYPE/LOUT/static/initializer/FieldMap metadata".into(),
            "ordinary member/Trace/GC/canonical-Class and publication transaction".into(),
            "definition-time access/annotation/domain authorization and actual Java execution"
                .into(),
        ],
    })
}

#[cfg(test)]
#[path = "derived_emit_tests.rs"]
mod tests;
