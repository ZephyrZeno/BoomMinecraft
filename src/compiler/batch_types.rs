//! Nominal operand types and binding contracts for persistent IR code generation.
use super::{
    batch_catalog::{Catalog, Layout},
    classfile::{ClassFile, Method},
    hierarchy::{self, Member, Metadata},
    numeric::{self, ArrayKind, Signature, StaticLinker, SymbolicReference, Type},
    symbolic::{Constant, JavaType, MethodType},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};

pub(super) fn descriptor(ty: &JavaType) -> String {
    match ty {
        JavaType::Boolean => "Z".into(),
        JavaType::Byte => "B".into(),
        JavaType::Char => "C".into(),
        JavaType::Short => "S".into(),
        JavaType::Int => "I".into(),
        JavaType::Long => "J".into(),
        JavaType::Float => "F".into(),
        JavaType::Double => "D".into(),
        JavaType::Void => "V".into(),
        JavaType::Object(name) => format!("L{name};"),
        JavaType::Array {
            dimensions,
            element,
        } => format!(
            "{}{}",
            "[".repeat(usize::from(*dimensions)),
            descriptor(element)
        ),
    }
}
fn primitive_array(ty: &JavaType) -> Option<ArrayKind> {
    Some(match ty {
        JavaType::Boolean => ArrayKind::Boolean,
        JavaType::Byte => ArrayKind::Byte,
        JavaType::Char => ArrayKind::Char,
        JavaType::Short => ArrayKind::Short,
        JavaType::Int => ArrayKind::Int,
        JavaType::Long => ArrayKind::Long,
        JavaType::Float => ArrayKind::Float,
        JavaType::Double => ArrayKind::Double,
        _ => return None,
    })
}
fn type_key(ty: Type) -> (u8, usize) {
    match ty {
        Type::LinkedObject(id) => (0, id),
        Type::MetadataReference(id) => (1, id),
        Type::Array(kind) => (2, kind as usize),
        Type::ReferenceJoin(id) => (3, id),
        Type::Null => (4, 0),
        Type::DeferredReference(id) => (5, id),
        _ => (255, 0),
    }
}
#[derive(Debug, Serialize)]
pub struct Array {
    pub id: usize,
    pub defining_loader: String,
    pub descriptor: String,
    pub stack_type: Type,
    pub component: Type,
}
pub struct Universe {
    pub arrays: Vec<Array>,
    pub field_ids: Vec<usize>,
    array_index: BTreeMap<(String, String), usize>,
    pub(super) first_array: usize,
}
impl Universe {
    pub fn new(catalog: &Catalog) -> Result<Self> {
        Self::build(catalog, catalog.nodes.len(), 0)
    }

    pub(super) fn with_form_slots(catalog: &Catalog, base: usize) -> Result<Self> {
        Self::build(catalog, base, super::client_hidden::LIMIT)
    }

    pub(super) fn primitive_start(&self) -> usize {
        self.first_array + self.arrays.len()
    }

    fn build(catalog: &Catalog, base: usize, slots: usize) -> Result<Self> {
        let forms = catalog.nodes.get(base..).context("Invalid form base")?;
        ensure!(forms.len() <= slots, "Hidden class type budget exceeded");
        let mut descriptors = BTreeSet::new();
        for ty in [
            JavaType::Boolean,
            JavaType::Byte,
            JavaType::Char,
            JavaType::Short,
            JavaType::Int,
            JavaType::Long,
            JavaType::Float,
            JavaType::Double,
        ] {
            descriptors.insert(("bootstrap".into(), format!("[{}", descriptor(&ty))));
        }
        for node in &catalog.nodes {
            if node.access & 0x8000 == 0 {
                descriptors.insert((node.key.loader.clone(), format!("[L{};", node.key.name)));
            }
        }
        fn collect(
            catalog: &Catalog,
            loader: &str,
            ty: &JavaType,
            out: &mut BTreeSet<(String, String)>,
        ) {
            if let JavaType::Array {
                dimensions,
                element,
            } = ty
            {
                let defining = if let JavaType::Object(name) = element.as_ref() {
                    let Some(id) = catalog.find(loader, name) else {
                        return;
                    };
                    catalog.nodes[id].key.loader.as_str()
                } else {
                    "bootstrap"
                };
                for n in 1..=usize::from(*dimensions).saturating_add(1).min(255) {
                    out.insert((
                        defining.into(),
                        format!("{}{}", "[".repeat(n), descriptor(element)),
                    ));
                }
            }
        }
        for (loader, text) in &catalog.type_mentions {
            if text.starts_with('(') {
                if let Ok(method) = MethodType::parse(text) {
                    for ty in method
                        .parameters
                        .iter()
                        .chain(std::iter::once(&method.result))
                    {
                        collect(catalog, loader, ty, &mut descriptors);
                    }
                }
            } else if let Ok(ty) = JavaType::field(text) {
                collect(catalog, loader, &ty, &mut descriptors);
            }
        }
        // The client reserves two IDs per possible hidden definition.
        // Classes grow from the low end, their one-dimensional arrays from
        // the high end. Keep ordinary arrays in their own sorted suffix so
        // appending a form does not renumber all previously compiled types.
        // No placeholder enters the catalog, array index or runtime map.
        let first_array = base + 2 * slots - forms.len();
        let mut hidden_arrays = Vec::with_capacity(forms.len());
        for (i, node) in forms.iter().enumerate() {
            let key = (node.key.loader.clone(), format!("[L{};", node.key.name));
            let site = (i + 1).try_into()?;
            let valid = match node.origin.source_id.as_str() {
                super::client_hidden::SOURCE => {
                    node.key.loader == "bootstrap"
                        && node.key.name == super::client_hidden::alias(site)
                }
                source if super::client_injected::application_source(source) => {
                    super::client_injected::host_id(catalog, node)?;
                    node.origin
                        .generated
                        .as_ref()
                        .is_some_and(|g| g.site == site)
                }
                super::client_species::SOURCE => {
                    super::client_species::parent(catalog, &node.origin)?;
                    node.origin
                        .generated
                        .as_ref()
                        .is_some_and(|g| g.site == site)
                }
                super::client_proxy::SOURCE => {
                    super::client_proxy::module(catalog, &node.origin)?;
                    node.origin
                        .generated
                        .as_ref()
                        .is_some_and(|g| g.site == site)
                }
                _ => false,
            };
            ensure!(
                node.id == base + i && valid && descriptors.remove(&key),
                "Invalid hidden array owner"
            );
            hidden_arrays.push(key);
        }
        let array_index = hidden_arrays
            .iter()
            .rev()
            .chain(&descriptors)
            .enumerate()
            .map(|(i, key)| (key.clone(), first_array + i))
            .collect::<BTreeMap<_, _>>();
        let mut universe = Self {
            arrays: vec![],
            field_ids: vec![],
            array_index,
            first_array,
        };
        for (index, (loader, text)) in hidden_arrays
            .into_iter()
            .rev()
            .chain(descriptors)
            .enumerate()
        {
            let JavaType::Array {
                dimensions,
                element,
            } = JavaType::field(&text)?
            else {
                unreachable!()
            };
            let component = if dimensions == 1 {
                universe.ty_unchecked(catalog, &loader, &element)?
            } else {
                universe.ty_unchecked(
                    catalog,
                    &loader,
                    &JavaType::Array {
                        dimensions: dimensions - 1,
                        element: element.clone(),
                    },
                )?
            };
            let stack_type = if dimensions == 1 {
                primitive_array(&element)
                    .map(Type::Array)
                    .unwrap_or(Type::MetadataReference(first_array + index))
            } else {
                Type::MetadataReference(first_array + index)
            };
            universe.arrays.push(Array {
                id: first_array + index,
                defining_loader: loader,
                descriptor: text,
                stack_type,
                component,
            });
        }
        let mut cursor = 0;
        for node in &catalog.nodes {
            universe.field_ids.push(cursor);
            cursor += node.fields.len();
        }
        Ok(universe)
    }
    fn canonical_array_key(
        &self,
        catalog: &Catalog,
        loader: &str,
        ty: &JavaType,
    ) -> Result<(String, String)> {
        let JavaType::Array { element, .. } = ty else {
            bail!("Expected array type")
        };
        let loader = if let JavaType::Object(name) = element.as_ref() {
            catalog.nodes[catalog
                .find(loader, name)
                .with_context(|| format!("Definition required: {name}"))?]
            .key
            .loader
            .as_str()
        } else {
            "bootstrap"
        };
        Ok((loader.into(), descriptor(ty)))
    }
    fn ty_unchecked(&self, catalog: &Catalog, loader: &str, ty: &JavaType) -> Result<Type> {
        Ok(match ty {
            JavaType::Boolean
            | JavaType::Byte
            | JavaType::Char
            | JavaType::Short
            | JavaType::Int => Type::I32,
            JavaType::Long => Type::I64,
            JavaType::Float => Type::F32,
            JavaType::Double => Type::F64,
            JavaType::Void => Type::Void,
            JavaType::Object(name) => Type::LinkedObject(
                catalog
                    .find(loader, name)
                    .with_context(|| format!("Definition required: {name}"))?,
            ),
            JavaType::Array {
                dimensions,
                element,
            } => {
                if *dimensions == 1
                    && let Some(kind) = primitive_array(element)
                {
                    return Ok(Type::Array(kind));
                }
                Type::MetadataReference(
                    *self
                        .array_index
                        .get(&self.canonical_array_key(catalog, loader, ty)?)
                        .context("Array metadata definition required")?,
                )
            }
        })
    }
    pub fn ty(&self, catalog: &Catalog, loader: &str, ty: &JavaType) -> Result<Type> {
        match ty {
            JavaType::Object(name) => {
                catalog.lookup(loader, name)?;
            }
            JavaType::Array { element, .. } => {
                if let JavaType::Object(name) = element.as_ref() {
                    catalog.lookup(loader, name)?;
                }
            }
            _ => {}
        }
        self.ty_unchecked(catalog, loader, ty)
    }
    pub fn method(&self, catalog: &Catalog, loader: &str, text: &str) -> Result<Signature> {
        let method = MethodType::parse(text)?;
        Ok(Signature {
            arguments: method
                .parameters
                .iter()
                .map(|ty| self.ty(catalog, loader, ty))
                .collect::<Result<_>>()?,
            result: self.ty(catalog, loader, &method.result)?,
        })
    }
    pub fn array(&self, id: usize) -> Result<&Array> {
        self.arrays
            .get(
                id.checked_sub(self.first_array)
                    .context("Class ID is not an array ID")?,
            )
            .context("Invalid array identity")
    }
    pub fn array_id(&self, catalog: &Catalog, loader: &str, ty: &JavaType) -> Result<usize> {
        self.array_index
            .get(&self.canonical_array_key(catalog, loader, ty)?)
            .copied()
            .context("Array metadata definition required")
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualCall {
    pub symbolic_owner: usize,
    pub receiver_constraint: usize,
    pub resolved_owner: usize,
    pub resolved_index: usize,
    pub interface: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Binding {
    pub label: String,
    pub kind: String,
    pub caller_class: usize,
    pub caller_method: usize,
    pub constant: u16,
    pub opcode: u8,
    pub resolved_method: Option<usize>,
    pub descriptor: String,
    pub implemented: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch: Option<VirtualCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub array_type: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub literal_type: Option<usize>,
    /// Present nominal classes leading to a missing superclass or interface.
    /// The last class defines the loader for the failed request.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolution_path: Vec<usize>,
    /// For a member reference, descriptor is the member signature, not its class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_owner: Option<String>,
}
pub struct Environment<'a> {
    pub catalog: &'a Catalog,
    pub universe: &'a Universe,
    pub layouts: &'a [Layout],
    pub caller: usize,
    pub method_index: usize,
    pub bindings: RefCell<Vec<Binding>>,
    pub deferred_types: RefCell<Vec<DeferredType>>,
    replay_hierarchy: bool,
    pub(super) client_stack_budget: bool,
    lambda_target: Option<(usize, &'a super::classfile::MethodHandle)>,
    joins: RefCell<Vec<Vec<Type>>>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeferredType {
    pub initiating_loader: String,
    pub descriptor: String,
}
impl<'a> Environment<'a> {
    pub fn new(
        catalog: &'a Catalog,
        universe: &'a Universe,
        layouts: &'a [Layout],
        caller: usize,
        method_index: usize,
    ) -> Self {
        Self {
            catalog,
            universe,
            layouts,
            caller,
            method_index,
            bindings: RefCell::new(vec![]),
            deferred_types: RefCell::new(vec![]),
            replay_hierarchy: false,
            client_stack_budget: false,
            lambda_target: None,
            joins: RefCell::new(vec![]),
        }
    }
    /// Only original replay consumers verify the defining-loader path before
    /// they project the exception import. Keep other pipelines strict.
    pub(super) fn with_hierarchy_replay(mut self) -> Self {
        self.replay_hierarchy = true;
        self
    }
    pub(super) fn with_lambda_target(
        mut self,
        host: usize,
        target: &'a super::classfile::MethodHandle,
    ) -> Self {
        self.lambda_target = Some((host, target));
        self
    }
    pub(super) fn lambda_assignable(&self, from: &str, to: &str) -> Result<bool> {
        let ty = |d: &str| {
            self.universe
                .ty(self.catalog, self.loader(), &JavaType::field(d)?)
        };
        self.assign(ty(from)?, ty(to)?)
    }
    fn loader(&self) -> &str {
        &self.catalog.nodes[self.caller].key.loader
    }
    fn ty(&self, text: &str) -> Result<Type> {
        self.verification_type(&JavaType::field(text)?)
    }
    fn verification_type(&self, ty: &JavaType) -> Result<Type> {
        let leaf = match ty {
            JavaType::Object(name) => Some(name.as_str()),
            JavaType::Array { element, .. } => match element.as_ref() {
                JavaType::Object(name) => Some(name.as_str()),
                _ => None,
            },
            _ => None,
        };
        if leaf.is_some_and(|name| self.catalog.find(self.loader(), name).is_none())
            || matches!(ty, JavaType::Object(name) if self.unlinked_parent(name).is_some())
        {
            return Ok(self.deferred_reference(ty));
        }
        self.universe.ty(self.catalog, self.loader(), ty)
    }
    fn deferred_reference(&self, ty: &JavaType) -> Type {
        let key = DeferredType {
            initiating_loader: self.loader().into(),
            descriptor: descriptor(ty),
        };
        let mut types = self.deferred_types.borrow_mut();
        let index = if let Some(index) = types.iter().position(|value| value == &key) {
            index
        } else {
            let index = types.len();
            types.push(key);
            index
        };
        Type::DeferredReference(index)
    }
    fn signature_of(&self, text: &str) -> Result<Signature> {
        let method = MethodType::parse(text)?;
        Ok(Signature {
            arguments: method
                .parameters
                .iter()
                .map(|ty| self.verification_type(ty))
                .collect::<Result<_>>()?,
            result: self.verification_type(&method.result)?,
        })
    }
    fn unlinked_parent(&self, owner: &str) -> Option<&super::batch_catalog::MissingSupertype> {
        if !self.replay_hierarchy {
            return None;
        }
        let id = self.catalog.find(self.loader(), owner)?;
        self.catalog.missing_supertype(id)
    }
    fn unresolved_owner(&self, owner: &str) -> bool {
        self.catalog.find(self.loader(), owner).is_none() || self.unlinked_parent(owner).is_some()
    }
    fn missing_owner(
        &self,
        owner: &str,
        descriptor: &str,
        cp: u16,
        opcode: u8,
        mut operands: Vec<Type>,
        receiver: bool,
        constructor: bool,
    ) -> Result<SymbolicReference> {
        ensure!(
            self.unresolved_owner(owner),
            "Member resolution requires a missing owner or original supertype"
        );
        if receiver {
            operands.insert(0, self.ty(&format!("L{owner};"))?);
        }
        let label = self.binding(
            cp,
            opcode,
            "missing_class_resolution",
            descriptor,
            None,
            format!("boom_batch_missing_class_{}_{}_{}", self.caller, cp, opcode),
        );
        let mut bindings = self.bindings.borrow_mut();
        let binding = bindings.last_mut().unwrap();
        if let Some(missing) = self.unlinked_parent(owner) {
            binding.protocol = Some(missing.name.clone());
            binding.resolution_path = missing.path.clone();
            binding.resolution_owner = Some(owner.into());
        } else {
            binding.protocol = Some(owner.into());
        }
        Ok(SymbolicReference::ResolutionFailure(
            label,
            operands,
            constructor,
        ))
    }
    fn binding(
        &self,
        cp: u16,
        opcode: u8,
        kind: &str,
        descriptor: &str,
        resolved_method: Option<usize>,
        label: String,
    ) -> String {
        self.bindings.borrow_mut().push(Binding {
            label: label.clone(),
            kind: kind.into(),
            caller_class: self.caller,
            caller_method: self.catalog.nodes[self.caller].method_ids[self.method_index],
            constant: cp,
            opcode,
            resolved_method,
            descriptor: descriptor.into(),
            implemented: false,
            dispatch: None,
            protocol: None,
            array_type: None,
            literal_type: None,
            resolution_path: Vec::new(),
            resolution_owner: None,
        });
        label
    }
    fn component(&self, ty: Type) -> Result<Option<Type>> {
        match ty {
            Type::MetadataReference(id) => Ok(Some(self.universe.array(id)?.component)),
            Type::Array(kind) => Ok(Some(match kind {
                ArrayKind::Long => Type::I64,
                ArrayKind::Float => Type::F32,
                ArrayKind::Double => Type::F64,
                _ => Type::I32,
            })),
            Type::ReferenceJoin(id) => {
                let values = self
                    .joins
                    .borrow()
                    .get(id)
                    .context("Invalid reference join")?
                    .clone();
                let mut result = None;
                for value in values {
                    let Some(component) = self.component(value)? else {
                        return Ok(None);
                    };
                    result = Some(if let Some(previous) = result {
                        self.join(previous, component)?
                            .context("Array components have no common type")?
                    } else {
                        component
                    });
                }
                Ok(result)
            }
            Type::DeferredReference(id) => {
                let text = self
                    .deferred_types
                    .borrow()
                    .get(id)
                    .context("Invalid deferred verifier type")?
                    .descriptor
                    .clone();
                if let JavaType::Array {
                    dimensions,
                    element,
                } = JavaType::field(&text)?
                {
                    let component = if dimensions == 1 {
                        *element
                    } else {
                        JavaType::Array {
                            dimensions: dimensions - 1,
                            element,
                        }
                    };
                    Ok(Some(self.verification_type(&component)?))
                } else {
                    Ok(None)
                }
            }
            _ => Ok(None),
        }
    }
    fn assign(&self, from: Type, to: Type) -> Result<bool> {
        self.assignment(from, to, false)
    }
    fn verification_assign(&self, from: Type, to: Type) -> Result<bool> {
        self.assignment(from, to, true)
    }
    fn assignment(&self, from: Type, to: Type, interface_verification: bool) -> Result<bool> {
        if from == to {
            return Ok(true);
        }
        if from == Type::Null && to.is_reference() {
            return Ok(true);
        }
        if to == Type::AnyRef {
            return Ok(from.is_reference());
        }
        if let Type::ReferenceJoin(id) = from {
            let values = self
                .joins
                .borrow()
                .get(id)
                .context("Invalid reference join")?
                .clone();
            for value in values {
                if !self.assignment(value, to, interface_verification)? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        if let Type::ReferenceJoin(id) = to {
            let values = self
                .joins
                .borrow()
                .get(id)
                .context("Invalid reference join")?
                .clone();
            for value in values {
                if self.assignment(from, value, interface_verification)? {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        match (from, to) {
            (Type::DeferredReference(_), Type::LinkedObject(id)) => {
                self.catalog.class_view(id)?;
                let key = self.catalog.key(id)?;
                Ok(
                    (key.loader == "bootstrap" && key.name == "java/lang/Object")
                        || (interface_verification && self.catalog.nodes[id].access & 0x200 != 0),
                )
            }
            (Type::LinkedObject(a), Type::LinkedObject(b)) => {
                self.catalog.class_view(a)?;
                self.catalog.class_view(b)?;
                // Operand verification uses JVMS 4.10.1.2, which treats an
                // interface destination like Object (also recursively in arrays).
                // Runtime casts/dispatch must still use the nominal hierarchy.
                Ok(
                    (interface_verification && self.catalog.nodes[b].access & 0x200 != 0)
                        || Metadata::assignable(self.catalog, a, b),
                )
            }
            (Type::Array(_) | Type::MetadataReference(_), Type::LinkedObject(id)) => {
                let key = self.catalog.key(id)?;
                Ok(key.loader == "bootstrap"
                    && matches!(
                        key.name.as_str(),
                        "java/lang/Object" | "java/lang/Cloneable" | "java/io/Serializable"
                    ))
            }
            (Type::MetadataReference(_), Type::MetadataReference(_)) => {
                let a = self.component(from)?.unwrap();
                let b = self.component(to)?.unwrap();
                Ok(a.is_reference()
                    && b.is_reference()
                    && self.assignment(a, b, interface_verification)?)
            }
            _ => Ok(false),
        }
    }
    fn join(&self, left: Type, right: Type) -> Result<Option<Type>> {
        if left == right {
            return Ok(Some(left));
        }
        let left_to_right = self.assign(left, right)?;
        let right_to_left = self.assign(right, left)?;
        if left_to_right || right_to_left {
            // Equivalent unions must not oscillate between identities in loops.
            return Ok(Some(if left_to_right && right_to_left {
                if type_key(left) <= type_key(right) {
                    left
                } else {
                    right
                }
            } else if left_to_right {
                right
            } else {
                left
            }));
        }
        if !left.is_reference() || !right.is_reference() {
            return Ok(None);
        }
        let mut values = vec![];
        for ty in [left, right] {
            if let Type::ReferenceJoin(id) = ty {
                values.extend(
                    self.joins
                        .borrow()
                        .get(id)
                        .context("Invalid reference join")?
                        .iter()
                        .copied(),
                )
            } else {
                values.push(ty)
            }
        }
        values.sort_by_key(|ty| type_key(*ty));
        values.dedup();
        ensure!(values.len() <= 4096, "Reference join exceeds budget");
        let mut normalized = vec![];
        for &value in &values {
            let mut covered = false;
            for &other in &values {
                if value != other && self.assign(value, other)? {
                    covered = true;
                    break;
                }
            }
            if !covered {
                normalized.push(value);
            }
        }
        let values = normalized;
        let mut joins = self.joins.borrow_mut();
        let id = if let Some(id) = joins.iter().position(|v| *v == values) {
            id
        } else {
            let id = joins.len();
            joins.push(values);
            id
        };
        Ok(Some(Type::ReferenceJoin(id)))
    }
    fn field(
        &self,
        owner: &str,
        name: &str,
        descriptor: &str,
        opcode: u8,
    ) -> Result<SymbolicReference> {
        let symbolic_owner = self.catalog.lookup(self.loader(), owner)?;
        let member = hierarchy::resolve_field(self.catalog, symbolic_owner, name, descriptor)?;
        let protected = self
            .catalog
            .accessible(self.caller, symbolic_owner, &member)?;
        let is_static = opcode <= 0xb3;
        ensure!(
            (member.access & 8 != 0) == is_static,
            "Field static/instance kind mismatch"
        );
        if matches!(opcode, 0xb3 | 0xb5) && member.access & 0x10 != 0 {
            let method = &self.catalog.nodes[self.caller].methods[self.method_index];
            ensure!(
                member.owner == self.caller
                    && method.name == if is_static { "<clinit>" } else { "<init>" },
                "Final field store requires its declaring initializer"
            );
        }
        let ty = self.ty(descriptor)?;
        let narrow = match descriptor {
            "Z" => b'Z',
            "B" => b'B',
            "C" => b'C',
            "S" => b'S',
            _ => 0,
        };
        if is_static {
            Ok(SymbolicReference::StaticField(numeric::LinkedField {
                owner: member.owner,
                index: member.index,
                ty,
                access: member.access,
                narrow,
            }))
        } else {
            let layout = self.layouts[member.owner]
                .candidate
                .as_ref()
                .context("Physical field layout requires resolution")?;
            let slot = layout
                .fields
                .iter()
                .find(|f| f.member.owner == member.owner && f.member.index == member.index)
                .context("Missing declared physical field")?;
            Ok(SymbolicReference::InstanceField(
                numeric::LinkedInstanceField {
                    owner: member.owner,
                    index: member.index,
                    offset: slot.offset,
                    ty,
                    access: member.access,
                    narrow,
                    receiver: Type::LinkedObject(protected.unwrap_or(symbolic_owner)),
                    mapping: Some(self.universe.field_ids[member.owner] + member.index),
                    storage_bytes: slot.storage_bytes,
                },
            ))
        }
    }
    fn call(
        &self,
        owner: &str,
        name: &str,
        descriptor: &str,
        interface: bool,
        cp: u16,
        opcode: u8,
    ) -> Result<SymbolicReference> {
        let is_static = opcode == 0xb8;
        let array_owner = owner.starts_with('[');
        let symbolic_owner = if array_owner {
            self.catalog.root_object()?
        } else {
            self.catalog.lookup(self.loader(), owner)?
        };
        let mut signature = self.signature_of(descriptor)?;
        if array_owner && name == "clone" {
            ensure!(
                opcode == 0xb6 && descriptor == "()Ljava/lang/Object;",
                "Invalid array clone invocation"
            );
            signature.arguments.insert(0, self.ty(owner)?);
            let label = self.binding(
                cp,
                opcode,
                "array_clone",
                descriptor,
                None,
                format!("boom_batch_call_{}_{}_{}", self.caller, cp, opcode),
            );
            self.bindings.borrow_mut().last_mut().unwrap().array_type = Some(
                self.universe
                    .array_id(self.catalog, self.loader(), &JavaType::field(owner)?)?,
            );
            return Ok(SymbolicReference::ExternalCall(label, signature, true));
        }
        let polymorphic = self.catalog.nodes[symbolic_owner].key.loader == "bootstrap"
            && matches!(
                owner,
                "java/lang/invoke/MethodHandle" | "java/lang/invoke/VarHandle"
            );
        let member = if polymorphic {
            let found = self.catalog.nodes[symbolic_owner]
                .methods
                .iter()
                .enumerate()
                .find(|(_, m)| m.name == name && m.access & 0x180 == 0x180);
            if let Some((index, m)) = found {
                Member {
                    owner: symbolic_owner,
                    index,
                    name: name.into(),
                    descriptor: m.descriptor.clone(),
                    access: m.access,
                }
            } else {
                hierarchy::resolve_method(
                    self.catalog,
                    symbolic_owner,
                    name,
                    descriptor,
                    interface,
                )?
            }
        } else {
            hierarchy::resolve_method(self.catalog, symbolic_owner, name, descriptor, interface)?
        };
        // The Lookup belongs to the original invokedynamic caller. Limit
        // its access context to the exact implementation handle inside the
        // generated SAM. Boxing, casts and the factory keep ordinary access.
        let lookup_caller = match self.lambda_target {
            Some((host, handle))
                if super::client_lambdas::matches_handle(
                    handle, owner, name, descriptor, interface, opcode,
                ) =>
            {
                host
            }
            _ => self.caller,
        };
        let protected = self
            .catalog
            .accessible(lookup_caller, symbolic_owner, &member)?;
        ensure!(
            (member.access & 8 != 0) == is_static,
            "Method static/instance kind mismatch"
        );
        ensure!(
            !interface || !is_static || member.owner == symbolic_owner,
            "Interface static methods are not inherited"
        );
        if !is_static {
            signature.arguments.insert(
                0,
                if array_owner {
                    self.ty(owner)?
                } else {
                    Type::LinkedObject(if name == "<init>" {
                        member.owner
                    } else {
                        protected.unwrap_or(symbolic_owner)
                    })
                },
            );
        }
        let target = self.catalog.declared_method_id(&member)?;
        if polymorphic && member.access & 0x180 == 0x180 {
            let label = self.binding(
                cp,
                opcode,
                "signature_polymorphic_native",
                descriptor,
                Some(target),
                format!("boom_batch_call_{}_{}_{}", self.caller, cp, opcode),
            );
            return Ok(SymbolicReference::ExternalCall(
                label, signature, !is_static,
            ));
        }
        if name == "<init>" {
            ensure!(
                opcode == 0xb7 && member.owner == symbolic_owner,
                "Invalid constructor invocation"
            );
        }
        if opcode == 0xb7 && name != "<init>" {
            ensure!(
                !interface
                    || symbolic_owner == lookup_caller
                    || self.catalog.nodes[lookup_caller]
                        .interfaces
                        .contains(&symbolic_owner),
                "invokespecial requires a direct superinterface"
            );
            let mut lookup = symbolic_owner;
            if self.catalog.nodes[lookup_caller].access & 0x20 != 0
                && Metadata::assignable(self.catalog, lookup_caller, symbolic_owner)
                && lookup_caller != symbolic_owner
                && self.catalog.nodes[symbolic_owner].access & 0x200 == 0
            {
                lookup = self.catalog.nodes[lookup_caller]
                    .superclass
                    .context("Missing invokespecial superclass")?;
            }
            let selected = hierarchy::select_special(self.catalog, lookup, name, descriptor)?;
            if let hierarchy::Selection::Method { member: selected } = selected {
                let target = self.catalog.declared_method_id(&selected)?;
                if selected.access & 0x100 != 0 {
                    self.binding(
                        cp,
                        opcode,
                        "native_declaration",
                        descriptor,
                        Some(target),
                        format!("boom_m{target}"),
                    );
                }
                return Ok(SymbolicReference::DirectCall {
                    method: target,
                    signature,
                    is_static: false,
                    constructor: false,
                    protected_receiver: protected,
                });
            }
            let label = self.binding(
                cp,
                opcode,
                "special_selection_error",
                descriptor,
                Some(target),
                format!("boom_batch_call_{}_{}_{}", self.caller, cp, opcode),
            );
            return Ok(SymbolicReference::ExternalCall(label, signature, true));
        }
        let virtual_dispatch = !is_static
            && name != "<init>"
            && member.access & (2 | 0x10) == 0
            && self.catalog.nodes[symbolic_owner].access & 0x10 == 0;
        if virtual_dispatch {
            let label = self.binding(
                cp,
                opcode,
                "virtual_dispatch",
                descriptor,
                Some(target),
                format!("boom_batch_call_{}_{}_{}", self.caller, cp, opcode),
            );
            self.bindings.borrow_mut().last_mut().unwrap().dispatch = Some(VirtualCall {
                symbolic_owner,
                receiver_constraint: if array_owner {
                    self.universe
                        .array_id(self.catalog, self.loader(), &JavaType::field(owner)?)?
                } else {
                    protected.unwrap_or(symbolic_owner)
                },
                resolved_owner: member.owner,
                resolved_index: member.index,
                interface,
            });
            return Ok(SymbolicReference::ExternalCall(label, signature, true));
        }
        if member.access & 0x100 != 0 {
            self.binding(
                cp,
                opcode,
                "native_declaration",
                descriptor,
                Some(target),
                format!("boom_m{target}"),
            );
        }
        Ok(SymbolicReference::DirectCall {
            method: target,
            signature,
            is_static,
            constructor: name == "<init>",
            protected_receiver: protected,
        })
    }
}
impl StaticLinker for Environment<'_> {
    fn deferred_class(&self, name: &str, cp: u16, opcode: u8) -> Result<Option<(String, Type)>> {
        let ty = if name.starts_with('[') {
            JavaType::field(name)?
        } else {
            JavaType::Object(name.into())
        };
        let leaf = match &ty {
            JavaType::Object(name) => Some(name.as_str()),
            JavaType::Array { element, .. } => match element.as_ref() {
                JavaType::Object(name) => Some(name.as_str()),
                _ => None,
            },
            _ => None,
        };
        let Some(owner) = leaf else {
            return Ok(None);
        };
        let dependency = match self.catalog.find(self.loader(), owner) {
            None => None,
            Some(id)
                if self.replay_hierarchy
                    && owner == name
                    && matches!(opcode, 0x12 | 0x13 | 0xbb | 0xbd | 0xc0 | 0xc1) =>
            {
                let Some(missing) = self.catalog.missing_supertype(id) else {
                    return Ok(None);
                };
                Some(missing)
            }
            Some(_) => return Ok(None),
        };
        let label = self.binding(
            cp,
            opcode,
            "missing_class_resolution",
            name,
            None,
            format!("boom_batch_missing_class_{}_{}_{}", self.caller, cp, opcode),
        );
        let mut bindings = self.bindings.borrow_mut();
        let binding = bindings.last_mut().unwrap();
        if let Some(missing) = dependency {
            binding.protocol = Some(missing.name.clone());
            binding.resolution_path = missing.path.clone();
        } else {
            binding.protocol = Some(owner.into());
        }
        Ok(Some((label, self.deferred_reference(&ty))))
    }
    fn runtime_frames(&self) -> bool {
        true
    }
    fn runtime_stack_probe(&self) -> bool {
        true
    }
    fn client_stack_budget(&self) -> bool {
        self.client_stack_budget
    }
    fn symbolic_reference(
        &self,
        value: &Constant,
        cp: u16,
        opcode: u8,
    ) -> Result<SymbolicReference> {
        match value {
            Constant::Field {
                owner,
                name,
                descriptor,
            } => {
                if self.unresolved_owner(owner) {
                    ensure!(
                        matches!(opcode, 0xb2..=0xb5),
                        "Field CP entry requires a field opcode"
                    );
                    let operands = if matches!(opcode, 0xb3 | 0xb5) {
                        vec![self.ty(descriptor)?]
                    } else {
                        vec![]
                    };
                    self.missing_owner(
                        owner,
                        descriptor,
                        cp,
                        opcode,
                        operands,
                        opcode >= 0xb4,
                        false,
                    )
                } else {
                    self.field(owner, name, descriptor, opcode)
                }
            }
            Constant::Method {
                owner,
                name,
                descriptor,
                interface,
            } => {
                if !owner.starts_with('[') && self.unresolved_owner(owner) {
                    ensure!(
                        matches!(opcode, 0xb6..=0xb9)
                            && (opcode != 0xb9 || *interface)
                            && (opcode != 0xb6 || !*interface),
                        "Method CP kind must match the invocation opcode"
                    );
                    let signature = self.signature_of(descriptor)?;
                    ensure!(
                        opcode != 0xb7 || name == "<init>",
                        "Unresolved invokespecial requires a verified constructor allocation site"
                    );
                    ensure!(
                        name != "<init>"
                            || (opcode == 0xb7 && !*interface && signature.result == Type::Void),
                        "Constructor reference requires invokespecial and void result"
                    );
                    self.missing_owner(
                        owner,
                        descriptor,
                        cp,
                        opcode,
                        signature.arguments,
                        opcode != 0xb8,
                        name == "<init>",
                    )
                } else {
                    self.call(owner, name, descriptor, *interface, cp, opcode)
                }
            }
            Constant::InvokeDynamic(site) => {
                let signature = self.signature_of(&site.descriptor)?;
                let label = self.binding(
                    cp,
                    opcode,
                    "invokedynamic",
                    &site.descriptor,
                    None,
                    format!("boom_batch_call_{}_{}_{}", self.caller, cp, opcode),
                );
                self.bindings.borrow_mut().last_mut().unwrap().protocol = Some(format!(
                    "{}.{}{}",
                    site.bootstrap.owner, site.bootstrap.name, site.bootstrap.descriptor
                ));
                Ok(SymbolicReference::ExternalCall(label, signature, false))
            }
            Constant::Dynamic(site) => {
                let signature = Signature {
                    arguments: vec![],
                    result: self.ty(&site.descriptor)?,
                };
                let label = self.binding(
                    cp,
                    opcode,
                    "dynamic_constant",
                    &site.descriptor,
                    None,
                    format!("boom_batch_call_{}_{}_{}", self.caller, cp, opcode),
                );
                self.bindings.borrow_mut().last_mut().unwrap().protocol = Some(format!(
                    "{}.{}{}",
                    site.bootstrap.owner, site.bootstrap.name, site.bootstrap.descriptor
                ));
                Ok(SymbolicReference::ExternalCall(label, signature, false))
            }
            Constant::StringUtf16(_)
            | Constant::Class(_)
            | Constant::MethodType(_)
            | Constant::Handle(_) => {
                if let Constant::Class(name) = value
                    && let Some((label, _)) = self.deferred_class(name, cp, opcode)?
                {
                    ensure!(
                        matches!(opcode, 0x12 | 0x13),
                        "Class constant requires ldc/ldc_w"
                    );
                    return Ok(SymbolicReference::ResolutionFailure(label, vec![], false));
                }
                let descriptor = match value {
                    Constant::StringUtf16(_) => "Ljava/lang/String;",
                    Constant::Class(name) => {
                        if name.starts_with('[') {
                            let ty = JavaType::field(name)?;
                            self.universe.array_id(self.catalog, self.loader(), &ty)?;
                        } else {
                            self.catalog.lookup(self.loader(), name)?;
                        }
                        "Ljava/lang/Class;"
                    }
                    Constant::MethodType(_) => "Ljava/lang/invoke/MethodType;",
                    _ => "Ljava/lang/invoke/MethodHandle;",
                };
                let ty = self.ty(descriptor)?;
                let label = self.binding(
                    cp,
                    opcode,
                    if matches!(value, Constant::StringUtf16(_)) {
                        "string_literal_resolution"
                    } else {
                        "literal_resolution"
                    },
                    descriptor,
                    None,
                    format!("boom_batch_literal_load_{}_{}", self.caller, cp),
                );
                self.bindings.borrow_mut().last_mut().unwrap().protocol = Some(match value {
                    Constant::StringUtf16(_) => "java/lang/String".into(),
                    Constant::Class(_) => "java/lang/Class".into(),
                    Constant::MethodType(_) => "java/lang/invoke/MethodType".into(),
                    _ => "java/lang/invoke/MethodHandle".into(),
                });
                if let Constant::Class(name) = value {
                    self.bindings.borrow_mut().last_mut().unwrap().literal_type =
                        Some(if name.starts_with('[') {
                            self.universe.array_id(
                                self.catalog,
                                self.loader(),
                                &JavaType::field(name)?,
                            )?
                        } else {
                            self.catalog.lookup(self.loader(), name)?
                        });
                }
                Ok(SymbolicReference::ExternalCall(
                    label,
                    Signature {
                        arguments: vec![],
                        result: ty,
                    },
                    false,
                ))
            }
            _ => bail!("Unsupported symbolic reference constant"),
        }
    }
    fn context_bytes(&self) -> usize {
        32
    }
    fn normal_class_mirrors(&self) -> bool {
        true
    }
    fn initializer_source_abi(&self) -> u32 {
        2
    }
    fn resolve(&self, _: &ClassFile, _: u16) -> Result<(usize, Signature)> {
        bail!("Persistent IR environment requires symbolic reference binding")
    }
    fn class_id(&self, _: &ClassFile) -> Result<usize> {
        Ok(self.caller)
    }
    fn signature(&self, _: &ClassFile, method: &Method) -> Result<Signature> {
        let mut signature = self.signature_of(&method.descriptor)?;
        if method.access & 8 == 0 {
            signature
                .arguments
                .insert(0, Type::LinkedObject(self.caller));
        }
        Ok(signature)
    }
    fn object_class(&self, _: &ClassFile, name: &str) -> Result<usize> {
        self.catalog.lookup(self.loader(), name)
    }
    fn allocate_class(&self, class: &ClassFile, name: &str) -> Result<usize> {
        let id = self.object_class(class, name)?;
        ensure!(
            self.catalog.nodes[id].access & 0x600 == 0,
            "Allocation of abstract/interface type requires an instantiation-error binding"
        );
        Ok(id)
    }
    fn root_object_constructor(&self, _: &ClassFile) -> Result<bool> {
        Ok(self.caller == self.catalog.root_object()?)
    }
    fn constructor_parent(&self, child: usize, parent: usize) -> Result<bool> {
        Ok(self.catalog.nodes[child].superclass == Some(parent))
    }
    fn direct_object_parent(&self, id: usize) -> Result<bool> {
        Ok(self.catalog.nodes[id].superclass == Some(self.catalog.root_object()?))
    }
    fn root_object_allocation(&self, id: usize) -> Result<bool> {
        Ok(id == self.catalog.root_object()?)
    }
    fn assignable(&self, from: Type, to: Type) -> Result<bool> {
        self.verification_assign(from, to)
    }
    fn reference_join(&self, left: Type, right: Type) -> Result<Option<Type>> {
        self.join(left, right)
    }
    fn covariant_arrays(&self) -> bool {
        true
    }
    fn array_component(&self, ty: Type) -> Result<Option<Type>> {
        Ok(self.component(ty)?.filter(|ty| ty.is_reference()))
    }
    fn is_array(&self, ty: Type) -> Result<bool> {
        if let Type::ReferenceJoin(id) = ty {
            let values = self
                .joins
                .borrow()
                .get(id)
                .context("Invalid reference join")?
                .clone();
            for value in values {
                if !self.is_array(value)? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        Ok(matches!(ty, Type::Array(_) | Type::MetadataReference(_)))
    }
    fn primitive_array(&self, ty: Type, kind: ArrayKind) -> Result<bool> {
        if let Type::ReferenceJoin(id) = ty {
            let values = self
                .joins
                .borrow()
                .get(id)
                .context("Invalid reference join")?
                .clone();
            for value in values {
                if !self.primitive_array(value, kind)? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        Ok(
            matches!(ty,Type::Array(actual) if actual==kind || (actual==ArrayKind::Boolean&&kind==ArrayKind::Byte)),
        )
    }
    fn type_target(&self, _: &ClassFile, name: &str) -> Result<(usize, Type)> {
        if name.starts_with('[') {
            let ty = JavaType::field(name)?;
            Ok((
                self.universe.array_id(self.catalog, self.loader(), &ty)?,
                self.universe.ty(self.catalog, self.loader(), &ty)?,
            ))
        } else {
            let id = self.catalog.lookup(self.loader(), name)?;
            Ok((id, Type::LinkedObject(id)))
        }
    }
    fn typed_array(&self, _: &ClassFile, text: &str, dimensions: u8) -> Result<(usize, Type)> {
        let ty = JavaType::field(text)?;
        let JavaType::Array {
            dimensions: available,
            ..
        } = &ty
        else {
            bail!("Expected array descriptor")
        };
        ensure!(
            dimensions > 0 && dimensions <= *available,
            "Invalid array dimensions"
        );
        Ok((
            self.universe.array_id(self.catalog, self.loader(), &ty)?,
            self.universe.ty(self.catalog, self.loader(), &ty)?,
        ))
    }
    fn method_monitor(&self, _: &ClassFile, method: &Method) -> Result<Option<usize>> {
        Ok((method.access & 8 != 0).then_some(self.caller))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::batch_catalog::Header;

    fn header(id: usize, name: &str, access: u16) -> Header {
        serde_json::from_value(serde_json::json!({
            "schema": 1, "class_id": id, "name": name, "access": access,
            "superclass": if id == 0 { "" } else { "java/lang/Object" },
            "interfaces": [], "fields": [], "methods": [],
            "nest_host": null, "nest_members": null, "diagnostic": null,
            "origin": { "loader": "bootstrap", "binary_name": name.replace('/', "."),
                "source_id": "fixture", "jar_entry": format!("{name}.class"),
                "java_class_major": 65, "sha256": "a".repeat(64), "generated": null }
        }))
        .unwrap()
    }

    #[test]
    fn client_form_growth_preserves_existing_array_and_primitive_ids() -> Result<()> {
        use crate::compiler::client_hidden::{LIMIT, SOURCE, alias};
        let make = |n: usize| -> Result<Catalog> {
            let mut rows = vec![
                header(0, "java/lang/Object", 1),
                header(1, "java/lang/String", 0x11),
                header(2, "z/Leaf", 1),
            ];
            for i in 0..n {
                let mut row = header(3 + i, &alias((i + 1) as u16), 0x30);
                row.origin.source_id = SOURCE.into();
                rows.push(row);
            }
            let mut catalog = Catalog::new(rows)?;
            catalog
                .type_mentions
                .push(("bootstrap".into(), "[[Lz/Leaf;".into()));
            Ok(catalog)
        };
        let normal = Universe::new(&make(0)?)?;
        assert_eq!(normal.first_array, 3);
        let mut seen = BTreeMap::new();
        let mut primitive = None;
        for n in 0..=LIMIT {
            let c = make(n)?;
            let u = Universe::with_form_slots(&c, 3)?;
            assert_eq!(u.first_array - c.nodes.len(), 2 * (LIMIT - n));
            assert_eq!(
                u.primitive_start(),
                *primitive.get_or_insert(u.primitive_start())
            );
            for id in 0..u.first_array {
                assert!(u.array(id).is_err());
            }
            assert!(u.array(u.primitive_start()).is_err());
            for a in &u.arrays {
                let ty = JavaType::field(&a.descriptor)?;
                let id = u.array_id(&c, &a.defining_loader, &ty)?;
                assert_eq!(id, a.id);
                assert_eq!(u.array(id)?.descriptor, a.descriptor);
                let pair = (id, a.component);
                assert_eq!(pair, *seen.entry(a.descriptor.clone()).or_insert(pair));
            }
            for i in 0..n {
                let a = u.array(3 + 2 * LIMIT - 1 - i)?;
                assert_eq!(a.component, Type::LinkedObject(3 + i));
            }
            assert_eq!(u.arrays.len(), normal.arrays.len() + n);
        }
        assert!(Universe::with_form_slots(&make(LIMIT + 1)?, 3).is_err());
        assert!(Universe::with_form_slots(&make(0)?, 2).is_err());
        assert!(Universe::with_form_slots(&make(0)?, 4).is_err());
        Ok(())
    }

    #[test]
    fn verifier_interface_arrays_do_not_relax_runtime_subtyping() {
        let catalog = Catalog::new(vec![
            header(0, "java/lang/Object", 1),
            header(1, "java/lang/Cloneable", 0x601),
            header(2, "java/io/Serializable", 0x601),
            header(3, "p/Interface", 0x601),
            header(4, "p/Concrete", 0x11),
            header(5, "p/Unrelated", 1),
            header(6, "p/OtherInterface", 0x601),
        ])
        .unwrap();
        let universe = Universe::new(&catalog).unwrap();
        let layouts = catalog.layouts();
        let env = Environment::new(&catalog, &universe, &layouts, 4, 0);
        let array = |descriptor: &str| {
            universe
                .ty(&catalog, "bootstrap", &JavaType::field(descriptor).unwrap())
                .unwrap()
        };
        assert!(
            env.verification_assign(Type::LinkedObject(4), Type::LinkedObject(3))
                .unwrap()
        );
        assert!(
            env.verification_assign(array("[Lp/Concrete;"), array("[Lp/Interface;"))
                .unwrap()
        );
        assert!(
            env.verification_assign(array("[Ljava/lang/Object;"), array("[Lp/Interface;"))
                .unwrap()
        );
        assert!(!Metadata::assignable(&catalog, 4, 3));
        assert!(
            !env.assign(Type::LinkedObject(4), Type::LinkedObject(5))
                .unwrap()
        );
        assert!(
            !env.assign(array("[Lp/Concrete;"), array("[Lp/Unrelated;"))
                .unwrap()
        );
        assert!(!env.assign(array("[I"), array("[Lp/Interface;")).unwrap());
        assert!(!env.assign(array("[I"), Type::LinkedObject(3)).unwrap());
        assert!(env.assign(array("[I"), Type::LinkedObject(1)).unwrap());
        assert!(env.assign(array("[I"), Type::LinkedObject(2)).unwrap());
        let left = Type::LinkedObject(3);
        let right = Type::LinkedObject(6);
        let merged = env.join(left, right).unwrap();
        assert_eq!(merged, env.join(right, left).unwrap());
        for _ in 0..32 {
            assert_eq!(env.join(merged.unwrap(), left).unwrap(), merged);
            assert_eq!(env.join(merged.unwrap(), right).unwrap(), merged);
        }
    }
}
