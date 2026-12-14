//! Sparse references to one-dimensional array types already present in the original image.
//! Array Class identity and the verifier's operand type are distinct for primitive arrays.
use super::{ClassFile, LinkPlan, Template, Type, numeric::ArrayKind, symbolic::JavaType};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

struct Primitive {
    kind: ArrayKind,
    marker: u8,
    tag: u16,
    shift: u8,
}

fn primitive(element: &JavaType) -> Result<Primitive> {
    use ArrayKind as K;
    use JavaType as J;
    // Order and tags match the TYPE and RTYP rows in batch_metadata.
    let (kind, marker, tag, shift) = match element {
        J::Boolean => (K::Boolean, 0, 260, 0),
        J::Byte => (K::Byte, 1, 264, 0),
        J::Char => (K::Char, 2, 261, 1),
        J::Short => (K::Short, 3, 265, 1),
        J::Int => (K::Int, 4, 266, 2),
        J::Long => (K::Long, 5, 267, 3),
        J::Float => (K::Float, 6, 262, 2),
        J::Double => (K::Double, 7, 263, 3),
        _ => bail!("Invalid primitive array element"),
    };
    Ok(Primitive {
        kind,
        marker,
        tag,
        shift,
    })
}

pub(super) fn descriptor(element: &JavaType) -> Result<String> {
    Ok(match element {
        JavaType::Object(name) => format!("[L{name};"),
        _ => primitive(element)?.kind.descriptor().to_owned(),
    })
}

pub(super) fn validate(
    template: &Template,
    definition_id: u32,
    plan: &LinkPlan,
    classes: &BTreeMap<u32, ClassFile>,
) -> Result<BTreeMap<String, (usize, Type)>> {
    let mut result = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for row in &plan.retained_arrays {
        for id in [
            Some(row.runtime_type_id),
            (!row.descriptor.starts_with("[L")).then_some(row.component_type_id),
        ]
        .into_iter()
        .flatten()
        {
            ensure!(
                id != definition_id && !classes.contains_key(&id) && ids.insert(id),
                "Duplicate or colliding retained array or primitive identity"
            );
        }
        let JavaType::Array {
            dimensions: 1,
            element,
        } = JavaType::field(&row.descriptor)?
        else {
            bail!("Retained arrays require exactly one dimension")
        };
        let proof: Value = serde_json::from_slice(&row.source_proof.read_verified()?)?;
        let source = proof
            .pointer(&row.metadata_pointer)
            .context("Missing array metadata")?;
        let id = row.runtime_type_id;
        let component_id = row.component_type_id;
        ensure!(
            proof["verified"] == true
                && proof["source_epoch"] == template.parent.source_epoch
                && source["descriptor"] == row.descriptor
                && source["runtime_type_id"] == id
                && source["component_type_id"] == component_id
                && source["dimensions"] == 1
                && source["metadata_pointer"] == format!("boom_t{id}")
                && source.get("ordinary_LOUT") == Some(&Value::Null),
            "Retained array identity or metadata differs"
        );
        let (stack, loader, module, schema) = if let JavaType::Object(name) = element.as_ref() {
            let component = classes
                .get(&component_id)
                .context("Missing original component")?;
            let file = &plan
                .original_types
                .iter()
                .find(|t| t.runtime_type_id == component_id)
                .context("Original array component has no Class source")?
                .class_file;
            let original = &proof["original_component_Class"];
            let origin = &original["origin"];
            ensure!(
                component.name == *name
                    && original["name"] == *name
                    && original["id"] == component_id
                    && origin["sha256"] == file.digest.sha256
                    && source["kind"] == 2
                    && source["shift"] == 3
                    && source["reference_array"] == true,
                "Retained array reference component or layout differs"
            );
            let stack = Type::MetadataReference(id as usize);
            if origin["loader"] == "bootstrap" {
                ensure!(
                    proof["schema"] == "source_bound_retained_original_reference_array_v1"
                        && origin["source_id"] == "jdk:java.base",
                    "Unqualified bootstrap component"
                );
                (
                    stack,
                    "bootstrap",
                    "java.base",
                    "source_bound_bootstrap_reference_dependency_v1",
                )
            } else {
                ensure!(
                    proof["schema"] == "source_bound_retained_application_array_v1"
                        && template.provenance.loader == "application"
                        && origin["loader"] == "vanilla-application"
                        && origin["source_id"]
                            .as_str()
                            .is_some_and(|s| !s.is_empty() && !s.starts_with("jdk:"))
                        && origin["jar_entry"] == format!("{name}.class")
                        && origin["binary_name"] == name.replace('/', ".")
                        && source["loader_slot"] == 2
                        && source["module_slot"]
                            .as_u64()
                            .is_some_and(|slot| slot > 0 && slot < 65536)
                        && proof["component_module"]["loader"] == 2
                        && proof["component_module"]["id"] == source["module_slot"]
                        && proof["component_module"].get("name") == Some(&Value::Null),
                    "Unqualified application component or defining module"
                );
                (
                    stack,
                    "vanilla-application",
                    "<unnamed>",
                    "source_bound_application_reference_dependency_v1",
                )
            }
        } else {
            let p = primitive(&element)?;
            let component = &proof["primitive_component"];
            ensure!(
                proof["schema"] == "source_bound_retained_primitive_array_v1"
                    && component["id"] == component_id
                    && component["kind"] == 0
                    && component["name"] == row.descriptor[1..]
                    && component["marker_flags"] == p.marker
                    && component["defining_loader"] == "bootstrap"
                    && component.get("parent_component") == Some(&Value::Null)
                    && source["kind"] == 1
                    && source["shift"] == p.shift
                    && source["primitive_tag"] == p.tag
                    && source["reference_array"] == false
                    && source["loader_slot"] == 0
                    && source["module_slot"] == 0,
                "Retained primitive component, element tag or width differs"
            );
            (
                Type::Array(p.kind),
                "bootstrap",
                "java.base",
                "source_bound_primitive_dependency_v1",
            )
        };
        ensure!(
            source["loader"] == loader && source["module"] == module,
            "Array and component defining domains differ"
        );
        if template.provenance.loader != "bootstrap" || row.loader_resolution.is_some() {
            let resolution = row.loader_resolution.as_ref().context(
                "Non-bootstrap array reference needs an explicit loader-resolution source",
            )?;
            let dependency: Value = serde_json::from_slice(&resolution.read_verified()?)?;
            ensure!(
                dependency["verified"] == true
                    && dependency["schema"] == schema
                    && dependency["source_epoch"] == template.parent.source_epoch
                    && dependency["capture_sha256"] == template.input.capture.digest.sha256
                    && dependency["class_file_sha256"] == template.input.class_file.digest.sha256
                    && dependency["lookup_host_sha256"]
                        == template.provenance.lookup_host.digest.sha256
                    && dependency["initiating_loader"] == template.provenance.loader
                    && dependency["initiating_module"] == template.provenance.module
                    && dependency["descriptor"] == row.descriptor
                    && dependency["runtime_type_id"] == id
                    && dependency["component_type_id"] == component_id
                    && dependency["resolved_loader"] == loader
                    && dependency["resolved_module"] == module
                    && dependency["array_source_proof"] == serde_json::to_value(&row.source_proof)?,
                "Retained array loader-resolution source differs"
            );
        }
        ensure!(
            result
                .insert(row.descriptor.clone(), (id as usize, stack))
                .is_none(),
            "Duplicate retained array descriptor"
        );
    }
    Ok(result)
}
