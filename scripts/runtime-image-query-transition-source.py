"""Bind a retained finite JRT query to the selected registry generation.

This offline Source gate supplements, rather than replaces, the maintained
original Class/Code/JCLS and whole-registry-prefix qualifier. A self-consistent
old data block is not sufficient when the selected graph has newer guards.
No query coverage, native implementation or VM definition state is added.
"""
from pathlib import Path
import importlib.util


spec = importlib.util.spec_from_file_location(
    'runtime_query_transition_qualifier',
    Path(__file__).with_name('runtime-image-class-query-source.py'))
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
need = S.need


def dimensions(type_capacity, name_capacity, Source_epoch):
    for label, value, limit in (
            ('type_capacity', type_capacity, 1 << 32),
            ('name_capacity', name_capacity, 1 << 32),
            ('Source_epoch', Source_epoch, 1 << 64)):
        need(type(value) is int and 0 < value < limit,
             'Explicit current registry guard required: ' + label)
    return dict(type_capacity=type_capacity, name_capacity=name_capacity,
                Source_epoch=Source_epoch)


def require_current(model, assembly, *, type_capacity, name_capacity, Source_epoch):
    """Reject stale guards even when the old model and assembly agree."""
    expected = dimensions(type_capacity, name_capacity, Source_epoch)
    need(model.get('verified') is True and model.get('Source_only') is True,
         'Qualified finite query Source model required')
    need(model.get('profile') == 'original_platform_runtime_image_loaded_query_v1',
         'Known finite original runtime-image query profile required')
    need(all(type(model.get(key)) is int and model[key] == value
             for key, value in expected.items()),
         'Finite query guards differ from the selected registry generation')
    need(isinstance(assembly, str) and S.data_assembly(model) == assembly,
         'Whole current finite query assembly must replay its Source model')
    return dict(verified=True, Source_only=True, guard_dimensions=expected,
                complete_data_assembly_equal=True, runtime_admission_proven=False)


def project(previous, previous_assembly, *, previous_type_capacity,
            type_capacity, name_capacity, Source_epoch, **source_inputs):
    """Requalify an extension and check its guards against the selected graph."""
    dimensions(type_capacity, name_capacity, Source_epoch)
    need(type(previous_type_capacity) is int
         and previous_type_capacity == previous.get('type_capacity'),
         'Previous query must belong to the actual parent type namespace')
    need(type_capacity >= previous_type_capacity,
         'Selected type namespace cannot contract')
    model, assembly, proof = S.append_namespace(
        previous, previous_assembly, Source_epoch=Source_epoch, **source_inputs)
    guards = require_current(model, assembly, type_capacity=type_capacity,
                             name_capacity=name_capacity, Source_epoch=Source_epoch)
    return model, assembly, dict(proof, selected_registry_guards=guards,
                                 original_qualification_not_bypassed=True)
