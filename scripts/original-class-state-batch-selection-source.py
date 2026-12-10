"""Preserve Class storage exactly for method-only original-Code batches.

Nonempty state cohorts still use the maintained Class-data writer. An empty
cohort supplies no declarations or runtime capability: it binds the unchanged
physical source to the unchanged original Class selection and root counter.
"""
from pathlib import Path
import hashlib
import importlib.util
import re


def load(name):
    spec = importlib.util.spec_from_file_location(
        'state_selection_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


OLD = load('original-class-state-batch-delta')
cached_declarations = OLD.cached_declarations
restore = OLD.restore


def class_state_delta(physical, old, new, compiler_initialization_source, *, root_count, defined):
    delta = OLD.A.source_difference(old, new)
    if delta['new_Class_states']:
        text, proof = OLD.class_state_delta(
            physical, old, new, compiler_initialization_source,
            root_count=root_count, defined=defined)
        return text, dict(proof, empty_cohort_no_op=False)
    OLD.require(isinstance(physical, str) and '\r' not in physical and physical.endswith('END\n'),
                'Complete LF physical source required')
    OLD.require(type(root_count) is int and root_count >= 0,
                'Explicit nonnegative physical root count required')
    OLD.require(compiler_initialization_source == '',
                'A method-only cohort must not carry new Class/static declarations')
    OLD.require(physical.count('boom_java_class_initialization_map LABEL QWORD\n') == 1,
                'One retained original initialization map required')
    OLD.require(physical.count('boom_probe_static_roots LABEL QWORD\n') == 1,
                'One retained ordinary static-root span required')
    counters = re.findall(r'(?m)^boom_probe_static_root_count QWORD (\d+)\n', physical)
    OLD.require(counters == [str(root_count)], 'Exact retained physical root counter required')
    digest = hashlib.sha256(physical.encode('utf8')).hexdigest()
    proof = dict(added_class_ids=[], root_symbols=[], ordinary_roots_before=root_count,
                 ordinary_roots_after=root_count, provided_data_symbols=[], edits=[],
                 complete_source_inverse=True, original_Field_Type_Method_namespace_changed=False,
                 static_Unsafe_memory_enabled=False, complete_map_passes=0,
                 original_root_prefix_preserved=True, empty_cohort_no_op=True,
                 previous_Source_SHA256=digest, new_Source_SHA256=digest,
                 retained_original_Class_states=len(old['selected_classes']),
                 new_Class_or_static_storage_supplied=False, Native_executed=False)
    OLD.require(restore(physical, proof['edits']) == physical, 'Whole no-op source inverse required')
    return physical, proof
