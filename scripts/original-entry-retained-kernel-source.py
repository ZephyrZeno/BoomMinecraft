"""Recheck the retained class-definition pair on an original-entry PE receipt."""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'original_entry_retained', Path(__file__).with_name('lookup-retained-kernel-source.py'))
BASE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(BASE)
require = BASE.require


def linked_count(io, pe):
    """Read the link count from a full image or a verified original-entry receipt."""
    if 'linked_object_count' in pe:
        count = pe['linked_object_count']
    else:
        physical = io.read(pe['physical_proof'])
        require(all(row.get(key) is True for row in (pe, physical)
                    for key in ('verified', 'complete_named_relocation_closure', 'complete_changed_object_set'))
                and all(pe[key] == physical[key] for key in
                        ('actual_build', 'namespace', 'objects', 'materialization', 'changed_materialized_object_count')),
                'Matching original-entry receipt and physical materialization required')
        count = pe.get('objects')
    require(type(count) is int and count > 0 and
            ('objects' not in pe or not isinstance(pe['objects'], int) or (type(pe['objects']) is int and pe['objects'] == count)),
            'One consistent positive linked object count required')
    return count


_admit, SOURCE_INVERSE = BASE.H.project(BASE.admit, [
    ("proof['linked_object_count'] == pe['linked_object_count']",
     "proof['linked_object_count'] == linked_count(io, pe)")],
    dict(linked_count=linked_count))


def admit(io, context, origin, evidence_ref):
    binding = _admit(io, context, origin, evidence_ref)
    receipt = io.read(context['current_PE'])
    pins = [io.artifact(__file__), io.artifact(BASE.__file__)]
    if 'linked_object_count' not in receipt:
        pins.append(receipt['physical_proof'])
    for ref in pins:
        io.checked(ref)
    return dict(binding, inputs=binding['inputs'] + pins, receipt_source_inverse=SOURCE_INVERSE)
