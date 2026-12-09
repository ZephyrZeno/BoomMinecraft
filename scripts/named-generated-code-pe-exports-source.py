"""Apply the link-only Code export policy to an ordinary named Class append.

The namespace remains an ordinary Class namespace. No hidden slot is allocated,
and this build-time policy grants no runtime definition or execution admission.
The complete raw-Code and machine-code proofs are supplied by the caller.
"""
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(
        'named_code_exports_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


N = load('named-generated-class-namespace-source')
P = load('hidden-code-pe-exports-source')


def project(lines, namespace, code_unit, *, required=()):
    """Preserve parent exports and all symbols of one complete named append."""
    N.occupancy(namespace)
    additions = namespace.get('named_additions', [])
    N.need(len(additions) == 1, 'Exactly one current ordinary named append required')
    record, = additions
    typ = namespace['old_type_capacity']
    N.need(record['definition_profile'] == N.PROFILE and record['hidden'] is False
           and record['class_data_present'] is False
           and record['type_id'] == record['class_id'] == typ
           and namespace['type_capacity'] == typ + 1
           and namespace['all_named_additions'][-1] == record
           and namespace['new_HCD_slots'] == namespace['new_HCD_templates'] == 0,
           'Ordinary named tail cannot consume hidden identities or ClassData')
    methods = record['methods']
    N.need(methods and [m['id'] for m in methods] == list(range(
        namespace['old_method_capacity'], namespace['method_capacity']))
        and all(m['class_id'] == typ and m['ordinal'] == i
                for i, m in enumerate(methods)),
        'Complete ordered named method tail required')
    N.need([f['id'] for f in record['fields']] == list(range(
        namespace['old_field_capacity'], namespace['field_capacity'])),
        'Complete named field tail required')
    # The underlying algorithm consumes method groups, not hidden VM semantics.
    result, proof = P.project(lines, {'slots': [record]}, code_unit, required=required)
    proof.update(source_profile=N.PROFILE, ordinary_Class_ID=typ,
                 ordinary_named_ledger_retained=True, new_hidden_slots=0,
                 new_hidden_templates=0, runtime_admission_granted=False)
    return result, proof
