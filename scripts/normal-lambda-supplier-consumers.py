"""Project archive, member and Class-query data for a boxed long supplier.

Use a private copy of the existing initializer profile. Its prior rules and
the shared Class reader stay unchanged for independent build replays.
"""
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(
        'supplier_consumer_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SOURCE = load('normal-lambda-long-supplier-runtime-source')
BASE = load('original-initializer-consumers')
M, Q, require = SOURCE.R, BASE.Q, SOURCE.require
_check = M.clone(BASE.check_archive_tail, M=M)


def check_archive_tail(sources, prefix, old, new):
    cid = _check(sources, prefix, old, new)
    record, = new['new_normal_additions']
    require(SOURCE.F.boxed_domain(record['contract']), 'Expected one qualified boxed long supplier')
    methods = record['methods']
    start = old['method_capacity']
    require([m['id'] for m in methods] == [start, start + 1, start + 2] and
            [(m['name'], m['descriptor']) for m in methods] == [
                ('<init>', '()V'), ('$capture', '()Ljava/util/function/Supplier;'), ('get', '()Ljava/lang/Object;')],
            'Contiguous generated constructor, factory and SAM required')
    require(new['field_capacity'] == old['field_capacity'] and not record['layout']['fields']
            and new['all_slots'] == old['all_slots'] and new['templates'] == old['templates'],
            'No capture fields or hidden definition slot changes allowed')
    return cid


def check_bindings(record, bindings, normal):
    """Tie each generated Class constant to the original type used by the call."""
    plan = record['contract']
    require(SOURCE.F.boxed_domain(plan), 'Expected boxed long supplier')
    facts = normal['per_record'][str(record['type_id'])]
    expected = {plan['generated_name']: record['type_id'],
                'java/lang/Object': record['object_constructor']['class_id'],
                'java/util/function/Supplier': plan['interface']['class_id'],
                'java/lang/Long': plan['boxing_member']['class_id'],
                plan['host']['name']: plan['implementation_member']['class_id']}
    require(len(expected) == 5 and bindings == expected
            and facts['host_type_id'] == plan['host']['class_id'] == expected[plan['host']['name']]
            and facts['interface_type_id'] == expected['java/util/function/Supplier']
            and facts['type_ids']['Ljava/lang/Long;'] == expected['java/lang/Long']
            and facts['type_ids']['Ljava/lang/Object;'] == expected['java/lang/Object'],
            'Generated Class constants must match the actual declaring Class and bootstrap types')
    return expected


queries = M.clone(BASE.queries, M=M, check_archive_tail=check_archive_tail)
members = M.clone(BASE.members, M=M, check_archive_tail=check_archive_tail)
