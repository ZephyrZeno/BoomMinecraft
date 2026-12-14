"""Bind a cohort of captured virtual Suppliers to archive and reflection data."""
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(
        'bound_consumer_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SOURCE = load('normal-lambda-protected-supplier-runtime')
BASE = load('original-initializer-consumers')
M, require = SOURCE.R, SOURCE.require
Q = M.private_module(load('normal-lambda-mixed-class-queries-source'), M=M)


def check_tail(records, old, new):
    """Require one distinct class, constructor, factory, SAM and capture per site."""
    count = len(records)
    require(count and (new['new_capture_fields'], new['new_reference_fields'], new['new_scalar_fields'])
            == (count, count, 0), 'One reference capture per bound Supplier required')
    for key, factor in zip(BASE.CAPACITIES, (1, 3, 1)):
        require(new['old_' + key] == old[key] and new[key] == old[key] + count * factor,
                'Incomplete bound Supplier range for ' + key)
    labels, names = set(), set()
    for index, record in enumerate(records):
        plan = record['contract']
        require(SOURCE.domain(plan), 'Expected protected Supplier')
        cid = old['type_capacity'] + index
        start = old['method_capacity'] + index * 3
        capture = 'L' + plan['host']['name'] + ';'
        require(record['type_id'] == cid and plan['binding_label'] not in labels
                and plan['generated_name'] not in names, 'Duplicate or reordered factory site')
        labels.add(plan['binding_label'])
        names.add(plan['generated_name'])
        M.member_layout(record)
        fields = record['layout']['fields']
        require(len(fields) == 1 and fields[0]['id'] == old['field_capacity'] + index
                and fields[0]['descriptor'] == capture and fields[0]['reference'],
                'Expected contiguous reference fields with the declaring receiver type')
        require([(m['class_id'], m['id'], m['name'], m['descriptor']) for m in record['methods']] == [
            (cid, start, '<init>', '(' + capture + ')V'),
            (cid, start + 1, '$capture', plan['factory_descriptor']),
            (cid, start + 2, 'get', SOURCE.F.GET)], 'Wrong generated Supplier method or owner')
    return [g['type_id'] for g in records]


def check_archive_tail(sources, prefix, old, new):
    M._source_domain(sources, prefix, old)
    M.validate_lineage(prefix, old, new)
    records = new['new_normal_additions']
    ids = check_tail(records, old, new)
    end = M._validate_records(sources, records, old)
    require(end == tuple(new[key] for key in BASE.CAPACITIES), 'Inconsistent generated class files')
    return ids


def check_bindings(record, bindings, normal):
    """Resolve Class constants against both the captured host and the original SAM."""
    cid, plan = record['type_id'], record['contract']
    require(SOURCE.domain(plan), 'Expected bound Supplier')
    facts = normal['per_record'][str(cid)]
    host = plan['host']
    expected = {plan['generated_name']: cid, host['name']: host['class_id'],
                'java/lang/Object': record['object_constructor']['class_id'],
                SOURCE.F.SUPPLIER: plan['interface']['class_id']}
    count = 4
    if plan['rule'] == SOURCE.F.BOX_RULE:
        box = plan['boxing_member']
        require(facts['type_ids'].get(plan['instantiated_result']) == box['class_id'],
                'Supplier boxing result must resolve to the original Long class')
        expected[box['owner']] = box['class_id']
        count += 1
    require(len(set(expected.values())) == len(expected) == count and bindings == expected
            and facts['host_type_id'] == host['class_id'] == plan['implementation_member']['class_id']
            and facts['interface_type_id'] == expected[SOURCE.F.SUPPLIER]
            and facts['type_ids']['Ljava/lang/Object;'] == expected['java/lang/Object']
            and facts['type_ids'][plan['captures'][0]] == host['class_id'],
            'Supplier Class constants differ from the original bindings')
    return expected


def queries(sources, prefix, old, new, proof, units):
    check_archive_tail(sources, prefix, old, new)
    return Q.project_units(new, proof, sources.summary['class_literals']['index'], units,
                           sources=sources, prefix=prefix, prior=old)


members = M.clone(BASE.members, M=M, check_archive_tail=check_archive_tail)
