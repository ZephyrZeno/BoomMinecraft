"""Reserve a complete demand batch and pair the assembly root directory against the current PE."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import shutil


spec = spec_from_file_location('roots_metadata', Path(__file__).with_name('boom-aot-metadata.py'))
Z = module_from_spec(spec)
spec.loader.exec_module(Z)
R, B, T = Z.R, Z.B, Z.TABLES
read, checked, write, require = B.read, B.checked, B.write, B.require


def digest(record):
    data = json.dumps(record, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')
    return dict(size=len(data), sha256=sha256(data).hexdigest())


def namespace_delta(old, current):
    """Keep the new records without duplicating the original catalog at every start."""
    values, tails = {}, {}
    for key, value in current.items():
        if key in old and old[key] == value:
            continue
        prior = old.get(key)
        if isinstance(value, list) and isinstance(prior, list) and prior and value[:len(prior)] == prior:
            tails[key] = value[len(prior):]
        else:
            values[key] = value
    return dict(values=values, tails=tails, omitted=sorted(old.keys() - current.keys()), result=digest(current))


def restore(old, delta):
    values, tails = delta['values'], delta['tails']
    omitted = set(delta['omitted'])
    require(omitted <= old.keys() and omitted.isdisjoint(values.keys() | tails.keys())
            and values.keys().isdisjoint(tails) and tails.keys() <= old.keys()
            and all(isinstance(old[k], list) and isinstance(rows, list) and rows for k, rows in tails.items()),
            'Conflicting namespace changes')
    result = {k: v for k, v in old.items() if k not in omitted}
    result.update(values)
    for key, rows in tails.items():
        result[key] = old[key] + rows
    require(digest(result) == delta['result'], 'Different restored namespace')
    return result


def exact_group(group, proposal, namespace):
    records = group['records']
    code, bank = group['units']
    require(group['capacities'] == {k: namespace[k] for k in ('type_capacity', 'method_capacity', 'field_capacity')}
            and len(records) == namespace['type_capacity'] - namespace['old_type_capacity']
            and len(records) * 3 == namespace['method_capacity'] - namespace['old_method_capacity']
            and namespace['new_reference_fields'] + namespace['new_scalar_fields']
            == namespace['field_capacity'] - namespace['old_field_capacity']
            and records == namespace['new_normal_additions'] and namespace['root_physical_registration_pending']
            and code['role'] == 'factories' and bank['role'] == 'failure-roots'
            and all(proposal['symbol_owners'][label] == unit['object']
                    for unit in (code, bank) for label in unit['exports']), 'Different callback proposal or capacity')
    return R.ROOTS._bank_layout(namespace)[1]


def check_directory(roots, namespace, entry, storage, proposal, mirrors, scope, modules):
    """Check the new entry and static bank with the installed mirror bounds until class expansion."""
    detail = roots['plan']['detail']
    spans = [tuple(row) for row in detail['selected_spans']]
    span, = namespace['new_failure_root_spans']
    labels = R.ROOTS.SCOPE.selected_spans(checked(entry['assembly']).read_text('ascii'))
    require(spans == labels and spans[-1] == (span['symbol'], span['count'])
            and len(spans) == scope['selected_spans'] + 1
            and proposal['static']['roots_before'] == scope['ordinary_static_cells']
            and proposal['static']['roots_after'] == storage['checks']['roots_after'],
            'Mismatched failure spans or static root counts')
    capacity = namespace['old_type_capacity']
    loaders = scope['Class_module_loader_cells'] - modules - capacity

    def obj(unit):
        return T.Object(checked(unit['object']).read_bytes())

    return T.ROOTS.verify(obj(entry), obj(storage['unit']), obj(mirrors), spans,
                          static_cells=proposal['static']['roots_after'], type_capacity=capacity,
                          loader_cells=loaders, module_cells=modules)


def prepare(folder, observation, proposal_ref):
    actual = read(observation)
    build, pe = read(actual['actual_build']), read(actual['actual_PE'])
    proposal = read(proposal_ref)
    audit = read(build['callback_audit'])
    metadata = read(audit['metadata'])
    record = read(metadata['source'])
    factory = read(proposal['factory'])
    dispatch = read(factory['dispatch'])
    storage = read(read(factory['initializers'])['storage'])
    old = read(audit['namespace'])
    plan = read(proposal['guards'])
    scope = audit['root_scope']
    group = factory['group']
    ml = proposal['assembler']
    require(all(r['verified'] for r in (actual, build, pe, proposal, audit, metadata, record, factory, plan, storage))
            and not any(row[k] for row in (proposal, factory, storage) for k in B.FLAGS)
            and build['development_only'] and build['linked'] and build['inputs_before_after_equal']
            and actual['actual_build'] == pe['actual_build'] and pe['complete_named_relocation_closure']
            and pe['EXE'] == build['EXE'] == proposal['previous_image']
            and proposal['previous_guards'] == build['guard_plan'] and not proposal['runtime_metadata_installed']
            and proposal['coff']['verified'] and proposal['coff']['objects'] == len(plan['objects'])
            and record['assembler'] == ml and record['namespace'] == audit['namespace'] == dispatch['namespace']
            and dispatch['selection'] == record['selection'] and storage['dispatch'] == factory['dispatch']
            and old['planned_root_spans'] == scope['total_spans'], 'Unrelated demand proposal or image')
    owners = {u['role']: u for u in metadata['units']}
    entry, mirrors = owners[R.ENTRY], owners[Z.CLASSES]
    require(all(build['objects'].count(u['object']) == plan['objects'].count(u['object']) == 1
                and u['complete_COFF_equal'] for u in (entry, mirrors))
            and all(plan['objects'].count(u['object']) == 1 for u in [storage['unit'], *group['units']]),
            'Changed root owners')
    needed = (2 << 30) + (96 << 20)
    if shutil.disk_usage(folder.parent).free < needed:
        return dict(deferred='disk_space', required_bytes=needed, **B.FLAGS)
    R.INC.check_pair(entry, ml)
    inventory = read(read(build['translation'])['inventory'])
    sources = R.Q.Sources(inventory)
    folder.mkdir()
    try:
        prefix = R.original_domain(sources, old, inventory)
        with sources.archive_scope():
            namespace = R.reserve_records(folder, build, actual, old, group, sources, prefix, scope,
                                          audit['namespace'], group['records'])
    finally:
        sources.close()
    span = exact_group(group, proposal, namespace)
    delta = write(folder / 'namespace-delta.json', namespace_delta(old, namespace))
    require(restore(read(audit['namespace']), read(delta)) == namespace, 'Namespace delta replay differs')
    roots = R.register_roots(folder, entry, namespace, group, scope, ml)
    unit = roots['unit']
    R.INC.check_pair(unit, ml)
    counters = check_directory(roots, namespace, unit, storage, proposal, mirrors, scope,
                               read(record['model'])['current_Module_capacity_retained'])
    guards = R.INC.GUARDS.compose(plan, [unit], required_roles={R.ENTRY}, additions=[])
    guards.pop('selection')
    require(guards['sites'] == plan['sites'] and len(guards['objects']) == len(plan['objects'])
            and guards['objects'].count(unit['object']) == 1 and entry['object'] not in guards['objects'],
            'Guard scope changed during root registration')
    print('demand classes', span['count'], 'spans', namespace['planned_root_spans'],
          'selected cells', roots['plan']['detail']['selected_cells'], 'mirror update pending', flush=True)
    return write(folder / 'verification.json', dict(verified=True, proposal=proposal_ref, observation=observation,
                 previous_namespace=audit['namespace'], namespace_delta=delta, capacities=group['capacities'],
                 roots=roots, counters=counters, guard_plan=write(folder / 'guards.json', dict(guards, verified=True)),
                 mirror_capacity_applied=old['type_capacity'], runtime_metadata_installed=False, **B.FLAGS))
