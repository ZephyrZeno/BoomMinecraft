"""Extend the virtual-method, static-field and allocation directories together.

The static storage proof includes only original classes. Its ordinary root
bank is distinct from the newly captured Lambda fields. Both populations
must fit the same new type and field capacities before assembly.
"""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


STATIC = _load('unsafe-static-memory-source')
VIRTUAL = _load('method-handle-virtual-source')
ALLOCATE = _load('unsafe-allocation-source')
check = STATIC.check


def project(previous, namespace, prior_runtime_rows, virtual_tail, fields, storage, dispatch_sha256):
    """Use final storage order and require every previous directory row to survive."""
    static = _extend_storage(previous['UFST'], fields, storage, dispatch_sha256)
    return _project(previous, namespace, prior_runtime_rows, virtual_tail, static)


def _retained_factories(namespace, patch):
    """Match each retained target to one retired factory and account for all instance fields."""
    records = namespace['new_normal_additions']
    if (patch['additions'] != {} or patch.get('pending') != []
            or patch.get('tails') != dict(requested_method_roots=[], exports=[])
            or namespace['new_scalar_fields'] or not records):
        return False
    factories = _load('original-captured-factories')
    package = _load('normal-lambda-package-runtime') if namespace['new_reference_fields'] else None
    labels = set()
    next_field = namespace['old_field_capacity']
    for record in records:
        plan = record.get('contract', {})
        host, cp = plan.get('host', {}).get('class_id'), plan.get('constant')
        method = plan.get('implementation_member', {}).get('method')
        if (type(host) is not int or not 0 <= host < namespace['old_type_capacity']
                or type(cp) is not int or not 0 < cp <= 65535
                or type(method) is not int or not 0 <= method < namespace['old_method_capacity']):
            return False
        label = f'boom_batch_call_{host}_{cp}_186'
        layout = record.get('layout', {})
        fields = layout.get('fields')
        if fields == [] and factories.reference_constructor(plan):
            constructor = '()V'
        elif (package and package.domain(plan) and plan['invocation']['receiver_source'] == 'capture0'
              and len(plan['captures']) == 1 and isinstance(fields, list) and len(fields) == 1):
            field, = fields
            capture, = plan['captures']
            constructor = '(' + capture + ')V'
            if (not capture.startswith('L') or not capture.endswith(';')
                    or not plan['factory_descriptor'].startswith('(' + capture + ')')
                    or layout.get('payload_bytes') != 8 or layout.get('reference_prefix') != 1
                    or field.get('id') != next_field or field.get('descriptor') != capture
                    or field.get('offset') != 0 or field.get('storage_bytes') != 8
                    or field.get('reference') is not True):
                return False
            next_field += 1
        else:
            return False
        if (label in labels or plan.get('binding_label') != label
                or [(m['name'], m.get('descriptor')) for m in record['methods']] != [
                    ('<init>', constructor), ('$capture', plan['factory_descriptor']),
                    (plan['sam_name'], plan['sam_descriptor'])]):
            return False
        labels.add(label)
    return next_field == namespace['field_capacity'] and patch.get('retired') == sorted(labels)


def project_callbacks(previous, namespace, prior_runtime_rows, virtual_tail, selection_patch, dispatch_sha256):
    """Extend callback instance layouts while retaining the original static root bank."""
    check(selection_patch['schema'] == 1 and selection_patch['classes'] == []
          and (selection_patch['additions'].get('selected_methods')
               or _retained_factories(namespace, selection_patch)),
          'Expected method additions or retained factories without new original storage')
    uf = previous['UFST']
    static = STATIC.extend_bindings(uf, [], root_cells=uf['root_cells'], source_sha256=dispatch_sha256)
    check(static == dict(uf, source_sha256=dispatch_sha256),
          'A callback must not introduce static field bindings or change registered roots')
    return _project(previous, namespace, prior_runtime_rows, virtual_tail, static)


def _extend_storage(uf, fields, storage, dispatch_sha256):
    start = uf['type_capacity']
    check(storage['verified'] and storage['original_root_prefix_preserved']
          and storage['complete_source_inverse'] and storage['ordinary_roots_before'] == uf['root_cells'],
          'Static root bank does not extend the installed prefix')
    additions = fields['additions']
    owners = storage['added_class_ids']
    check(owners and len(set(owners)) == len(owners) and all(0 <= cid < start for cid in owners),
          'Duplicate or generated class in the original static storage')
    by_owner = {cid: [] for cid in owners}
    for field in additions:
        cid = field['holder']
        check(cid in by_owner, 'Static field has no storage owner')
        if field['reference']:
            by_owner[cid].append(field)
    tail = []
    for cid in owners:
        for field in sorted(by_owner[cid], key=lambda f: f['field_index']):
            check(field['registered_root_index'] == uf['root_cells'] + len(tail),
                  'Static reference moved away from its registered root')
            tail.append(field['storage_symbol'])
        tail.append(f'boom_batch_class_failure_root{cid}')
    check(tail == storage['root_symbols'] and fields['root_cells'] == storage['ordinary_roots_after']
          == uf['root_cells'] + len(tail), 'Class failure roots or static references differ')
    static = STATIC.extend_bindings(uf, additions, root_cells=fields['root_cells'],
                                    source_sha256=dispatch_sha256)
    return static


def _project(previous, namespace, prior_runtime_rows, virtual_tail, static):
    vm, uf, ua = (previous[k] for k in ('MHVR', 'UFST', 'UAIP'))
    start = namespace['old_type_capacity']
    end = namespace['type_capacity']
    uid = namespace['old_method_capacity']
    classes = namespace['new_normal_additions']
    check(start == vm['original_Class_count'] == uf['type_capacity'] == ua['type_capacity'] == len(ua['index'])
          and uid == vm['original_method_capacity'] == len(vm['rows'])
          and namespace['old_field_capacity'] == uf['field_capacity']
          and prior_runtime_rows == ua['original_runtime_row_count'],
          'Directory inputs belong to different namespaces')
    check(classes and len(classes) == end - start
          and namespace['runtime_rows'] == prior_runtime_rows + len(classes)
          and namespace['field_capacity'] == uf['field_capacity'] + namespace['new_reference_fields']
          + namespace['new_scalar_fields'], 'Incomplete runtime or field extension')

    # Preserve selector IDs. The new identity rows have no selector of their own.
    rows = []
    reflected = 0
    for tid, record in enumerate(classes, start):
        methods = record['methods']
        check(record['type_id'] == tid and methods and methods[0]['name'] == '<init>',
              'Expected ordered generated classes with a constructor')
        for slot, method in enumerate(methods):
            check(method['id'] == uid and method['class_id'] == tid and method['name'] != '<clinit>'
                  and (method['name'] == '<init>') == (slot == 0), 'Changed generated method identity')
            rows.append([uid, tid, slot, 0, 0, 0])
            reflected += int(slot != 0)
            uid += 1
    virtual = dict(vm, original_Class_count=end, original_method_capacity=uid,
                   normal_method_rows=vm['normal_method_rows'] + reflected, rows=rows)
    check(uid == namespace['method_capacity'] and virtual == virtual_tail,
          'Unexpected virtual method tail or selector drift')
    virtual['rows'] = vm['rows'] + rows

    static.update(type_capacity=end, field_capacity=namespace['field_capacity'])

    check(ua['normal_runtime_rows'] == sum(x is not None for x in ua['index'])
          and ua['omitted_nonobject_or_missing_index_slots'] == start - ua['normal_runtime_rows'],
          'Inconsistent allocation index counts')
    # Each new class consumes one RuntimeRow40. Preserve unallocatable old slots.
    offsets = [i * 40 for i in range(prior_runtime_rows, namespace['runtime_rows'])]
    allocation = dict(ua, index=ua['index'] + offsets, type_capacity=end,
                      normal_runtime_rows=ua['normal_runtime_rows'] + len(offsets),
                      original_runtime_row_count=namespace['runtime_rows'])
    return dict(MHVR=virtual, UFST=static, UAIP=allocation)


def render(kind, model):
    if kind == 'UFST':
        return STATIC.directory_assembly(model)
    if kind == 'UAIP':
        return ALLOCATE.assembly(model)[0]
    if kind == 'MHVR':
        return VIRTUAL.render(model)[0]
    raise ValueError('Unexpected coupled directory')
