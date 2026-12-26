"""Group original overrides that pass an array of static references to a builder."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


_spec = spec_from_file_location('array_iterators', Path(__file__).with_name('original-array-iterator-batch.py'))
ITERATORS = module_from_spec(_spec)
_spec.loader.exec_module(ITERATORS)
AUTO, B, D, require = ITERATORS.AUTO, ITERATORS.B, ITERATORS.D, ITERATORS.require


def _integer(body, op):
    """Read the literal from the decoded instruction, including signed immediates."""
    opcode = op['opcode']
    if 3 <= opcode <= 8:
        return opcode - 3
    if opcode in (16, 17):
        return int.from_bytes(body[op['pc'] + 1:op['next']], 'big', signed=True)
    return None


def _registration(item, raw, code, member):
    """Recognize the compiler's inline varargs initialization. Retain every getstatic and aastore."""
    owner = member['owner']
    if (not code or code['handlers'] or item['access'] not in (1, 4)
            or item['descriptor'] != f'(L{owner};)V' or member['interface']
            or code['max_locals'] != 2 or code['max_stack'] != 5):
        return None
    ops = list(B.Q.B.IR.stream(code['bytes']))
    count, remainder = divmod(len(ops) - 6, 4)
    if (remainder or count < 1 or ops[0]['opcode'] != 43 or ops[2]['opcode'] != 189
            or _integer(code['bytes'], ops[1]) != count
            or [op['opcode'] for op in ops[-3:]] != [182, 87, 177]):
        return None
    element = raw.class_name(ops[2]['operand']['Constant'])
    call = ops[-3]
    if (member['descriptor'] != f'([L{element};)L{owner};'
            or raw.member(call['operand']['Constant']) != member):
        return None
    fields = []
    for i in range(count):
        chunk = ops[3 + i * 4:7 + i * 4]
        if ([chunk[k]['opcode'] for k in (0, 2, 3)] != [89, 178, 83]
                or _integer(code['bytes'], chunk[1]) != i):
            return None
        load = chunk[2]
        field = raw.member(load['operand']['Constant'])
        if 'interface' in field or not field['descriptor'].startswith('L') or not field['descriptor'].endswith(';'):
            return None
        fields.append(dict(index=i, PC=load['pc'], field=field))
    return dict(UID=item['UID'], element=element, fields=fields, PC=call['pc'], constant=call['operand']['Constant'])


def expand(sources, selection, stop, seed, *, max_methods):
    """Choose declarations from an installed receiver table without inferring calls to sibling methods."""
    target = stop['target']
    if (max_methods < 2 or len(seed['original_method_roots']) != 1 or len(seed['calls']) != 1
            or seed['calls'][0]['kind'] != 'virtual-dispatch' or seed['additional_virtual_ids']
            or seed['deferred_UIDs'] or seed['pending_interface_targets']
            or selection.get('dispatch_rows_pruned') is not False):
        return None
    edge = seed['calls'][0]
    member = edge['member']
    if (target['descriptor'] != f"(L{member['owner']};)V" or not member['descriptor'].startswith('([L')
            or len(seed['virtual_sites']) != 1 or not seed['virtual_sites'][0]['table_selected']):
        return None
    getters = AUTO._load('original-int-getter-batch')
    witness = getters.invocation(stop)
    if witness is None:
        return None
    position, location = witness
    host, op = location['original'], location['operation']
    if not op or op['opcode'] != 182:
        return None
    label = f"boom_batch_call_{host['ClassID']}_{op['operand']['Constant']}_182"
    site = selection['selected_dispatch_sites'].get(label)
    if not site or site['diagnostic'] is not None:
        return None
    dispatch = site['dispatch']
    if not dispatch['symbolic_owner'] == dispatch['resolved_owner'] == dispatch['receiver_constraint']:
        return None
    require((host['UID'], op['pc']) == (position['UID'], position['PC']), 'Different override call position')
    candidates = {}
    for item, raw, _, code in AUTO._pending_overrides(sources, selection, target, site, location, getters):
        shape = _registration(item, raw, code, member)
        if shape:
            candidates[item['UID']] = item, shape
    observed = candidates.pop(target['UID'], None)
    if observed is None or not candidates:
        return None
    require(observed[0] == target, 'Different original array registration method')
    peers = [candidates[uid] for uid in sorted(candidates)[:max_methods - 1]]
    try:
        plan = B.partition(sources, selection, stop, max_methods=max_methods, reuse_virtual_tables=True,
                           include_interfaces=True, reuse_interface_tables=True, follow_final_calls=True,
                           extra_roots=[item for item, _ in peers])
    except B.Q.BatchLimitExceeded:
        return None
    if (plan['additional_virtual_ids'] or plan['pending_interface_targets'] or plan['deferred_UIDs']
            or plan['required_interface_tables'] or plan['required_interface_sites']):
        return None
    records = [shape for _, shape in [observed, *peers]]
    ids = [r['UID'] for r in records]
    require(plan['direct_method_ids'] == ids == [m['UID'] for m in plan['original_method_roots']]
            and len(records) == len(plan['calls']) == len(plan['virtual_sites']),
            'Different array registration method set')
    table = seed['virtual_sites'][0]['table']
    for record, call, outgoing in zip(records, plan['calls'], plan['virtual_sites'], strict=True):
        require(call['kind'] == 'virtual-dispatch' and call['opcode'] == 182
                and call['caller'] == outgoing['caller'] == record['UID']
                and call['PC'] == outgoing['PC'] == record['PC'] and call['constant'] == record['constant']
                and call['member'] == outgoing['member'] == member and call['target'] == edge['target']
                and outgoing['table_selected'] and outgoing['table'] == table,
                'Different array registration destination')
    plan.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                array_registrations=dict(site=label, table=site['table'], records=records, execution_inferred=False))
    plan['compiler_requests'] = D.REPLAY.requests(stop, plan)
    return plan


def prepare(sources, selection, runs, owner, assembly, read_class, *, argc=1, max_methods=512, namespace=None):
    result = ITERATORS.prepare(sources, selection, runs, owner, assembly, read_class,
                               argc=argc, max_methods=max_methods, namespace=namespace)
    if result['kind'] != 'bytecode' or 'expansion' in result:
        return result
    batch = expand(sources, selection, result['stop'], result['request'], max_methods=max_methods)
    return result if batch is None else AUTO._expanded(result, batch, 'array-registrations', max_methods)
