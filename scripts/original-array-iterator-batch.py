"""Schedule an iterator read alongside the predicate in a counted array fill loop."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


_spec = spec_from_file_location('array_views', Path(__file__).with_name('original-view-query-batch.py'))
VIEWS = module_from_spec(_spec)
_spec.loader.exec_module(VIEWS)
AUTO, B, D, require = VIEWS.AUTO, VIEWS.B, VIEWS.D, VIEWS.require
TEST = dict(owner='java/util/Iterator', name='hasNext', descriptor='()Z', interface=True)
READ = dict(owner='java/util/Iterator', name='next', descriptor='()Ljava/lang/Object;', interface=True)
COPY = dict(owner='java/util/Arrays', name='copyOf', descriptor='([Ljava/lang/Object;I)[Ljava/lang/Object;',
            interface=False)


def _loop(ops, test, member):
    """Match the bounds check, early return, array write and back edge on the same locals."""
    matches = [i for i, op in enumerate(ops) if op['pc'] == test['pc']]
    require(len(matches) == 1 and ops[matches[0]] == test, 'Predicate differs from the original bytecode')
    at = matches[0]
    if at < 5 or at + 13 >= len(ops):
        return None
    block = ops[at-5:at+14]
    if any(a['next'] != b['pc'] for a, b in zip(block, block[1:])):
        return None
    # iload i, aload array, arraylength, if_icmpge done, aload it, hasNext, ifne store,
    # return Arrays.copyOf(array, i), array[i] = it.next(), iinc i, goto test.
    iload, aload = (21, 26, 27, 28, 29), (25, 42, 43, 44, 45)
    shape = (iload, aload, (190,), (162,), aload, (185,), (154,), aload, iload, (184,),
             (176,), aload, iload, aload, (185,), (83,), (132,), (167,))
    if any(op['opcode'] not in options for op, options in zip(block[:-1], shape, strict=True)):
        return None
    def local(i):
        return block[i]['operand']['Local']

    index, array, iterator = local(0), local(1), local(4)
    if (len({index, array, iterator}) != 3 or not local(8) == local(12) == index
            or not local(7) == local(11) == array or local(13) != iterator
            or block[16]['operand']['Increment'] != dict(local=index, amount=1)
            or any(block[i]['operand']['Branch'] != block[j]['pc'] for i, j in ((3, 18), (6, 11), (17, 0)))):
        return None
    for i, expected in ((5, TEST), (14, READ)):
        ref = block[i]['operand']['Interface']
        if ref['count'] != 1 or member(ref['constant']) != expected:
            return None
    if member(block[9]['operand']['Constant']) != COPY:
        return None
    return block[4], block[14], dict(array=array, index=index, store_PC=block[15]['pc'],
                                     header_PC=block[0]['pc'], exit_PC=block[18]['pc'])


def expand(sources, selection, stop, seed, *, max_methods=512):
    """Return a larger source request only when both dispatch tables cover the same receiver group."""
    target = stop['target']
    if (max_methods < 2 or (target['name'], target['descriptor']) != ('hasNext', '()Z')
            or not target['access'] & 1 or target['access'] & 0x50a
            or len(seed['original_method_roots']) != 1 or seed['deferred_UIDs']
            or seed['dispatch_rows_pruned'] or seed.get('pending_interface_targets')):
        return None
    location = VIEWS._location(stop)
    if location is None:
        return None
    frame, loc = location
    test = loc.get('operation') or {}
    if test.get('opcode') != 185 or loc.get('member') != TEST:
        return None
    host = loc['original']
    require(host['already_selected_Code'] and (host['UID'], test['pc']) == (frame['UID'], frame['PC'])
            and seed['original_method_roots'][0]['UID'] == target['UID']
            and seed['compiler_requests'] == D.REPLAY.requests(stop, seed), 'Inconsistent predicate evidence')
    if host['descriptor'] != '()[Ljava/lang/Object;' or host['access'] & 8:
        return None
    _, _, raw, body = B.Q.V.V._original(sources, host, selection['selected_methods'])
    if not body or body['handlers']:
        return None
    found = _loop(list(B.Q.B.IR.stream(body['bytes'])), test, raw.member)
    if found is None:
        return None
    load, read, bounds = found
    incoming = B.Q.J._interface_site(sources, selection, B.Q.V.I._cache(sources), host, raw, test)
    if (incoming['member'] != TEST or not incoming['site_selected'] or not incoming['table_selected']
            or not incoming['groups'].get(target['UID'])):
        return None
    plan = AUTO._schedule_loop_read(sources, selection, stop, incoming, host, raw, load, read, READ, max_methods)
    if plan is None or plan['deferred_UIDs'] or plan['pending_interface_targets']:
        return None
    plan.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                incoming_interface=incoming, array_loop=bounds)
    plan['compiler_requests'] = D.REPLAY.requests(stop, plan)
    require(plan['compiler_requests'][:1] == seed['compiler_requests']
            and plan['calls'][:len(seed['calls'])] == seed['calls']
            and 2 <= len(plan['compiler_requests']) <= max_methods
            and not plan['loop_companion']['execution_inferred'] and not plan['dispatch_rows_pruned'],
            'Changed predicate or incomplete iterator expansion')
    return plan


def prepare(sources, selection, runs, owner, assembly, read_class, *, argc=1, max_methods=512, namespace=None):
    result = VIEWS.prepare(sources, selection, runs, owner, assembly, read_class,
                           argc=argc, max_methods=max_methods, namespace=namespace)
    if result['kind'] != 'bytecode' or 'expansion' in result:
        return result
    batch = expand(sources, selection, result['stop'], result['request'], max_methods=max_methods)
    return result if batch is None else AUTO._expanded(result, batch, 'array-iterator', max_methods)
