"""Link a retained Java constructor to every selected invokedynamic and its initializer."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


def _load(name):
    spec = spec_from_file_location('constructor_path_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLBACK = _load('original-callback-linked')
ABI = _load('original-reference-constructor-linked')
ROUTE = _load('original-entry-constructor-factory')
STEPS = _load('original-method-steps-linked')
ENTRY = _load('original-dispatch-entries-linked')
STATIC = _load('original-mixed-call-path')
require = CALLBACK.require


def _trace(host, raw, uid, sites, constant, selected):
    """Recover PC boundaries from the original Code, independent of the emitter."""
    require(host['method_ids'].count(uid) == 1, 'Unexpected factory caller')
    method = raw.methods[host['method_ids'].index(uid)]
    code = raw.code(method)['bytes']
    require(selected['class_id'] == host['id'] and selected['name'] == method['name']
            and selected['descriptor'] == method['descriptor']
            and selected['code_sha256'] == sha256(code).hexdigest()
            and selected['source_sha256'] == host['origin']['sha256'], 'Different selected factory caller')
    ops = list(ABI.SOURCE.C.I.stream(code))
    expected = [(op['pc'], op['next']) for op in ops if op['opcode'] == 186
                and op['operand']['Constant'] == constant]
    require(expected and expected == [(site['PC'], site['end_PC']) for site in sites]
            and all(end == pc + 5 for pc, end in expected), 'Incomplete original factory trace')
    return dict(UID=uid, emitted_PCs=[op['pc'] for op in ops], sites=sites)


def _targets(record):
    ctor, factory, bridge = (m['id'] for m in record['methods'])
    impl = record['contract']['implementation_member']['method']
    require(len({ctor, factory, bridge, impl}) == 4, 'Aliased callback and original method')
    return [[ctor, 'boom_m' + str(record['object_constructor']['method'])],
            [factory, 'boom_m' + str(ctor)], [bridge, 'boom_m' + str(impl)]]


def _initializer(stop, namespace):
    """Keep the wrapper generated for the outer lambda separate from the new factory."""
    caller = stop['caller']['original']
    info = stop.get('initializer_callback')
    if caller['name'] == '<clinit>':
        require(info is None and caller['descriptor'] == '()V' and caller['access'] & 8,
                'Invalid direct initializer')
        return None
    require(info and info['implementation'] == caller['UID'] and not info['execution_inferred'],
            'Missing retained initializer callback')
    rows = [r for r in namespace['all_normal_additions'] if r['type_id'] == info['type_id']]
    require(len(rows) == 1, 'Ambiguous retained initializer')
    outer = rows[0]
    plan = outer['contract']
    op, target = plan['source_instruction'], plan['implementation_member']
    require(plan['binding_label'] == info['label'] and plan['host']['class_id'] == caller['ClassID']
            and op == info['initializer'] and op['name'] == '<clinit>' and op['descriptor'] == '()V'
            and not plan['captures'] and plan['implementation']['reference_kind'] == 6
            and target['method'] == caller['UID'] and target['class_id'] == caller['ClassID']
            and target['code_sha256'] == caller['Code_SHA256']
            and target['access'] == caller['access'] and caller['access'] & 0x100a == 0x100a,
            'Different enclosing initializer or implementation')
    return outer


def _enclosing_trace(outer, host, raw, selected, wanted):
    plan = outer['contract']
    origin = plan['source_instruction']
    uid = origin['method']
    row = dict(caller=uid, PC=origin['pc'], end_PC=origin['pc'] + 5, opcode=186,
               label=plan['binding_label'], factory=outer['methods'][1]['id'])
    trace = _trace(host, raw, uid, [row], plan['constant'], selected[str(uid)])
    wanted.update(['boom_class' + str(host['id']), f'boom_m{uid}_body'])
    _receiver_symbols(outer, wanted)
    return trace


def _receiver_symbols(record, wanted):
    key = str(record['type_id'])
    wanted.update([record['contract']['binding_label'], 'boom_class' + key, 'boom_lambda_failure_root' + key])
    for uid, name in _targets(record):
        wanted.update([f'boom_m{uid}', f'boom_m{uid}_body', name])


def prepare(stop, namespace, record, dispatch, host, blob, selection, bindings):
    """Derive the map symbols and original call sites for a constructor factory."""
    plan, site = record['contract'], stop['site']
    target = plan['implementation_member']
    cid, label = record['type_id'], plan['binding_label']
    factory = record['methods'][1]['id']
    require(stop['verified'] and stop['contract'] == plan
            and host['origin'] == plan['host']['origin'] and host['id'] == plan['host']['class_id']
            and sha256(blob).hexdigest() == host['origin']['sha256']
            and target['name'] == '<init>' and plan['implementation']['reference_kind'] == 8
            and not plan['captures'] and not selection['dispatch_rows_pruned'],
            'Expected original zero-capture constructor')
    raw = ABI.SOURCE.C.I.Source(blob)
    require(raw.name == host['name'] and len(raw.methods) == len(host['method_ids'])
            and dispatch['receivers'] == [cid] and not dispatch['dispatch']
            and [list(t) for t in dispatch['targets']] == _targets(record),
            'Different generated constructor targets')
    helper = ROUTE.helper_site(stop, host['id'])
    if helper:
        uid = site['UID']
        require(host['method_ids'].count(uid) == 1
                and raw.methods[host['method_ids'].index(uid)]['access'] == stop['caller']['original']['access'],
                'Helper declaration differs from original Code')
    calls = {}
    for row in dispatch['sites']:
        require(row['label'] == label and row['factory'] == factory, 'Different constructor factory')
        calls.setdefault(row['caller'], []).append(dict(row, opcode=186))
    require(site['UID'] == stop['caller']['original']['UID'] and any(
        r['PC'] == site['PC'] for r in calls.get(site['UID'], ())), 'Observed constructor factory absent')
    selected = selection['selected_methods']
    traces = [_trace(host, raw, uid, sorted(rows, key=lambda r: r['PC']), plan['constant'],
                     selected[str(uid)]) for uid, rows in sorted(calls.items())]
    wanted = {'boom_heap_ptr', 'boom_runtime_type_map', 'boom_class_ensure32', 'boom_object_new',
              'boom_heap_contains', 'boom_runtime_cast', 'boom_class' + str(target['class_id']),
              'boom_layout' + str(target['class_id']), 'boom_m' + str(target['method']) + '_body'}
    if plan.get('rule') in ABI.SOURCE.F.UNBOX_RULES:
        require(ABI.SOURCE.F.conversion_shape(plan), 'Invalid constructor adapter')
        functions = set(selection['selected_function_sha256'])
        for adapter in ABI.SOURCE.F.unbox_adapters(plan):
            member = adapter['member']
            CALLBACK.META.M.selected_member(member, selection, functions)
            wanted.update([f"boom_m{member['method']}", f"boom_m{member['method']}_body"])
    wanted.update('boom_batch_vtable' + str(t['id']) for t in dispatch['tables'])
    wanted.update('boom_m' + str(row['target']) for t in dispatch['tables'] for row in t['appended'])
    for desc in plan['instantiated_arguments']:
        if desc == 'I' and plan.get('rule') == ABI.SOURCE.F.PUBLIC_INT_FUNCTION_RULE:
            require(ABI.SOURCE.F.conversion_shape(plan), 'Invalid IntFunction constructor')
            continue
        name = desc[1:-1] if desc.startswith('L') else desc
        wanted.add('boom_t' + str(bindings[name]))
    outer = None if helper else _initializer(stop, namespace)
    enclosing = _enclosing_trace(outer, host, raw, selected, wanted) if outer else None
    _receiver_symbols(record, wanted)
    wanted.update(f"boom_m{r['UID']}_body" for r in traces)
    return dict(symbols=sorted(wanted), traces=traces, enclosing=enclosing, outer=outer, owner=host['id'])


def prepare_initializers(batch, records, dispatch, classes, read_class, selection, bindings, *, namespace=None):
    """Bind every original initializer site to one generated receiver, independent of discovery order."""
    items = batch['factories']
    by_label = {item['contract']['binding_label']: item for item in items}
    receivers = [record['type_id'] for record in records]
    require(batch['verified'] and not batch['execution_inferred'] and not batch['factories_installed']
            and not batch['linked'] and not batch['executed'] and not selection['dispatch_rows_pruned']
            and len(records) > 0 and len(records) == len(items) == len(by_label)
            and items[0]['observed'] and not any(item['observed'] for item in items[1:])
            and dispatch['receivers'] == receivers == sorted(set(receivers)) and not dispatch['dispatch'],
            'Different initializer receiver group')
    targets = [edge for record in records for edge in _targets(record)]
    require(len({uid for uid, _ in targets}) == len(targets)
            and [list(t) for t in dispatch['targets']] == targets,
            'Missing, aliased or misdirected constructor target')
    sites = {site['label']: site for site in dispatch['sites']}
    require(sites.keys() == by_label.keys() and len(sites) == len(dispatch['sites'])
            and {r['contract']['binding_label'] for r in records} == sites.keys(),
            'Different initializer factory sites')
    wanted = {'boom_heap_ptr', 'boom_runtime_type_map', 'boom_class_ensure32', 'boom_object_new',
              'boom_heap_contains', 'boom_runtime_cast'}
    for uid, name in targets:
        wanted.update([f'boom_m{uid}', f'boom_m{uid}_body', name])
    bridges = [dict(receiver=r['type_id'], target=r['methods'][2]['id']) for r in records]
    require(any(table['appended'] == bridges for table in dispatch['tables']),
            'Missing constructor bridge table')
    for table in dispatch['tables']:
        require([row['receiver'] for row in table['appended']] == receivers
                and table['new_rows'] == table['old_rows'] + len(records), 'Incomplete receiver rows')
        wanted.add('boom_batch_vtable' + str(table['id']))
        wanted.update('boom_m' + str(row['target']) for row in table['appended'])
    traces, enclosing = [], []
    for record in records:
        plan, cid = record['contract'], record['type_id']
        label = plan['binding_label']
        item = by_label[label]
        host = classes[plan['host']['class_id']]
        origin = plan['source_instruction']
        target = plan['implementation_member']
        uid, pc = origin['method'], origin['pc']
        op = item['operation']
        require(plan == item['contract'] and plan['host']['origin'] == host['origin']
                and target['class_id'] == host['id'] and target['name'] == '<init>'
                and not plan['captures'] and plan['implementation']['reference_kind'] == 8
                and plan['source_instructions'] == [origin]
                and type(pc) is int and pc >= 0 and op['opcode'] == 186 and op['pc'] == pc
                and op['next'] == pc + 5 and op['operand']['Constant'] == plan['constant']
                and sites[label] == dict(caller=uid, PC=pc, end_PC=op['next'], label=label,
                                         factory=record['methods'][1]['id']),
                'Wrong original constructor initializer')
        blob = read_class(host)
        require(sha256(blob).hexdigest() == host['origin']['sha256'], 'Changed allocation class')
        raw = ABI.SOURCE.C.I.Source(blob)
        require(raw.name == host['name'] and len(raw.methods) == len(host['method_ids']),
                'Wrong allocation class inventory')
        selected = selection['selected_methods']
        trace = _trace(host, raw, uid, [dict(sites[label], opcode=186)], plan['constant'], selected[str(uid)])
        require(selected[str(uid)]['name'] == origin['name'], 'Different initializer caller')
        if origin['name'] == '<clinit>':
            require(not item.get('initializer_callback') and not item.get('callback_method'),
                    'Unexpected enclosing callback')
        else:
            caller = item.get('callback_method')
            require(namespace and caller and item.get('initializer_callback')
                    and caller['UID'] == uid and caller['ClassID'] == host['id']
                    and caller['name'] == origin['name'] and caller['descriptor'] == origin['descriptor']
                    and caller['access'] == raw.methods[host['method_ids'].index(uid)]['access']
                    and caller['Code_SHA256'] == selected[str(uid)]['code_sha256'] == origin['code_sha256']
                    and ROUTE._initializer_signature(plan), 'Different initializer implementation')
            outer = _initializer(dict(caller=dict(original=caller),
                                      initializer_callback=item['initializer_callback']), namespace)
            require(outer['type_id'] not in receivers, 'Initializer aliases a new receiver')
            path = _enclosing_trace(outer, host, raw, selected, wanted)
            enclosing.append(dict(outer=outer, enclosing=path, owner=host['id']))
        traces.append(trace)
        wanted.update([label, f'boom_class{cid}', f'boom_lambda_failure_root{cid}', f'boom_m{uid}_body',
                       'boom_class' + str(host['id']), 'boom_layout' + str(host['id']),
                       'boom_m' + str(target['method']) + '_body'])
        for desc in plan['instantiated_arguments']:
            name = desc[1:-1] if desc.startswith('L') else desc
            wanted.add('boom_t' + str(bindings[str(cid)][name]))
    require(not enclosing or len({row['outer']['type_id'] for row in enclosing}) == len(records),
            'Missing or repeated enclosing initializer')
    return dict(symbols=sorted(wanted), receivers=receivers, traces=traces, enclosing=enclosing,
                observed_label=items[0]['contract']['binding_label'], execution_inferred=False)


def verify_initializers(image, symbols, plan, assembly, materialized, records, read_class, bindings, dispatch,
                        *, coff_pair=None):
    """Verify one shared machine object and each constructor's argument path in the linked image."""
    require(records and all(name in symbols for name in plan['symbols'])
            and plan['receivers'] == dispatch['receivers'] == [r['type_id'] for r in records],
            'Incomplete constructor batch symbol map')
    if coff_pair is not None:
        require(len(coff_pair) == 2 and coff_pair[0] is not coff_pair[1],
                'Expected two independent shared constructor objects')
    frames = dict(runtime_functions=image.frames)
    parents = plan.get('enclosing', [])
    nested = [r for r in records if r['contract']['source_instruction']['name'] != '<clinit>']
    require(len(nested) == len(parents) and all(
        path['owner'] == r['contract']['host']['class_id']
        and path['outer']['contract']['implementation_member']['method'] == r['contract']['source_instruction']['method']
        for path, r in zip(parents, nested)), 'Missing or mismatched enclosing initializer')
    enclosing = [_verify_outer(image, symbols, path, frames, assembly) for path in parents]
    calls = []
    for trace in plan['traces']:
        calls.extend(STEPS.verify(image, symbols, frames, trace, assembly[trace['UID']], trace['sites']))
    report = CALLBACK.verify(image, symbols, dispatch, calls, materialized)
    require(len(records) == len(plan['traces']) == len(calls) == len(report['calls'])
            and len(report['receiver_rows']) == len(records) * len(dispatch['tables']),
            'Incomplete linked initializer coverage')
    edges = {r['caller']: r for r in report['edges']}
    require(len(edges) == len(report['edges']) == 3 * len(records), 'Missing or repeated callback edge')
    paths = []
    for record in records:
        blob = read_class(record)
        require(sha256(blob).hexdigest() == record['class_file']['digest']['sha256'],
                'Changed generated initializer class')
        target = record['contract']['implementation_member']
        entry = ENTRY.instance_entry(image, symbols, target['method'], target['access'], image.frame_starts)
        abi = ABI.verify(image, symbols, record, blob, bindings[str(record['type_id'])], coff_pair=coff_pair)
        edge = edges.get(abi['method'])
        require(abi['method'] == record['methods'][2]['id']
                and edge and edge['call_RVA'] == abi['constructor_call_RVA']
                and edge['callee'] == 'boom_m' + str(abi['constructor']) and abi['constructor'] == target['method'],
                'Initializer target and argument flow disagree')
        paths.append(dict(receiver=record['type_id'], constructor_abi=abi, retained_entry=entry))
    return dict(verified=True, calls=calls, report=report, constructors=paths, enclosing=enclosing,
                execution_inferred=False)


def _verify_outer(image, symbols, plan, frames, assembly):
    outer, trace = plan['outer'], plan['enclosing']
    if outer is None:
        return None
    linked = STEPS.verify(image, symbols, frames, trace, assembly[trace['UID']], trace['sites'])
    cid = outer['type_id']
    # Only these four frames belong to the retained class in the larger shared object.
    initializer = struct.unpack('<Q', image.at(symbols[f'boom_class{cid}'] + 16, 8))[0] - image.base
    targets = _targets(outer)
    starts = {symbols[f'boom_m{uid}_body'] for uid, _ in targets} | {initializer}
    subset = [f for f in frames['runtime_functions'] if f[0] in starts]
    report = CALLBACK.LINK.verify_generated(image, symbols, [cid], linked, targets,
                                            dict(runtime_functions=subset))
    uid = outer['contract']['implementation_member']['method']
    starts = {symbols[f'boom_m{uid}'], symbols[f'boom_m{uid}_body']}
    ends = {a: b for a, b, _ in frames['runtime_functions'] if a in starts}
    static = STATIC.static_entry(image, symbols, ends, dict(target=uid, owner=plan['owner'],
                                                            label=f'boom_m{uid}'))
    return dict(report, static_entry=static)


def verify(image, symbols, plan, assembly, materialized, record, blob, bindings, dispatch, *, coff_pair=None):
    """Follow the actual calls through the Java entry, including any retained outer lambda."""
    require(all(name in symbols for name in plan['symbols']), 'Incomplete constructor symbol map')
    require(sha256(blob).hexdigest() == record['class_file']['digest']['sha256'],
            'Changed generated constructor class')
    frames = dict(runtime_functions=image.frames)
    outer = _verify_outer(image, symbols, plan, frames, assembly)
    calls = []
    for trace in plan['traces']:
        calls.extend(STEPS.verify(image, symbols, frames, trace, assembly[trace['UID']], trace['sites']))
    target = record['contract']['implementation_member']
    entry = ENTRY.instance_entry(image, symbols, target['method'], target['access'], image.frame_starts)
    report = CALLBACK.verify(image, symbols, dispatch, calls, materialized)
    abi = ABI.verify(image, symbols, record, blob, bindings, coff_pair=coff_pair)
    edges = [edge for edge in report['edges'] if edge['caller'] == abi['method']]
    require(len(edges) == 1 and edges[0]['call_RVA'] == abi['constructor_call_RVA']
            and edges[0]['callee'] == 'boom_m' + str(abi['constructor'])
            and abi['constructor'] == target['method'] and len(calls) == len(report['calls']),
            'Constructor dispatch and argument flow disagree')
    if record['contract'].get('rule') in ABI.SOURCE.F.UNBOX_RULES:
        conversions = ABI.SOURCE.F.unbox_calls(record['contract'])
        unbox = abi['unboxing']
        require(abi['arguments'] == len(record['contract']['sam_arguments'])
                and [(r['argument'], r['method']) for r in unbox] ==
                    [(i, m['method']) for i, m in conversions.items()]
                and all(r['call_RVA'] < abi['constructor_call_RVA'] for r in unbox),
                'Missing or incorrect unboxing calls before the constructor')
        entries = [ENTRY.instance_entry(image, symbols, row['member']['method'], row['member']['access'],
                                        image.frame_starts)
                   for row in ABI.SOURCE.F.unbox_adapters(record['contract'])]
        if len(entries) == 1:
            abi['unbox_entry'] = entries[0]
        else:
            abi['unbox_entries'] = entries
    elif record['contract'].get('rule') == ABI.SOURCE.F.PUBLIC_INT_FUNCTION_RULE:
        require(abi['arguments'] == 1 and not abi['unboxing'] and not abi['casts'],
                'Expected direct primitive input to the constructor')
    return dict(verified=True, constructor_abi=abi, retained_entry=entry, initializer=outer,
                calls=calls, report=report, execution_inferred=False)
