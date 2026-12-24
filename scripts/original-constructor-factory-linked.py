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


def prepare(stop, namespace, record, dispatch, host, blob, selection, bindings):
    """Derive the map symbols and original call sites for a constructor factory."""
    plan, site = record['contract'], stop['site']
    target = plan['implementation_member']
    cid, label = record['type_id'], plan['binding_label']
    factory = record['methods'][1]['id']
    require(stop['verified'] and stop['contract'] == plan and site['class_id'] == host['id']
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
    if plan.get('rule') == ABI.SOURCE.F.PRIVATE_INT_RULE:
        require(ABI.SOURCE.F.integer_shape(plan), 'Invalid int constructor adapter')
        member = plan['constructor_unbox']['member']
        CALLBACK.META.M.selected_member(member, selection, set(selection['selected_function_sha256']))
        wanted.update([f"boom_m{member['method']}", f"boom_m{member['method']}_body"])
    wanted.update('boom_batch_vtable' + str(t['id']) for t in dispatch['tables'])
    wanted.update('boom_m' + str(row['target']) for t in dispatch['tables'] for row in t['appended'])
    for desc in plan['instantiated_arguments']:
        name = desc[1:-1] if desc.startswith('L') else desc
        wanted.add('boom_t' + str(bindings[name]))
    outer = _initializer(stop, namespace)
    enclosing = None
    if outer:
        p = outer['contract']
        op = p['source_instruction']
        uid = op['method']
        row = dict(caller=uid, PC=op['pc'], end_PC=op['pc'] + 5, opcode=186,
                   label=p['binding_label'], factory=outer['methods'][1]['id'])
        enclosing = _trace(host, raw, uid, [row], p['constant'], selected[str(uid)])
        wanted.update(['boom_class' + str(host['id']), f'boom_m{uid}_body'])
    for rec in [record] + ([outer] if outer else []):
        key = str(rec['type_id'])
        wanted.update([rec['contract']['binding_label'], 'boom_class' + key, 'boom_lambda_failure_root' + key])
        for uid, name in _targets(rec):
            wanted.update([f'boom_m{uid}', f'boom_m{uid}_body', name])
    wanted.update(f"boom_m{r['UID']}_body" for r in traces)
    return dict(symbols=sorted(wanted), traces=traces, enclosing=enclosing, outer=outer, owner=host['id'])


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


def verify(image, symbols, plan, assembly, materialized, record, blob, bindings, dispatch):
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
    abi = ABI.verify(image, symbols, record, blob, bindings)
    edges = [edge for edge in report['edges'] if edge['caller'] == abi['method']]
    require(len(edges) == 1 and edges[0]['call_RVA'] == abi['constructor_call_RVA']
            and edges[0]['callee'] == 'boom_m' + str(abi['constructor'])
            and abi['constructor'] == target['method'] and len(calls) == len(report['calls']),
            'Constructor dispatch and argument flow disagree')
    if record['contract'].get('rule') == ABI.SOURCE.F.PRIVATE_INT_RULE:
        member = record['contract']['constructor_unbox']['member']
        uid = member['method']
        unbox = abi['unboxing']
        require([r['argument'] for r in unbox] == list(range(1, abi['arguments'] + 1))
                and all(r['method'] == uid and r['call_RVA'] < abi['constructor_call_RVA'] for r in unbox),
                'Missing or incorrect intValue calls before the constructor')
        abi['unbox_entry'] = ENTRY.instance_entry(image, symbols, uid, member['access'], image.frame_starts)
    return dict(verified=True, constructor_abi=abi, retained_entry=entry, initializer=outer,
                calls=calls, report=report, execution_inferred=False)
