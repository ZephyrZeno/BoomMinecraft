"""Check both sides of the AtomicReferenceArray adapters in a newly linked PE."""
import importlib.util
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location('array_link_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ACCESS = _load('original-entry-array-access')
STEPS = _load('original-method-steps-linked')
require = STEPS.require


def plan(sites):
    """Expand shared constants into distinct caller PCs without duplicating the adapter."""
    names = {'boom_heap_ptr', 'boom_heap_contains', 'boom_object_check', 'boom_class_ensure32'}
    callers = {}
    targets = set()
    for label, site in sites.items():
        target = site['target']
        mode = site['mode']['name']
        method = target['symbol']
        suffix = ACCESS._descriptor(mode)
        require(label == site['label'] == f"boom_batch_call_{site['host']}_{site['constant']}_182"
                and site['member'] == dict(owner=ACCESS.HOLDER, name=mode, interface=False,
                                           descriptor='(' + ACCESS.ARRAY + 'I' + suffix)
                and mode in ACCESS.ACCESS.MODES and target['name'] == mode and target['owner'] == ACCESS.FAMILY
                and target['descriptor'] == '(' + ACCESS.HANDLE + ACCESS.OBJECT + 'I' + suffix
                and target['access'] == 8 and method == f"boom_m{target['uid']}"
                and site['layout'] == f"boom_layout{target['class_id']}", 'Unexpected array implementation')
        require(site['occurrences'], 'Missing original array caller')
        targets.add(method)
        names.update((label, method, method + '_body', site['handle'], site['layout'],
                      f"boom_class{target['class_id']}"))
        for use in site['occurrences']:
            caller = use['caller']
            uid = caller['uid']
            # Source qualification proves the short wrapper, including its final return.
            pcs = [0, 3, 4, 7, 8, 9, 12] if mode.startswith('set') else [0, 3, 4, 7, 8, 11]
            require(caller['owner'] == ACCESS.HOST and caller['class_id'] == site['host']
                    and ACCESS.WRAPPERS.get(caller['name']) == mode and caller['descriptor'] == '(I' + suffix
                    and use['PC'] == pcs[-2] and uid not in callers, 'Unexpected array wrapper or PC')
            names.add(f'boom_m{uid}_body')
            callers[uid] = dict(pcs=pcs, call=dict(caller=uid, PC=use['PC'], end_PC=pcs[-1], label=label))
    require(callers, 'Empty array adapter inventory')
    return dict(symbols=sorted(names), callers=list(callers.values()), targets=sorted(targets))


def _frame(image, symbols, name, functions):
    start = symbols[name]
    matches = [end for begin, end, _ in functions if begin == start]
    require(len(matches) == 1 and 0 < start < matches[0], 'Missing or duplicate linked frame ' + name)
    size = matches[0] - start
    require(image.virtual_section(start, size)['flags'] & 0xa0000000 == 0x20000000,
            'Expected read-only executable code')
    return start, image.at(start, size)


def _edge(code, start, opcode, target):
    """Find one PC-relative reference to a specific current-image symbol."""
    hits = []
    at = code.find(opcode)
    while at >= 0:
        disp = at + len(opcode)
        if disp + 4 <= len(code) and start + disp + 4 + struct.unpack_from('<i', code, disp)[0] == target:
            hits.append(start + at)
        at = code.find(opcode, at + 1)
    require(len(hits) == 1, 'Missing or duplicate x64 reference')
    return hits[0]


def _adapter(code, start, symbols, site):
    edges = [('handle', '483b05', site['handle']), ('heap', '488b0d', 'boom_heap_ptr'),
             ('contains', 'e8', 'boom_heap_contains'), ('layout', '488d15', site['layout']),
             ('check', 'e8', 'boom_object_check'), ('jump', 'e9', site['target']['symbol'])]
    refs = {name: _edge(code, start, bytes.fromhex(op), symbols[target]) for name, op, target in edges}
    require(list(refs.values()) == sorted(set(refs.values())), 'Incorrect array access check order')
    pos = refs['jump'] - start
    require(code[pos - 14:pos] == bytes.fromhex('488b4c2420 488b542428 4883c438'),
            'Expected original context and argv before tail transfer')
    return refs


def verify(image, symbols, sites, assembly, callers, adapters, implementations):
    """Verify a source-qualified batch against three materialized COFF objects."""
    model = plan(sites)
    require(set(model['symbols']) <= symbols.keys(), 'Missing array access symbols')
    calls = []
    for row in model['callers']:
        call = row['call']
        method = dict(UID=call['caller'], emitted_PCs=row['pcs'])
        calls.extend(STEPS.verify(image, symbols, callers, method, assembly, [call]))
    require(len({c['call_RVA'] for c in calls}) == len(calls), 'Aliased original array calls')
    bindings = {}
    frames = implementations['runtime_functions']
    for label, site in sites.items():
        start, code = _frame(image, symbols, label, adapters['runtime_functions'])
        refs = _adapter(code, start, symbols, site)
        target = site['target']
        method = target['symbol']
        wrapper, body = _frame(image, symbols, method, frames)
        _frame(image, symbols, method + '_body', frames)
        cls = _edge(body, wrapper, bytes.fromhex('488d0d'), symbols[f"boom_class{target['class_id']}"])
        ensure = _edge(body, wrapper, b'\xe8', symbols['boom_class_ensure32'])
        invoke = _edge(body, wrapper, b'\xe8', symbols[method + '_body'])
        require(cls < ensure < invoke, 'Missing array class initialization before Java body')
        bindings[label] = dict(adapter_RVA=start, target_RVA=wrapper, target=method, references=refs,
                               ensure_RVA=ensure, call_RVA=invoke)
    require(len({r['adapter_RVA'] for r in bindings.values()}) == len(sites), 'Aliased array entries')
    return dict(calls=calls, bindings=bindings, execution_inferred=False)
