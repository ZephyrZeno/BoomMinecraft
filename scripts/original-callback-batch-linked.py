"""Follow original invokes, new SAM consumers and callback factories in a linked method pack."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LINK = _load('original-linked-invocations')
INSTALL = _load('original-callback-table-install')
CALLBACK = INSTALL.LINK
PACKED = LINK.PACKED
require = LINK.require


def _factory_steps(methods, steps, sites):
    """Match the replay of every invoke to Code before separating out factory calls."""
    expected = []
    for method in methods:
        uid = method['UID']
        code = bytes.fromhex(method['Code_hex'])
        ops = list(PACKED.SOURCE.T.C.I.stream(code))
        require([op['pc'] for op in ops] == method['emitted_PCs'], 'Incomplete original method')
        for op in ops:
            pc, opcode = op['pc'], op['opcode']
            if 182 <= opcode <= 186:
                constant = int.from_bytes(code[pc + 1:pc + 3], 'big')
                expected.append((uid, pc, op['next'], opcode, constant))
                if opcode == 186:
                    require(constant and code[pc + 3:pc + 5] == bytes(2),
                            'Invalid invokedynamic operands')
    require(len(expected) == len(steps), 'Incomplete original invocation coverage')
    classes = {m['UID']: m['Class'] for m in methods}
    factories = {}
    for step, (uid, pc, end, opcode, constant) in zip(steps, expected):
        require((step['caller'], step['PC'], step['end_PC'], step['opcode']) == (uid, pc, end, opcode)
                and (step['kind'] == 'invokedynamic') == (opcode == 186), 'Unexpected invoke position or kind')
        if opcode != 186:
            require(step['constant'] == constant, 'Changed original call operand')
            continue
        label = f"boom_batch_call_{classes[uid]}_{constant}_186"
        require(step['label'] == label and step['operand'] == {'Constant': constant}
                and (uid, pc) not in factories, 'Changed or repeated factory call')
        factories[uid, pc] = (end, label)
    planned = {(s['caller'], s['PC']): (s['end_PC'], s['label']) for s in sites}
    require(factories and factories == planned and len(planned) == len(sites),
            'Callback plan differs from original factories')
    return {label for _, label in factories.values()}


def prepare(methods, batch, plan, moves):
    """Return a runtime table view and the PE symbols needed to verify this exact pack."""
    factories = _factory_steps(methods, batch['steps'], plan['sites'])
    dispatch = batch['dispatch']
    require(moves and not plan['dispatch'], 'Expected newly selected SAM tables and direct callback targets')
    INSTALL.verify(moves, plan)
    seen = set()
    for move in moves:
        table = move['table']
        key = str(table['id'])
        require(key not in seen and dispatch['tables'].get(key) == table and table['interface']
                and not table['rows'], 'Missing or repeated original SAM table')
        seen.add(key)
        consumers = [pos for pos in dispatch['positions']
                     if dispatch['sites'][pos['label']]['table'] == table['id']]
        require(consumers and consumers == move['sites'] and all(pos['opcode'] == 185 for pos in consumers),
                'Different original SAM consumer')
    tables = CALLBACK.expand_tables(dispatch['tables'], plan)
    runtime = dict(dispatch, tables=tables)
    ordinary = [s for s in batch['steps'] if s['kind'] != 'invokedynamic']
    symbols = LINK.required_symbols(methods, dict(dispatch=runtime, steps=ordinary))
    symbols.update(factories)
    for uid, target in plan['targets']:
        symbols.update((f'boom_m{uid}', f'boom_m{uid}_body', target))
    for receiver in plan['receivers']:
        symbols.update((f'boom_class{receiver}', f'boom_lambda_failure_root{receiver}'))
    for change in plan['tables']:
        symbols.add(f"boom_batch_vtable{change['id']}")
        symbols.update(f"boom_m{row['target']}" for row in change['appended'])
    return runtime, symbols


def verify(image, symbols, coff, methods, batch, plan, moves, materialized):
    """Check COFF calls and final RVAs together, without inferring execution."""
    dispatch, needed = prepare(methods, batch, plan, moves)
    require(needed <= symbols.keys(), 'Missing callback batch symbols')
    linked = PACKED.verify(image, symbols, coff, methods, dispatch)
    adapters = LINK.BRIDGES.verify(image, symbols, dispatch['sites'])
    starts = {symbols[f"boom_m{m['UID']}_body"] for m in methods}
    frames = [frame for frame in image.frames if frame[0] in starts]
    calls = PACKED.CALLS.DISPATCH.verify(image, symbols, dict(runtime_functions=frames), batch['steps'])
    matched = {(r['caller'], r['PC']): r['call_RVA'] for r in linked['calls']}
    virtual = {(r['caller'], r['PC']): r['call_RVA'] for r in calls
               if r['kind'] in ('virtual-dispatch', 'interface-dispatch')}
    require(matched == virtual, 'Adapter outside original invoke interval')
    # Sharing one object means checking its relocations once, including local calls and factories.
    local = PACKED._check_targets(image, symbols, coff, calls)
    factories = [r for r in calls if r['kind'] == 'invokedynamic']
    direct = [r for r in calls if r['kind'] in ('selected', 'original-code')]
    require(len(direct) + len(factories) + len(virtual) == len(batch['steps']),
            'Incomplete callback batch coverage')
    report = CALLBACK.verify(image, symbols, plan, factories, materialized)
    return dict(verified=True, calls=calls, direct=direct, local_calls=local, dispatch=linked,
                adapters=adapters, report=report, execution_inferred=False)
