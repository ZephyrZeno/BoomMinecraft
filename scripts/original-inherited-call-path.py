"""Check every call in original methods mixing inherited virtual and super calls."""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SUPER = _load('original-inherited-super-calls')
VIRTUAL = _load('original-dispatch-callers-linked')
require = SUPER.require


def qualify(sources, previous, selected, batch, methods, read_assembly):
    """Use the pre-translation hierarchy and the selected post-translation bindings.

    Keep repeated constant-pool references separate by bytecode position.
    This check is limited to batches whose only calls are inherited invokevirtual
    and invokespecial. A different invocation needs its own qualification.
    """
    callers = {root['UID'] for root in batch['original_method_roots']}
    require(callers == {m['UID'] for m in methods} and len(methods) == len(callers),
            'Compiler output differs from the original caller set')
    require(not previous['dispatch_rows_pruned'] and not selected['dispatch_rows_pruned'],
            'Complete receiver sets required')
    expected = {}
    for method in methods:
        uid = method['UID']
        for op in SUPER.B.IR.stream(bytes.fromhex(method['Code_hex'])):
            if 182 <= op['opcode'] <= 186:
                require(op['opcode'] in (182, 183), 'Unexpected invocation kind')
                expected[uid, op['pc']] = op['opcode']
    require(set(expected.values()) == {182, 183}, 'Mixed virtual and super calls required')
    calls = batch['calls']
    require(len(calls) == len(expected) and all(
        (c['kind'] == 'inherited-or-special-resolution' or SUPER.is_inherited_special(c))
        and expected.get((c['caller'], c['PC'])) == c['opcode'] for c in calls),
        'Invocation inventory differs from the original method bodies')
    plan = SUPER.discover(sources, previous, batch)
    direct = SUPER.qualify(plan, methods, read_assembly)
    for row in direct:
        target = selected['selected_methods'].get(str(row['target']))
        require(target and target['class_id'] == row['chain'][-1]['class_id']
                and target['code_sha256'] == row['target_SHA256']
                and target['source_sha256'] == row['chain'][-1]['origin']['sha256'],
                'Inherited superclass target changed after selection')
    virtual = VIRTUAL.qualify(methods, selected, calls, sources=sources)
    steps = sorted(direct + virtual, key=lambda r: (r['caller'], r['PC']))
    require([(r['caller'], r['PC']) for r in steps] == sorted(expected),
            'Every original invocation must have one qualified call')
    return steps
