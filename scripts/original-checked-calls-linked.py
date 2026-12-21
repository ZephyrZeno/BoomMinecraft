"""Verify named checkcasts and ordinary invocations together on the original PC trace."""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location('checked_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RETAINED = _load('original-retained-invocations-linked')
STEPS = _load('original-method-steps-linked')
require = STEPS.require


def _ordered(methods, calls, casts):
    """Bind every invocation and cast once, including repeated constant-pool references."""
    by_pc = {(r['caller'], r['PC']): r for r in [*calls, *casts]}
    require(calls and casts and len(by_pc) == len(calls) + len(casts), 'Incomplete or duplicate operation')
    require(all(r['label'] == 'boom_runtime_cast' for r in casts)
            and all(r['label'] != 'boom_runtime_cast' for r in calls), 'Incorrect operation category')
    result = {}
    for method in methods:
        uid = method['UID']
        require(uid not in result, 'Duplicate checked caller')
        code = bytes.fromhex(method['Code_hex'])
        ops = list(RETAINED.BATCH.IR.stream(code))
        require([op['pc'] for op in ops] == method['emitted_PCs'], 'Different instruction trace')
        plan = []
        for op in ops:
            opcode, pc = op['opcode'], op['pc']
            require(opcode != 186, 'Dynamic calls need a bootstrap plan')
            if opcode not in (182, 183, 184, 185, 192):
                continue
            row = by_pc.pop((uid, pc), None)
            cp = int.from_bytes(code[pc + 1:pc + 3], 'big')
            require(row and row['end_PC'] == op['next'] and row['constant'] == cp,
                    'Missing operation or different constant or successor')
            if opcode == 192:
                require(row['label'] == 'boom_runtime_cast' and type(row['target_type']) is int
                        and row['target_type'] > 0, 'Invalid named checkcast')
            else:
                require(row['opcode'] == opcode, 'Different invocation opcode')
                if row['kind'] in ('selected', 'original-code'):
                    label = f"boom_m{row['target']}"
                else:
                    expected = {182: 'virtual-dispatch', 185: 'interface-dispatch'}
                    require(opcode in expected and row['kind'] == expected[opcode], 'Unsupported call binding')
                    label = f"boom_batch_call_{method['Class']}_{cp}_{opcode}"
                require(row['label'] == label, 'Different qualified call label')
            plan.append(row)
        require(plan, 'Expected a cast or invocation in every checked caller')
        result[uid] = plan
    require(not by_pc, 'Unrelated operation in checked batch')
    return result


def prepare(sources, selection, methods, calls):
    """Join a qualified call plan with casts resolved from the same original classes."""
    casts = RETAINED.cast_sites(sources, selection, methods)
    ordered = _ordered(methods, calls, casts)
    for method in methods:
        raw = sources.raw(sources.classes[method['Class']])
        for row in ordered[method['UID']]:
            if row['label'] != 'boom_runtime_cast':
                require(raw.member(row['constant']) == row['member'], 'Different original member reference')
    return casts


def verify(image, symbols, materialized, methods, assembly, calls, casts):
    """Cross-check helper arguments and all call addresses against each complete method trace."""
    ordered = _ordered(methods, calls, casts)
    checked = RETAINED.verify_casts(image, symbols, materialized, casts)
    cast_index = {(r['caller'], r['PC']): r for r in checked}
    result = []
    for method in methods:
        steps = STEPS.verify(image, symbols, materialized, method, assembly, ordered[method['UID']])
        for step in steps:
            if step['label'] == 'boom_runtime_cast':
                cast = cast_index.pop((step['caller'], step['PC']))
                require(cast == dict(step, type_RVA=symbols['boom_t' + str(step['target_type'])]),
                        'Linked cast and complete instruction trace disagree')
                result.append(cast)
            else:
                result.append(step)
    require(not cast_index and len(result) == len(calls) + len(casts), 'Incomplete linked checked calls')
    return result
