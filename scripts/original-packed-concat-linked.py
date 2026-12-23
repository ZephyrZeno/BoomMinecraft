"""Check packed original invocations and StringConcatFactory sites in one linked object."""
from collections import Counter
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LINK = _load('original-linked-invocations')
CONCAT = _load('original-concat-linked')
PACKED = LINK.PACKED
require = LINK.require


def _concat_steps(methods, steps, sites):
    """Match every occurrence, including instructions reusing the same constant."""
    by_id = {m['UID']: m for m in methods}
    require(sites and len(by_id) == len(methods), 'Missing concat sites or duplicate callers')
    bindings = Counter()
    for method in methods:
        for binding in method['bindings']:
            if binding['kind'] != 'invokedynamic':
                continue
            label = binding['label']
            site = sites.get(label)
            require(site and site['label'] == label and site['diagnostic'] is None
                    and site['opcode'] == binding['opcode'] == 186
                    and site['caller_class'] == binding['caller_class'] == method['Class']
                    and site['class_sha256'] == method['Class_SHA256']
                    and binding['caller_method'] == method['UID'] in site['caller_methods']
                    and binding['constant'] == site['constant']
                    and binding['descriptor'] == site['descriptor']
                    and label == f"boom_batch_call_{method['Class']}_{site['constant']}_186",
                    'Unqualified concat binding')
            bindings[method['UID'], label] += 1

    rows, positions = [], set()
    for row in steps:
        caller, pc = row['caller'], row['PC']
        require(caller in by_id and (caller, pc) not in positions, 'Unknown or repeated invoke position')
        positions.add((caller, pc))
        label = row['label']
        if row['kind'] != 'invokedynamic':
            require(row['opcode'] != 186 and label not in sites, 'Incorrect concat call kind')
            continue
        require(bindings[caller, label] > 0, 'Missing concat binding')
        method = by_id[caller]
        code = bytes.fromhex(method['Code_hex'])
        constant = sites[label]['constant']
        require(row['opcode'] == 186 and row['operand'] == {'Constant': constant}
                and 0 < constant <= 65535 and 0 <= pc and pc in method['emitted_PCs']
                and row['end_PC'] == pc + 5 and code[pc:pc + 5] == bytes(
                    (186, constant >> 8, constant & 255, 0, 0)), 'Changed invokedynamic instruction')
        bindings[caller, label] -= 1
        rows.append(row)
    require(not any(bindings.values()) and {r['label'] for r in rows} == sites.keys(),
            'Incomplete concat call coverage')
    return rows


def verify(image, symbols, coff, methods, batch, changes, concat_data, contract):
    """Use the full replay from original-method-call-plan and a qualified dispatch partition."""
    sites = changes['selected_String_concat_sites']
    steps, dispatch = batch['steps'], batch['dispatch']
    concat = _concat_steps(methods, steps, sites)
    ordinary = [r for r in steps if r['kind'] != 'invokedynamic']
    needed = LINK.required_symbols(methods, dict(dispatch=dispatch, steps=ordinary))
    needed.update(('boom_java_concat', 'boom_heap_ptr', f"boom_layout{contract['source_layout']['class_id']}"))
    needed.update(sites)
    needed.update(label + '_pool' for label in sites)
    require(needed <= symbols.keys(), 'Missing packed invocation symbols')
    linked = PACKED.verify(image, symbols, coff, methods, dispatch)
    adapters = LINK.BRIDGES.verify(image, symbols, dispatch['sites'])
    pools = CONCAT.verify(image, symbols, concat_data, changes, contract)

    # A single pass must account for every method and adapter relocation in the object.
    starts = {symbols[f"boom_m{m['UID']}_body"] for m in methods}
    frames = [frame for frame in image.frames if frame[0] in starts]
    calls = PACKED.CALLS.DISPATCH.verify(image, symbols, dict(runtime_functions=frames), steps)
    matched = {(r['caller'], r['PC']): r['call_RVA'] for r in linked['calls']}
    virtual = {(r['caller'], r['PC']): r['call_RVA'] for r in calls
               if r['kind'] in ('virtual-dispatch', 'interface-dispatch')}
    require(matched == virtual, 'Adapter outside original invoke interval')
    direct = [r for r in calls if r['kind'] in ('selected', 'original-code')]
    dynamic = [r for r in calls if r['kind'] == 'invokedynamic']
    require(len(dynamic) == len(concat) and len(direct) + len(dynamic) + len(virtual) == len(steps),
            'Incomplete mixed invocation coverage')
    local = PACKED._check_targets(image, symbols, coff, calls)
    counts = {key: len(table['rows']) for key, table in dispatch['tables'].items()}
    return dict(linked, direct=direct, local_calls=local, concat_calls=dynamic, concat=pools,
                adapters=adapters, table_counts=counts, required_symbol_count=len(needed))
