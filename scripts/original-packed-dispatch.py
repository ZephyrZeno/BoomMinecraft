"""Reconstruct all virtual and interface calls in a fully emitted method batch.

The adapter writer reports only newly needed entry points. An already linked
adapter can also be called by a new body, including at repeated offsets. Use
the original instructions to enumerate both groups before checking the PE.
"""
import importlib.util
import re
import struct
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SOURCE = _load('original-call-adapter-selection')
CALLS = _load('original-method-call-plan')
STEPS = _load('original-method-steps-linked')
PACKED = _load('original-packed-calls')
LINK = _load('original-dispatch-adapters-linked')
TABLE = _load('original-mixed-dispatch-source')
require = PACKED.require


def _positions(methods):
    """Walk Code independently of the proposed bindings and adapter selection."""
    result = []
    for m in methods:
        instructions = list(SOURCE.T.C.I.stream(bytes.fromhex(m['Code_hex'])))
        require([op['pc'] for op in instructions] == m['emitted_PCs'], 'Complete method emission required')
        for op in instructions:
            opcode = op['opcode']
            if opcode not in (182, 185):
                continue
            operand = op['operand']
            cp = operand['Interface']['constant'] if opcode == 185 else operand['Constant']
            label = f"boom_batch_call_{m['Class']}_{cp}_{opcode}"
            result.append(dict(caller=m['UID'], PC=op['pc'], end_PC=op['next'], opcode=opcode, label=label))
    return result


def plan(methods, previous, current, additions, new_positions):
    """Partition original dispatch calls without changing the selected receiver sets."""
    return _partition(methods, previous, current, additions, new_positions, _positions(methods))


def _partition(methods, previous, current, additions, new_positions, positions):
    names = {p['label'] for p in positions}
    require(names, 'No virtual or interface calls')
    bound, replayed = SOURCE.requests(methods, sorted(names))
    require(replayed == positions, 'Call positions differ from original instructions')
    old_sites = previous['selected_dispatch_sites']
    new_sites = additions.get('selected_dispatch_sites', {})
    old_tables = previous['selected_dispatch_tables']
    new_tables = additions.get('selected_dispatch_tables', {})
    require(names - old_sites.keys() == new_sites.keys(), 'New adapter set differs from original calls')

    def position(row):
        return row['caller'], row['PC']

    fresh = [p for p in positions if p['label'] in new_sites]
    require(sorted(fresh, key=position) == sorted(new_positions, key=position),
            'Missing or repeated new adapter position')
    sites, tables = {}, {}
    for label, match in bound.items():
        site = (new_sites if label in new_sites else old_sites)[label]
        identity = match['identity']
        require(site == current['selected_dispatch_sites'].get(label) and site['label'] == label
                and site['diagnostic'] is None and 'dispatch' in identity
                and all(site.get(k) == v for k, v in identity.items())
                and site['class_sha256'] == match['class_sha256']
                and match['callers'] <= set(site['caller_methods']), 'Unqualified virtual dispatch site')
        key = str(site['table'])
        table = current['selected_dispatch_tables'].get(key)
        require(table is not None and table == (old_tables if key in old_tables else new_tables).get(key)
                and table['id'] == site['table'] and table['diagnostic'] is None
                and table['resolved_method'] == site['resolved_method']
                and table['interface'] is (site['opcode'] == 185), 'Dispatch table identity or rows changed')
        sites[label] = site
        tables[key] = table
    require(tables.keys() - old_tables.keys() == new_tables.keys(), 'Unreferenced or redefined table')
    return dict(positions=positions, sites=sites, tables=tables, new_calls=len(fresh),
                reused_calls=len(positions) - len(fresh))


def verify(image, symbols, coff, methods, dispatch):
    """Check every occurrence, adapter, constraint and receiver in the linked program."""
    calls = PACKED.bind(image, symbols, coff, methods, dispatch['positions'])
    checked = LINK.verify(image, symbols, calls, dispatch['sites'])
    summary = TABLE.verify_linked(image, symbols, dispatch['tables'], dispatch['sites'])
    require(checked['calls'] == dispatch['new_calls'] + dispatch['reused_calls'],
            'Incomplete linked dispatch coverage')
    return dict(verified=True, calls=calls, checked_calls=checked, summary=summary,
                new_calls=dispatch['new_calls'], reused_calls=dispatch['reused_calls'], execution_inferred=False)


def expanded(sources, request, methods, previous, current, additions, new_positions):
    """Separate direct calls only after member resolution against the original classes."""
    labels = {b['label'] for m in methods for b in m['bindings'] if b['kind'] == 'virtual_dispatch'}
    sites = {name: current['selected_dispatch_sites'][name] for name in labels}
    paths = CALLS.expanded(sources, request, methods, sites, previous['selected_methods'],
                           additions['selected_methods'])
    steps = [step for m in methods for step in paths[m['UID']]]
    dynamic = [step for step in steps if step['kind'] in ('interface-dispatch', 'virtual-dispatch')]
    positions = [{k: step[k] for k in ('caller', 'PC', 'end_PC', 'opcode', 'label')} for step in dynamic]
    if positions:
        dispatch = _partition(methods, previous, current, additions, new_positions, positions)
    else:
        require(not new_positions and all(not additions.get(key) and previous[key] == current[key]
                                          for key in ('selected_dispatch_sites', 'selected_dispatch_tables')),
                'Dispatch additions or changes in direct-only batch')
        dispatch = _direct_only(methods, steps)
    require(labels == dispatch['sites'].keys(), 'Unused dispatch binding')
    for step in steps:
        if step['kind'] in ('selected', 'original-code'):
            key = str(step['target'])
            source = previous if step['kind'] == 'selected' else additions
            require(source['selected_methods'][key] == current['selected_methods'].get(key),
                    'Changed direct method selection')
    return dict(dispatch=dispatch, steps=steps)


def _check_targets(image, symbols, coff, calls):
    """Match each invoke to its object bytes, including local calls resolved by ML64."""
    relocations = {}
    for sid, section in coff.sections.items():
        if not section['flags'] & 0x20000000:
            continue
        for pos, kind, width, sym in coff.relocations(section):
            if re.fullmatch(r'boom_m[0-9]+|boom_batch_call_[0-9]+_[0-9]+_[0-9]+', sym[0]):
                require(kind == width == 4 and (sid, pos) not in relocations, 'Invalid method relocation')
                relocations[sid, pos] = sym[0]

    local = []
    seen = set()
    for call in calls:
        body = f"boom_m{call['caller']}_body"
        name, offset, sid, *_ = coff.public[body]
        section = coff.sections[sid]
        base = symbols[body] - offset
        addr, target = call['call_RVA'], call['label']
        at = addr - base
        require(name == body and addr >= symbols[body] and section['flags'] & 0x20000000
                and 0 <= at <= section['size'] - 5 and (sid, at) not in seen,
                'Call outside object code or repeated')
        seen.add((sid, at))
        raw = coff.bytes(section, at, 5)
        linked = image.at(addr, 5)
        require(raw[0] == linked[0] == 0xe8
                and addr + 5 + struct.unpack_from('<i', linked, 1)[0] == symbols[target],
                'Linked invoke differs from resolved target')
        symbol = relocations.pop((sid, at + 1), None)
        if symbol is not None:
            require(symbol == target and raw[1:] == bytes(4), 'Wrong method relocation or addend')
        else:
            # A call to a peer in this code section has no external relocation.
            entry = coff.public.get(target)
            require(call['kind'] == 'original-code' and entry and entry[0] == target and entry[2] == sid
                    and 0 <= entry[1] < section['size'] and symbols[target] == base + entry[1]
                    and raw == linked, 'Unproven local method call')
            local.append(addr)
    require(not relocations, 'Unclaimed method relocation')
    return local


def _direct_only(methods, steps):
    """Confirm the entire original invoke sequence before skipping adapter checks."""
    expected = []
    for method in methods:
        code = bytes.fromhex(method['Code_hex'])
        ops = list(SOURCE.T.C.I.stream(code))
        require([op['pc'] for op in ops] == method['emitted_PCs'], 'Incomplete method trace')
        require(not any(b['kind'] == 'virtual_dispatch' for b in method['bindings']),
                'Unexpected dispatch binding')
        for op in ops:
            if 182 <= op['opcode'] <= 186:
                pc = op['pc']
                expected.append((method['UID'], pc, op['next'], op['opcode'],
                                 int.from_bytes(code[pc + 1:pc + 3], 'big')))
    require(steps and all(s['kind'] in ('selected', 'original-code')
                          and s['label'] == f"boom_m{s['target']}" for s in steps),
            'Expected resolved direct calls')
    require(expected == [(s['caller'], s['PC'], s['end_PC'], s['opcode'], s['constant']) for s in steps],
            'Direct call trace differs from original invokes')
    return dict(positions=[], sites={}, tables={}, new_calls=0, reused_calls=0)


def _linked_steps(image, symbols, frames, methods, steps, assembly):
    materialized = dict(runtime_functions=frames)
    if assembly is None:
        return CALLS.DISPATCH.verify(image, symbols, materialized, steps)
    # PC zero can also match a frame clear. Use the declared slot and the
    # complete trace from each caller, keeping calls in the original plan order.
    grouped = {}
    for step in steps:
        grouped.setdefault(step['caller'], []).append(step)
    by_uid = {method['UID']: method for method in methods}
    require(len(by_uid) == len(methods) and grouped.keys() <= by_uid.keys(), 'Unknown or duplicate caller')
    matched = {}
    for uid, group in grouped.items():
        for row in STEPS.verify(image, symbols, materialized, by_uid[uid], assembly, group):
            matched[uid, row['PC']] = row
    require(steps and len(steps) == len(matched) == len({r['call_RVA'] for r in matched.values()}),
            'Overlapping packed calls')
    return [matched[row['caller'], row['PC']] for row in steps]


def verify_expanded(image, symbols, coff, methods, batch, *, assembly=None):
    """Check the PC intervals in the linked frames and all dispatch and direct targets."""
    if batch['dispatch']['positions']:
        result = verify(image, symbols, coff, methods, batch['dispatch'])
    else:
        require(batch['dispatch'] == _direct_only(methods, batch['steps']), 'Unexpected adapter metadata')
        result = dict(verified=True, calls=[], new_calls=0, reused_calls=0, execution_inferred=False,
                      checked_calls=dict(verified=True, calls=0, adapters={}, helper_RVA=None,
                                         execution_inferred=False),
                      summary=dict(tables=0, sites=0, rows=0))
    starts = {symbols[f"boom_m{m['UID']}_body"] for m in methods}
    frames = [frame for frame in image.frames if frame[0] in starts]
    calls = _linked_steps(image, symbols, frames, methods, batch['steps'], assembly)
    adapters = {(r['caller'], r['PC']): r['call_RVA'] for r in result['calls']}
    dynamic = {(r['caller'], r['PC']): r['call_RVA'] for r in calls
               if r['kind'] in ('interface-dispatch', 'virtual-dispatch')}
    require(adapters == dynamic, 'Linked adapter lies outside the original invoke interval')
    local = _check_targets(image, symbols, coff, calls)
    direct = [r for r in calls if r['kind'] in ('selected', 'original-code')]
    require(len(direct) + len(dynamic) == len(batch['steps']), 'Incomplete mixed call coverage')
    return dict(result, direct=direct, local_calls=local)
