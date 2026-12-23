"""Reconstruct all virtual and interface calls in a fully emitted method batch.

The adapter writer reports only newly needed entry points. An already linked
adapter can also be called by a new body, including at repeated offsets. Use
the original instructions to enumerate both groups before checking the PE.
"""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SOURCE = _load('original-call-adapter-selection')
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
    positions = _positions(methods)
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
