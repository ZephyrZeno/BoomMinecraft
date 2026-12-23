"""Collect and verify PE dependencies of a resolved batch of original invokes.

Use the same runtime view to retain link symbols and to check the final image.
A shared receiver table can have extra rows from generated classes. Keep the
original selection unchanged for subsequent bytecode and source checks.
"""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PACKED = _load('original-packed-dispatch')
RUNTIME = _load('original-runtime-dispatch-source')
BRIDGES = _load('original-virtual-bridge-linked')
require = PACKED.require


def runtime_batch(expanded, extensions):
    """Apply only referenced extensions from the verified namespace to PACKED.expanded."""
    dispatch = expanded['dispatch']
    original = dispatch['tables']
    tables = {}
    for key, table in original.items():
        require(key == str(table['id']), 'Dispatch table key mismatch')
        if key in extensions:
            record = dict(extensions[key], original_table=table)
            table = RUNTIME.EXPANDED.runtime_table(record)
        tables[key] = table
    return dict(expanded, dispatch=dict(dispatch, tables=tables))


def required_symbols(methods, batch):
    """Collect entries, direct callees, adapters, constraints and all possible receivers."""
    callers = {m['UID'] for m in methods}
    require(callers and len(callers) == len(methods), 'Missing or duplicate method')
    symbols = {f'boom_m{uid}{suffix}' for uid in callers for suffix in ('', '_body')}
    dispatch = batch['dispatch']
    sites, tables = dispatch['sites'], dispatch['tables']
    positions = []
    for step in batch['steps']:
        require(step['caller'] in callers, 'Invoke outside method batch')
        label = step['label']
        if step['kind'] in ('selected', 'original-code'):
            require(label == f"boom_m{step['target']}", 'Incorrect direct call label')
            symbols.add(label)
        else:
            require(step['kind'] in ('virtual-dispatch', 'interface-dispatch') and label in sites,
                    'Unresolved invocation')
            positions.append({k: step[k] for k in ('caller', 'PC', 'end_PC', 'opcode', 'label')})
    require(positions == dispatch['positions'] and {p['label'] for p in positions} == sites.keys(),
            'Dispatch positions differ from resolved invocations')
    require({str(s['table']) for s in sites.values()} == tables.keys(), 'Dispatch table set mismatch')
    if sites:
        symbols.add('boom_batch_virtual_invoke')
    for label, site in sites.items():
        table = tables[str(site['table'])]
        require(label == site['label'] and table['id'] == site['table']
                and table['resolved_method'] == site['resolved_method']
                and table['interface'] is (site['opcode'] == 185), 'Dispatch identity mismatch')
        symbols.update((label, PACKED.TABLE.CONSTRAINT + label))
        for field in ('symbolic_owner', 'receiver_constraint'):
            target = site['dispatch'].get(field)
            require(target is not None, 'Missing receiver constraint')
            symbols.add(f'boom_t{target}')
    for key, table in tables.items():
        symbols.add(PACKED.TABLE.TABLE + key)
        fallback = table['array_target']
        if fallback is not None:
            symbols.add(f'boom_m{fallback}')
        symbols.update(f"boom_m{row['target']}" for row in table['rows'] if row['target'] is not None)
    return symbols


def verify(image, symbols, coff, methods, batch):
    """Check linked call instructions, every receiver row and the actual adapter code."""
    needed = required_symbols(methods, batch)
    missing = needed - symbols.keys()
    if missing:
        raise ValueError('Missing invocation symbols including ' + min(missing))
    linked = PACKED.verify_expanded(image, symbols, coff, methods, batch)
    sites = batch['dispatch']['sites']
    adapters = BRIDGES.verify(image, symbols, sites) if sites else []
    counts = {key: len(table['rows']) for key, table in batch['dispatch']['tables'].items()}
    return dict(linked, adapters=adapters, table_counts=counts, required_symbol_count=len(needed))
