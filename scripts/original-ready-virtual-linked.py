"""Verify a newly selected original virtual method against its existing callers in one PE."""
import importlib.util
from pathlib import Path


def _load(name):
    path = Path(__file__).with_name(name + '.py')
    spec = importlib.util.spec_from_file_location('ready_virtual_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DISPATCH = _load('original-mixed-dispatch-source')
DIRECTORY = _load('original-method-group-linked')
require = DIRECTORY.require


def verify(image, symbols, directory, previous, current, plan):
    """Join owner-call discovery to linked receiver rows and the ordinary method directory.

    Only unchanged virtual sites and tables are eligible. The original class reader
    supplies the bytecode offsets. This verifies a route through the linked image
    without claiming that a particular invocation took place.
    """
    require(plan['verified'] and plan['incoming_invocations'] and plan['original_method_roots']
            and not plan['receiver_pruning'] and not plan['direct_call_substitution'],
            'Original virtual call plan required')
    root = plan['original_method_roots'][0]
    uid, owner = root['UID'], plan['owner_id']
    key, name = str(uid), f'boom_m{uid}'
    old, new = previous['selected_methods'], current['selected_methods']
    require(root['ClassID'] == owner and key not in old and not root['already_selected_Code']
            and not root['access'] & 0x508 and name in previous['unprovided_diagnostic_symbols']
            and name not in current['unprovided_diagnostic_symbols'],
            'Expected one original instance method replacing a diagnostic')
    source = root['origin']['sha256']
    require(new.get(key) == dict(class_id=owner, name=root['name'], descriptor=root['descriptor'],
                                 source_sha256=source, code_sha256=root['Code_SHA256']),
            'Selected target differs from the original method')

    sites, tables, expected = {}, {}, set()
    for label, site in previous['selected_dispatch_sites'].items():
        if (site['caller_class'] != owner or site['opcode'] != 182 or site['resolved_method'] != uid
                or site['dispatch']['symbolic_owner'] != owner):
            continue
        callers = [c for c in site['caller_methods'] if str(c) in old]
        if not callers:
            continue
        cp = site['constant']
        require(label == site['label'] == f'boom_batch_call_{owner}_{cp}_182'
                and site['class_sha256'] == source and site['descriptor'] == root['descriptor']
                and not site['diagnostic'] and not site['dispatch']['interface']
                and site['dispatch']['resolved_owner'] == owner
                and current['selected_dispatch_sites'].get(label) == site,
                'Changed or mismatched original virtual site')
        table_key = str(site['table'])
        table = previous['selected_dispatch_tables'][table_key]
        require(current['selected_dispatch_tables'].get(table_key) == table
                and table['id'] == site['table'] and table['resolved_method'] == uid
                and any(r['target'] == uid and not r['error'] for r in table['rows']),
                'Changed receiver table or missing concrete target')
        tables[table_key], sites[label] = table, site
        expected.update((c, cp, label) for c in callers)

    observed = set()
    for call in plan['incoming_invocations']:
        caller = str(call['caller'])
        method = old.get(caller)
        require(method and new.get(caller) == method and method['class_id'] == owner
                and method['source_sha256'] == source and method['code_sha256'] == call['Code_SHA256'],
                'Original virtual caller changed')
        observed.add((call['caller'], call['CP'], call['label']))
    require(observed == expected, 'Incomplete incoming call coverage')

    dispatch = DISPATCH.verify_linked(image, symbols, tables, sites)
    entry, = DIRECTORY.verify(image, symbols, directory, [uid], new)
    for symbol in [name, name + '_body', *sites]:
        rva = symbols.get(symbol)
        require(rva and rva > 0 and image.virtual_section(rva, 1)['flags'] & 0x20000000,
                'Missing or non-executable linked method or call site')
    return dict(verified=True, dispatch=dispatch, entry=entry, executed=False)
