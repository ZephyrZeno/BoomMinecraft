"""Check original virtual and interface batches against the final executable."""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'dispatch_linked', Path(__file__).with_name('original-ready-virtual-linked.py'))
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
require = V.require


def verify(image, symbols, directory, previous, current, plan):
    """Check the complete installed routes and directory for a source-verified batch.

    The original caller and PC are established by the source reader. The
    linked image supplies constraints, every receiver row and the actual code
    addresses. A verified route makes no claim about which receivers ran.
    """
    roots, witnesses = plan['original_method_roots'], plan['witnesses']
    opcode = plan.get('invocation_opcode', 182)
    require(opcode in (182, 185), 'Expected invokevirtual or invokeinterface')
    interface = opcode == 185
    ids = [r['UID'] for r in roots]
    require(plan['verified'] and plan['source_only'] and not plan['deferred_UIDs']
            and not plan['receiver_pruning'] and not plan['direct_call_substitution']
            and not plan['execution_inferred'] and not previous['dispatch_rows_pruned']
            and not current['dispatch_rows_pruned'] and ids and ids[0] == plan['observed_uid']
            and len(set(ids)) == len(ids) and ids == [w['UID'] for w in witnesses],
            'Complete unpruned original batch required')
    old, new = previous['selected_methods'], current['selected_methods']
    before = set(previous['unprovided_diagnostic_symbols'])
    after = set(current['unprovided_diagnostic_symbols'])
    sites, tables, executable = {}, {}, set()
    for root, witness in zip(roots, witnesses, strict=True):
        key = str(root['UID'])
        name = 'boom_m' + key
        require(name in before and name not in after and key not in old
                and not root['already_selected_Code'] and not root['access'] & 0x50a
                and root['name'] not in ('<init>', '<clinit>') and root['Code_SHA256']
                and new.get(key) == dict(class_id=root['ClassID'], name=root['name'],
                    descriptor=root['descriptor'], code_sha256=root['Code_SHA256'],
                    source_sha256=root['origin']['sha256']), 'Wrong original target or diagnostic')
        label, caller = witness['label'], witness['caller']
        site = previous['selected_dispatch_sites'].get(label)
        method = old.get(str(caller))
        require(site and site == current['selected_dispatch_sites'].get(label) and method
                and method == new.get(str(caller)) and method['class_id'] == site['caller_class']
                and method['source_sha256'] == site['class_sha256'] and method['code_sha256']
                and caller in site['caller_methods'] and site['opcode'] == opcode
                and label == site['label'] == f"boom_batch_call_{site['caller_class']}_{site['constant']}_{opcode}"
                and site['descriptor'] == root['descriptor'] and site['table'] == witness['table']
                and not site['diagnostic'] and site['dispatch']['interface'] is interface,
                'Changed original caller or call site')
        table_key = str(site['table'])
        table = previous['selected_dispatch_tables'].get(table_key)
        require(table and table == current['selected_dispatch_tables'].get(table_key)
                and table['id'] == site['table'] and table['resolved_method'] == site['resolved_method']
                and table.get('interface', False) is interface
                and witness['receivers'] and witness['receivers'] == [
                    r['receiver'] for r in table['rows'] if r['target'] == root['UID'] and not r['error']],
                'Changed receiver table or incomplete implementation coverage')
        tables[table_key], sites[label] = table, site
        executable.update((name, name + '_body', label))

    if interface:
        require(len(tables) == len(sites) == 1, 'Expected one retained interface site')
        table, = tables.values()
        targets = {r['target'] for r in table['rows'] if r['target'] is not None and not r['error']}
        pending = {uid for uid in targets if f'boom_m{uid}' in before}
        require(set(ids) == pending, 'Missing pending interface implementation')

    for symbol in executable:
        rva = symbols.get(symbol)
        require(rva and rva > 0 and image.virtual_section(rva, 1)['flags'] & 0x20000000,
                'Missing or non-executable linked target ' + symbol)
    dispatch = V.DISPATCH.verify_linked(image, symbols, tables, sites)
    entries = V.DIRECTORY.verify(image, symbols, directory, sorted(ids), new)
    return dict(verified=True, dispatch=dispatch, entries=entries, executed=False)
