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


def verify_string_returns(image, symbols, directory, previous, current, stop, batch, linked):
    """Match one source batch to independently verified String loads in a single PE.

    Selection can span several builds. Check each method against the selection
    before discovery and the final image, without inferring receiver execution.
    """
    location = stop['context_location']
    host, op, member = location['original'], location['operation'], location['member']
    opcode, caller = op['opcode'], host['UID']
    require(stop['verified'] and (caller, op['pc']) == (
                stop['original_Context']['UID'], stop['original_Context']['PC'])
            and opcode in (182, 185) and member['descriptor'] == '()Ljava/lang/String;',
            'Expected an observed virtual String return')
    cp = op['operand']['Constant'] if opcode == 182 else op['operand']['Interface']['constant']
    label = f"boom_batch_call_{host['ClassID']}_{cp}_{opcode}"
    site = previous['selected_dispatch_sites'].get(label)
    source = previous['selected_methods'].get(str(caller))
    require(site and source and host['Code_SHA256'] == source['code_sha256']
            and host['origin']['sha256'] == source['source_sha256']
            and site['constant'] == cp and batch['retained_tables'] == [site['table']]
            and not batch['dispatch_rows_pruned'] and not batch['calls'],
            'Changed String return site or source')
    table = previous['selected_dispatch_tables'][str(site['table'])]
    roots, literals = batch['original_method_roots'], batch['literal_returns']
    ids = [r['UID'] for r in roots]
    loads = {item['caller']: item for item in linked}
    targets = {r['target'] for r in table['rows'] if not r['error'] and r['target'] is not None}
    selected = {uid for uid in targets if str(uid) in previous['selected_methods']}
    require(ids and ids == batch['direct_method_ids'] and ids == [lit['UID'] for lit in literals]
            and len(ids) == len(loads) == len(linked) and set(ids) == set(loads)
            and set(ids) <= targets - selected and sorted(selected) == batch['already_selected_targets']
            and sorted(targets - selected - set(ids)) == batch['untouched_targets']
            and all(roots[0].get(k) == v for k, v in stop['target'].items()),
            'Incomplete or conflicting String return group')
    witnesses = []
    for root, literal in zip(roots, literals, strict=True):
        uid = root['UID']
        item = loads[uid]
        index, opcode_ldc = literal['constant'], literal['opcode']
        end = 2 if opcode_ldc == 18 else 3
        require(root['name'] == member['name'] and root['descriptor'] == member['descriptor']
                and root['Code_SHA256'] == literal['Code_SHA256']
                and root['ClassID'] == literal['caller_class'] == item['class_id']
                and opcode_ldc in (18, 19) and 0 < index < (256 if opcode_ldc == 18 else 65536)
                and item['constant'] == index and item['utf16'] == literal['utf16']
                and item['PC'] == 0 and item['end_PC'] == end and root['Code_length'] == end + 1
                and item['emitted_PCs'] == [0, end],
                'Linked String load or return differs from original Code')
        receivers = [r['receiver'] for r in table['rows'] if not r['error'] and r['target'] == uid]
        witnesses.append(dict(UID=uid, caller=caller, PC=op['pc'], label=label,
                              table=site['table'], receivers=receivers))
    plan = dict(batch, observed_uid=stop['target']['UID'], invocation_opcode=opcode,
                witnesses=witnesses, receiver_pruning=False, direct_call_substitution=False)
    result = verify(image, symbols, directory, previous, current, plan)
    return dict(result, witnesses=witnesses, literal_count=len(loads))
