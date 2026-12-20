"""Build pending x64 interface and virtual call adapters from verified dispatch sources."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SOURCE = _load('original-dispatch-data-source')
IR = _load('verify-translation-ir')
DISPATCH = _load('original-dispatch-batch')
require = SOURCE.require
ADAPTER = re.compile(r'boom_batch_call_[0-9]+_[0-9]+_(?:182|185)')


def _sites(request):
    """A direct walk records interface calls separately from expanded virtual sites."""
    sites = {}
    for row in request['virtual_sites']:
        key = row['caller'], row['PC']
        require(key not in sites, 'Repeated virtual position')
        sites[key] = row
    interfaces = set()
    for row in request.get('verified_interface_calls', ()):
        key = row['caller'], row['PC']
        require(key not in interfaces and row['site'].endswith('_185') and 'groups' in row,
                'Invalid or repeated interface position')
        interfaces.add(key)
        if key in sites:
            require(sites[key] == {k: v for k, v in row.items() if k != 'groups'},
                    'Virtual and interface records differ')
        sites[key] = row
    return sites.values()


def callers(request, replay, machine):
    """A shared CP entry may occur at several PCs or in several methods of the same class."""
    require(all(r['verified'] and not r['linked'] and not r['executed']
                and r['actual_build'] == replay['actual_build'] and r['actual_PE'] == replay['actual_PE']
                for r in (request, replay, machine)) and machine['complete_COFF_equal']
            and not request['dispatch_rows_pruned'] and not replay['failed_methods'],
            'Verified unlinked batch against a single image required')
    methods = {r['UID']: r for r in replay['original_methods']}
    units = {r['UID']: r for r in machine['units']}
    ids = [r['method_id'] for r in request['compiler_requests']]
    require(methods.keys() == units.keys() == set(ids)
            and len(methods) == len(replay['original_methods']) == len(machine['units']) == len(ids),
            'Inconsistent original method inventory')
    pending = {s for s in machine['absent_imports'] if ADAPTER.fullmatch(s)}
    expected, found, instructions = set(), set(), {}
    positions = set()
    for uid, unit in units.items():
        require(unit['complete_COFF_equal'], 'Missing independent assembly comparison')
        expected.update((uid, name) for name in unit['imports'] if name in pending)
    grouped = {}
    for record in _sites(request):
        label = record['site']
        if label not in pending:
            continue
        uid, pc = record['caller'], record['PC']
        require(uid in methods and (uid, label) in expected and (uid, pc) not in found
                and not record['site_selected'], 'Unproven or duplicate adapter import')
        method = methods[uid]
        if uid not in instructions:
            code = bytes.fromhex(method['Code_hex'])
            ops = list(IR.stream(code))
            require(sha256(code).hexdigest() == method['Code_SHA256']
                    and [op['pc'] for op in ops] == method['emitted_PCs'], 'Original PC trace differs')
            instructions[uid] = {op['pc']: op for op in ops}
            for op in ops:
                opcode = op['opcode']
                if opcode in (182, 185):
                    cp = int.from_bytes(code[op['pc']+1:op['pc']+3], 'big')
                    if f"boom_batch_call_{method['Class']}_{cp}_{opcode}" in pending:
                        positions.add((uid, op['pc']))
        op = instructions[uid].get(pc)
        require(op and op['opcode'] in (182, 185), 'Missing original dispatch instruction')
        opcode = op['opcode']
        cp = op['operand']['Interface']['constant'] if opcode == 185 else op['operand']['Constant']
        require(label == f"boom_batch_call_{method['Class']}_{cp}_{opcode}",
                'Different original dispatch operand')
        found.add((uid, pc))
        grouped.setdefault(label, []).append(record)
    require(pending and grouped.keys() == pending and found == positions
            and {(r['caller'], label) for label, rows in grouped.items() for r in rows} == expected,
            'Dispatch import coverage differs')
    return grouped


def project(contract, selection, request, replay, machine, *, checked):
    """Emit only the call procedures and their constraints. Table installation is a separate step."""
    require(checked(contract['index']) == Path(contract['index']['path']), 'Different dispatch index')
    cache = SOURCE.B.Sources()
    reader = SOURCE.D.Dispatch(contract, cache)
    grouped = callers(request, replay, machine)
    methods = {r['UID']: r for r in replay['original_methods']}
    inputs = {contract['index']['path']: contract['index']}
    sites, tables, retained = {}, {}, []
    code, data, types = [], [], set()
    for label, records in sorted(grouped.items()):
        site = reader.site(label)
        tid = site['table']
        key = str(tid)
        if key not in tables:
            table = reader.table(tid)
            old = selection['selected_dispatch_tables'].get(key)
            require(table['id'] == tid and (old is None or old == table),
                    'Changed or incomplete installed dispatch table')
            if old is not None:
                retained.append(tid)
            tables[key] = table
        table = tables[key]
        require(label not in selection['selected_dispatch_sites'] and site['label'] == label
                and site['resolved_method'] == table['resolved_method']
                and site['dispatch']['interface'] == table['interface'] == (site['opcode'] == 185),
                'Installed site or mismatched dispatch table')
        groups = {}
        if table['interface']:
            for row in table['rows']:
                if row['target'] is not None:
                    groups.setdefault(str(row['target']), []).append(row['receiver'])
        for record in records:
            uid = record['caller']
            method = methods[uid]
            if 'groups' in record:
                provided = record['groups']
                require(table['interface'] and len(provided) == len(groups)
                        and {str(k): v for k, v in provided.items()} == groups,
                        'Incomplete interface receiver groups')
            require(record['table'] == tid and record['table_selected'] == (tid in retained)
                    and uid in site['caller_methods'] and method['Class'] == site['caller_class']
                    and method['Class_SHA256'] == site['class_sha256']
                    and site['descriptor'] == record['member']['descriptor']
                    and record['error_rows'] == [r for r in table['rows'] if r['target'] is None]
                    and label == f"boom_batch_call_{site['caller_class']}_{site['constant']}_{site['opcode']}",
                    'Dispatch request differs from complete site record')
        ref = contract['units'][site['assembly_unit']]['assembly']
        if ref['path'] not in inputs:
            checked(ref)
            inputs[ref['path']] = ref
        require(ref == inputs[ref['path']], 'Conflicting dispatch unit identities')
        proc = cache.function(Path(ref['path']), label)
        constraint = 'boom_batch_vconstraints_' + label
        expected = [label + ' PROC', f' lea r8,boom_batch_vtable{tid}',
                    ' lea r9,' + constraint, ' jmp boom_batch_virtual_invoke', label + ' ENDP']
        require(proc.splitlines() == expected, 'Different original dispatch adapter')
        fragment = SOURCE.D.constraint_source(site)
        require(reader.fragment(site, fragment) == fragment, 'Different receiver constraint data')
        code.append(proc)
        data.append(fragment.replace(constraint + ' ', 'PUBLIC ' + constraint + '\n' + constraint + ' ', 1))
        types.update('boom_t' + str(site['dispatch'][k]) for k in ('symbolic_owner', 'receiver_constraint'))
        sites[label] = site
    for ref in inputs.values():
        checked(ref)
    constraints = sorted('boom_batch_vconstraints_' + label for label in sites)
    addresses = sorted(set(constraints) | {'boom_batch_vtable' + k for k in tables})

    def header(names):
        return 'option casemap:none\n' + ''.join(f'EXTERN {name}:BYTE\n' for name in names)

    assembly = header(addresses) + 'EXTERN boom_batch_virtual_invoke:PROC\n.code\n' + '\n'.join(code) + '\nEND\n'
    rodata = header(sorted(types)) + '\n'.join(data) + '\nEND\n'
    return dict(verified=True, sites=sites, tables=tables, retained_tables=sorted(retained),
                calls=sum(map(len, grouped.values())), assembly=assembly, constraints=rodata,
                exports=sorted(sites), imports=sorted(addresses + ['boom_batch_virtual_invoke']),
                data_exports=constraints, data_imports=sorted(types), inputs=list(inputs.values()),
                receiver_pruning=False, linked=False, executed=False, full_game_ready=False)



def project_tables(sources, selection, projection, prefix, namespace, *, checked):
    """Reuse installed tables and assemble each new table with all its verified receivers."""
    require(projection['verified'] and not projection['receiver_pruning'] and not projection['linked']
            and not projection['executed'], 'Unlinked complete adapter projection required')
    contract = sources.summary['dispatch']
    refs = {r['path']: r for r in projection['inputs']}
    require(refs.get(contract['index']['path']) == contract['index'], 'Different dispatch index')
    for ref in refs.values():
        checked(ref)
    sites, tables = projection['sites'], projection['tables']
    cache = SOURCE.B.Sources()
    reader = SOURCE.D.Dispatch(contract, cache)
    require(sites and set(sites) == set(projection['exports'])
            and {str(s['table']) for s in sites.values()} == tables.keys()
            and all(reader.site(k) == v for k, v in sites.items()), 'Incomplete dispatch site coverage')
    new, retained = {}, []
    fragments, targets = [], set()
    for key, table in sorted(tables.items()):
        require(str(table['id']) == key and reader.table(table['id']) == table,
                'Different original receiver table')
        if key in selection['selected_dispatch_tables']:
            require(selection['selected_dispatch_tables'][key] == table, 'Stale retained dispatch table')
            retained.append(table['id'])
            continue
        ref = contract['units'][table['assembly_unit']]['assembly']
        if ref['path'] not in refs:
            checked(ref)
            refs[ref['path']] = ref
        require(refs[ref['path']] == ref, 'Changed original table source')
        fragment = SOURCE.D.table_source(table)
        require(reader.fragment(table, fragment) == fragment, 'Different table assembly')
        fragments.append(fragment)
        targets.update(row['target'] for row in table['rows'] if row['target'] is not None)
        if table['array_target'] is not None:
            targets.add(table['array_target'])
        new[key] = table
    require(sorted(retained) == projection['retained_tables'], 'Different installed dispatch inventory')
    imports = sorted('boom_m' + str(uid) for uid in targets)
    header = 'option casemap:none\n' + ''.join(f'EXTERN {name}:BYTE\n' for name in imports)
    base = dict(assembly=header + '\n'.join(fragments) + '\nEND\n' if new else None,
                imports=imports, generated_receiver_count=0)
    extensions, inputs = DISPATCH._new_interfaces(sources, new, sites, prefix, namespace)
    if extensions:
        base = DISPATCH._emit_interfaces(base, new, extensions)
    for ref in inputs:
        require(refs.setdefault(ref['path'], ref) == ref, 'Conflicting generated receiver source')
    for ref in refs.values():
        checked(ref)
    return dict(base, verified=True, exports=sorted('boom_batch_vtable' + k for k in new),
                new_tables=sorted(map(int, new)), retained_tables=sorted(retained),
                original_rows=sum(len(t['rows']) for t in new.values()), extensions=extensions,
                inputs=list(refs.values()), receiver_pruning=False, linked=False, executed=False,
                full_game_ready=False)
