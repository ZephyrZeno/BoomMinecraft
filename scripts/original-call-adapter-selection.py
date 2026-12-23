"""Select dispatch, special error, array clone and concat adapters for an emitted Java batch.

Existing tables are compared in full. The caller must verify their addresses in
the native image and link the new code and data before executing the batch.
"""
from collections import Counter
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import re
from zipfile import ZipFile


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DISPATCH = _load('original-dispatch-retained-table-source')
T = DISPATCH.T
CONCAT = _load('original-concat-data-source')
FLOW = _load('original-resolution-flow')
SPECIAL = _load('original-special-call-source')
require = T.require
MAPS = ('selected_dispatch_sites', 'selected_dispatch_tables', 'selected_dispatch_data_sha256',
        'selected_String_concat_sites', 'selected_concat_data_sha256', 'selected_function_sha256',
        'selected_array_clone_contracts')
CLONE_DESC = '()Ljava/lang/Object;'
CLONE_POOL = ('boom_batch_array_clone_pool DWORD 041434C50h,1\n'
              ' QWORD OFFSET boom_heap_ptr,OFFSET boom_runtime_type_map,0\n')


def _digest(text):
    return sha256(text.encode('ascii')).hexdigest()


def _adapter_instructions(method, ops):
    """A straight-line replay can terminate at a missing class resolution.

    The resolution call has its own symbol. For methods with handlers,
    independently walk normal and exceptional edges from the original Code.
    """
    pcs = method['emitted_PCs']
    if pcs == [op['pc'] for op in ops]:
        return ops
    if method.get('original_handlers') or 'reference_maps' in method:
        return FLOW.reachable(method)[0]
    n = len(pcs)
    require(0 < n < len(ops) and pcs == [op['pc'] for op in ops[:n]]
            and method.get('original_handlers') == []
            and all(op['opcode'] in (42, 43, 44, 45, 178, 180) for op in ops[:n-1])
            and ops[n-1]['opcode'] in (178, 185), 'Incomplete caller PC sequence')
    op = ops[n-1]
    opcode, operand = op['opcode'], op['operand']
    cp = operand['Interface']['constant'] if opcode == 185 else operand['Constant']
    cid, uid = method['Class'], method['UID']
    label = f'boom_batch_missing_class_{cid}_{cp}_{opcode}'
    bindings = method['bindings']
    require(bindings and all(b['kind'] == 'missing_class_resolution' and b['implemented'] is False
                             and b['caller_class'] == cid and b['caller_method'] == uid for b in bindings)
            and any(b['constant'] == cp and b['opcode'] == opcode and b['label'] == label for b in bindings),
            'Incomplete caller lacks the original terminal resolution binding')
    return []


def _live_bindings(method, ops, active, wanted):
    """A CP entry can be invoked from both a dead tail and a reachable catch."""
    if len(ops) == len(active) or not active:
        return method['bindings']
    live = set(method['emitted_PCs'])
    labels = Counter()
    surviving = Counter()
    for op in ops:
        opcode = op['opcode']
        if opcode not in (182, 183, 185, 186):
            continue
        cp = op['operand']['Interface']['constant'] if opcode == 185 else op['operand']['Constant']
        name = f"boom_batch_call_{method['Class']}_{cp}_{opcode}"
        if name in wanted:
            labels[name] += 1
            if op['pc'] in live:
                surviving[name] += 1
    seen, examples, rows = Counter(), {}, []
    for binding in method['bindings']:
        name = binding['label']
        if name not in wanted:
            continue
        require(examples.setdefault(name, binding) == binding, 'Conflicting partial caller binding')
        seen[name] += 1
        if seen[name] <= surviving[name]:
            rows.append(binding)
    require(seen == labels, 'Partial caller binding count differs from original Code')
    return rows


def requests(methods, missing):
    """One record per new symbol with one binding for each original call PC."""
    wanted = set(missing)
    require(wanted and len(wanted) == len(missing), 'Expected distinct unresolved adapter names')
    callers, rows, positions = set(), {}, []
    for method in methods:
        uid, cid = method['UID'], method['Class']
        body = bytes.fromhex(method['Code_hex'])
        require(uid not in callers and sha256(body).hexdigest() == method['Code_SHA256'],
                'Repeated caller or changed original Code')
        callers.add(uid)
        bound = Counter()
        ops = list(T.C.I.stream(body))
        active = _adapter_instructions(method, ops)
        for item in _live_bindings(method, ops, active, wanted):
            label = item['label']
            if label not in wanted:
                continue
            op, cp = item['opcode'], item['constant']
            require(item['caller_method'] == uid and item['caller_class'] == cid
                    and op in (182, 183, 185, 186) and 0 < cp <= 65535
                    and label == f'boom_batch_call_{cid}_{cp}_{op}', 'Invalid original adapter binding')
            identity = {key: item[key] for key in ('caller_class', 'constant', 'opcode', 'descriptor')}
            if item['kind'] == 'array_clone':
                require(op == 182 and item['descriptor'] == CLONE_DESC and item['resolved_method'] is None
                        and type(item.get('array_type')) is int and item['array_type'] >= 0,
                        'Expected a typed invokevirtual array clone')
                identity['array_type'] = item['array_type']
            elif op == 183:
                require(item['kind'] == 'special_selection_error' and item.get('implemented') is False
                        and type(item.get('resolved_method')) is int and item['resolved_method'] >= 0,
                        'Invalid invokespecial error binding')
                identity['resolved_method'] = item['resolved_method']
            elif op == 186:
                require(item['kind'] == 'invokedynamic', 'Invalid dynamic adapter binding')
            else:
                require(item['kind'] == 'virtual_dispatch', 'Invalid virtual adapter binding')
                identity.update(dispatch=item['dispatch'], resolved_method=item['resolved_method'])
            row = rows.setdefault(label, dict(identity=identity, class_sha256=method['Class_SHA256'], callers=set()))
            require(row['identity'] == identity and row['class_sha256'] == method['Class_SHA256'],
                    'Conflicting uses of one constant-pool entry')
            row['callers'].add(uid)
            bound[label] += 1
        for op in active:
            opcode = op['opcode']
            if opcode not in (182, 183, 185, 186):
                continue
            cp = op['operand']['Interface']['constant'] if opcode == 185 else op['operand']['Constant']
            label = f'boom_batch_call_{cid}_{cp}_{opcode}'
            if label in wanted:
                require(bound[label] > 0, 'Invocation has no matching binding')
                bound[label] -= 1
                positions.append(dict(caller=uid, PC=op['pc'], end_PC=op['next'], opcode=opcode, label=label))
        require(not any(bound.values()), 'Extra adapter binding')
    require(rows.keys() == wanted, 'Unresolved symbol is not a call adapter')
    return rows, positions


def _indexed_sites(contract, labels, *, allow_unindexed_clones=False):
    found = {}
    with ZipFile(T.A.checked(contract['index'])) as archive:
        require(archive.namelist() == ['sites.jsonl'], 'Unexpected call site index')
        with archive.open('sites.jsonl') as stream:
            for line in stream:
                site = json.loads(line)
                name = site['label']
                if name in labels:
                    require(name not in found, 'Duplicate call site')
                    found[name] = site
    require(allow_unindexed_clones or found.keys() == labels, 'Missing call site')
    return found


def _concat_sites(contract, labels):
    return _indexed_sites(contract, labels)


def _clone_body(name, array_type):
    return (f'{name} PROC\n lea r8,boom_batch_array_clone_pool\n lea r9,boom_t{array_type}\n'
            f' jmp boom_array_clone\n{name} ENDP\n')


def _clone_sites(sources, previous, labels, inputs):
    """Reuse the original clone pool only after verifying its ABI and native implementation."""
    contract = sources.summary['array_clone']
    spec = contract['contract']
    native = Path(__file__).resolve().parents[1] / 'native/runtime/array_clone.asm'
    require((contract['abi'], contract['context_bytes']) == (1, 32)
            and (spec['pool_abi'], spec['heap_abi'], spec['runtime_map_abi']) == (1, 1, 2)
            and spec['kernel_sha256'] == sha256(native.read_bytes()).hexdigest()
            and previous.get('selected_array_clone_pool_sha256') == _digest(CLONE_POOL),
            'Array clone requires the installed pool and matching assembly kernel')
    pool = contract['units'][spec['pool_unit']]['assembly']
    require(T.A.checked(pool).read_text('ascii').count(CLONE_POOL) == 1, 'Original clone pool differs')
    inputs.extend([pool, contract['index']])
    found = _indexed_sites(contract, labels, allow_unindexed_clones=True)
    for site in found.values():
        unit = site['assembly_unit']
        require(type(unit) is int and 0 <= unit < len(contract['units']) and 'from_original_code' not in site,
                'Cached clone has no original assembly unit')
    for name in sorted(labels - found.keys()):
        found[name] = _replay_clone_site(sources, name)
    return found


def _clone_target(sources, cid, cp):
    host = sources.classes[cid]
    raw = sources.raw(host)
    require(host['id'] == cid and not host['origin'].get('generated')
            and 0 < cp < len(raw.cp) and raw.cp[cp] and raw.cp[cp][0] == 10,
            'Original array Methodref required')
    member = raw.member(cp)
    owner = member['owner']
    require(owner.startswith('[') and member['name'] == 'clone' and member['descriptor'] == CLONE_DESC
            and member['interface'] is False, 'Array clone must reference the original array class')
    array = sources.ty(host['origin']['loader'], owner)
    require(array is not None and type(array['id']) is int and array['id'] >= 0,
            'Array clone component loader differs')
    return host, raw, array['id']


def _clone_callers(host, raw, cp):
    """Scan the entire original class, including methods absent from the batch."""
    require(len(host['method_ids']) == len(raw.methods)
            and len(set(host['method_ids'])) == len(raw.methods), 'Different original clone inventory')
    for uid, method in zip(host['method_ids'], raw.methods, strict=True):
        code = raw.code(method)
        if code and any(op['opcode'] == 182 and op['operand']['Constant'] == cp
                        for op in T.C.I.stream(code['bytes'])):
            require(not method['access'] & 0x500, 'Array clone caller has no Java body')
            yield uid, method, code


def _replay_clone_site(sources, name):
    """Rebuild a clone contract when its class failed compilation before indexing."""
    match = re.fullmatch(r'boom_batch_call_(0|[1-9][0-9]*)_([1-9][0-9]*)_182', name)
    require(match is not None, 'Expected a typed array clone label')
    cid, cp = map(int, match.groups())
    require(cid <= 0xffffffff and cp <= 65535, 'Invalid array clone identity')
    try:
        host, raw, array_type = _clone_target(sources, cid, cp)
    except (KeyError, IndexError) as error:
        raise ValueError('Missing original array clone class or constant') from error
    require(raw.name == host['name'] and re.fullmatch('[0-9a-f]{64}', host['origin']['sha256']),
            'Original clone class identity required')
    callers = [uid for uid, _, _ in _clone_callers(host, raw, cp)]
    require(callers, 'No original invocation of the clone Methodref')
    return dict(label=name, caller_class=cid, class_sha256=host['origin']['sha256'], opcode=182,
                caller_methods=callers, descriptor=CLONE_DESC, array_type=array_type, constant=cp,
                assembly_unit=None, from_original_code=True)


def _verify_clone(sources, current, site, row):
    """Check the array owner through the caller loader and replay all original callers."""
    cid, cp = site['caller_class'], site['constant']
    host, raw, array_type = _clone_target(sources, cid, cp)
    require(array_type == site['array_type'] and host['origin']['sha256'] == site['class_sha256'],
            'Array clone component loader or caller differs')
    callers = []
    for uid, method, code in _clone_callers(host, raw, cp):
        callers.append(uid)
        require(current['selected_methods'].get(str(uid)) == dict(
            class_id=cid, name=method['name'], descriptor=method['descriptor'],
            code_sha256=sha256(code['bytes']).hexdigest(), source_sha256=site['class_sha256']),
            'Original array clone caller differs from the selected method')
    require(callers == site['caller_methods'] and set(callers) == row['callers'],
            'Missing or extra original array clone caller')


def clone_imports(contracts, methods, units):
    """A selected clone consumes a pool and an array type, never a receiver table."""
    if not contracts:
        return set()
    rows, _ = requests(methods, list(contracts))
    imports = {'boom_batch_array_clone_pool', 'boom_array_clone'}
    for label, site in contracts.items():
        row = rows[label]
        require('array_type' in row['identity'] and site['label'] == label
                and all(site[k] == v for k, v in row['identity'].items())
                and site['class_sha256'] == row['class_sha256']
                and site['caller_methods'] == sorted(row['callers'])
                and {u['UID'] for u in units if label in u['imports']} == row['callers'],
                'Array clone site differs from its original Code or machine callers')
        imports.add('boom_t' + str(site['array_type']))
    return imports


def _dispatch_body(name, table):
    return (f'{name} PROC\n lea r8,boom_batch_vtable{table}\n lea r9,boom_batch_vconstraints_{name}\n'
            f' jmp boom_batch_virtual_invoke\n{name} ENDP\n')


def select(sources, previous, methods, missing):
    """Extend the selection of caller methods without changing the parent or its receiver sets."""
    rows, positions = requests(methods, missing)
    require(previous['dispatch_rows_pruned'] is False, 'Complete dispatch tables required')
    current = dict(previous, **{key: previous.get(key, {}).copy() for key in MAPS})
    concat = {name for name, row in rows.items() if row['identity']['opcode'] == 186}
    clones = {name for name, row in rows.items() if 'array_type' in row['identity']}
    by_uid = {m['UID']: m for m in methods}
    special = {name: SPECIAL.replay(sources, current['selected_methods'], row, by_uid, positions, T.C.I.stream)
               for name, row in rows.items() if row['identity']['opcode'] == 183}
    dynamic, virtual = sources.summary['string_concat'], sources.summary['dispatch']
    cache = T.B.Sources()
    reader = T.D.Dispatch(virtual, cache)
    sites = _concat_sites(dynamic, concat) if concat else {}
    procedures, retained, inputs = {}, set(), []
    unit_paths = {}
    if concat:
        inputs.append(dynamic['index'])
    if clones:
        sites.update(_clone_sites(sources, previous, clones, inputs))
    if rows.keys() - concat - clones - special.keys():
        T.A.checked(virtual['index'])
        inputs.append(virtual['index'])
    for name, row in sorted(rows.items()):
        require(name not in current['selected_function_sha256']
                and name not in current['selected_dispatch_sites']
                and name not in current['selected_String_concat_sites']
                and name not in current['selected_array_clone_contracts'], 'Adapter already installed')
        if name in special:
            code = SPECIAL.body(special[name])
            procedures[name] = code
            current['selected_function_sha256'][name] = _digest(code)
            continue
        site = sites[name] if name in sites else reader.site(name)
        require((name in clones or 'diagnostic' in site) and site.get('diagnostic') is None
                and site['label'] == name
                and all(site[k] == v for k, v in row['identity'].items())
                and site['class_sha256'] == row['class_sha256']
                and row['callers'] <= set(site['caller_methods']), 'Source record differs from emitted call')
        if name in clones:
            _verify_clone(sources, current, site, row)
            current['selected_array_clone_contracts'][name] = site
            code, contract = _clone_body(name, site['array_type']), sources.summary['array_clone']
        elif name in concat:
            current['selected_String_concat_sites'][name] = site
            data, code = CONCAT.V.body(name, site['plan'], dynamic['bootstrap']['class_id'],
                                       dynamic['source_layout']).split('.code\n')
            current['selected_concat_data_sha256'][name] = _digest(data)
            contract = dynamic
        else:
            key = str(site['table'])
            table = reader.table(site['table'])
            require(str(table['id']) == key, 'Dispatch table identity differs')
            if key in previous['selected_dispatch_tables']:
                require(previous['selected_dispatch_tables'][key] == table, 'Retained receiver table changed')
                retained.add(key)
            else:
                require(current['selected_dispatch_tables'].setdefault(key, table) == table,
                        'Conflicting new receiver tables')
                current['selected_dispatch_data_sha256']['boom_batch_vtable' + key] = _digest(T.D.table_source(table))
            current['selected_dispatch_sites'][name] = site
            current['selected_dispatch_data_sha256']['boom_batch_vconstraints_' + name] = _digest(T.D.constraint_source(site))
            code, contract = _dispatch_body(name, key), virtual
        # Dispatch, concat and array clone contracts number their units independently.
        slot = site['assembly_unit']
        if name in clones and site.get('from_original_code') is True:
            require(slot is None and site == _replay_clone_site(sources, name),
                    'Replayed clone differs from the original class')
        else:
            ref = contract['units'][slot]['assembly']
            key = (id(contract), slot)
            if key not in unit_paths:
                unit_paths[key] = ref, T.A.checked(ref)
            original, path = unit_paths[key]
            require(original == ref and cache.function(path, name) == code, 'Original adapter assembly differs')
            inputs.append(ref)
        procedures[name] = code
        current['selected_function_sha256'][name] = _digest(code)
    delta = T.A.source_difference(previous, current)
    changes = delta['source_map_additions']
    dispatch_data = concat_data = None
    if changes['selected_dispatch_sites']:
        project = T.project if changes['selected_dispatch_tables'] else DISPATCH._constraints
        dispatch_data = project(sources, current, delta)
        inputs.extend(dispatch_data['inputs'])
    if concat:
        concat_data = CONCAT.project(sources, current, delta)
        inputs.extend(concat_data['inputs'])
    for ref, path in unit_paths.values():
        require(T.A.checked(ref) == path, 'Adapter assembly path changed')
    return dict(procedures=procedures, dispatch_data=dispatch_data, concat_data=concat_data, special=special,
                retained_tables=sorted(retained), positions=positions, inputs=inputs,
                additions={k: changes[k] for k in MAPS if changes[k]}, linked=False, executed=False)
