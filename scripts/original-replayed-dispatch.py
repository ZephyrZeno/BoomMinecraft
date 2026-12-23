"""Recover virtual calls from original Code when a compilation omitted callers.

Use the compiler's (resolved method, interface) table key. Keep constraints
specific to each constant pool entry. Preserve every receiver, including
unselected implementations, and leave the whole site pending in that case.
"""
from collections import defaultdict
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
from zipfile import ZipFile


def _load(name):
    spec = importlib.util.spec_from_file_location(
        'replayed_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


A = _load('original-call-adapter-selection')
X = _load('original-entry-closure')
T = A.T
require = T.require


def _key(row):
    return row['resolved_method'], row['dispatch']['interface']


def _same_package(a, b):
    return (a['origin']['loader'] == b['origin']['loader']
            and a['name'].rpartition('/')[0] == b['name'].rpartition('/')[0])


def _declared(sources, cls, signature):
    raw = sources.raw(cls)
    require(raw.name == cls['name'] and raw.access == cls['access'] and raw.parent == cls['superclass']
            and not cls['origin'].get('generated') and len(raw.methods) == len(cls['method_ids']),
            'Different virtual declaration inventory')
    matches = [(cls['id'], slot, m) for slot, m in enumerate(raw.methods)
               if (m['name'], m['descriptor']) == signature]
    require(len(matches) <= 1, 'Duplicate virtual declaration')
    return matches[0] if matches else None


def _resolve(sources, symbolic, signature):
    """Replay class lookup before choosing among maximally specific superinterfaces."""
    direct = _declared(sources, symbolic, signature)
    if direct:
        return direct
    ancestors = set(sources.types[symbolic['id']]['ancestors'])
    if symbolic['access'] & 0x200:
        root = sources.lookup('bootstrap', 'java/lang/Object')
        require(root is not None and root['id'] in ancestors, 'Missing original Object superclass')
        method = _declared(sources, root, signature)
        if method and method[2]['access'] & 9 == 1:
            return method
    else:
        cls, visited = symbolic, {symbolic['id']}
        while cls['superclass']:
            cls = sources.lookup(cls['origin']['loader'], cls['superclass'])
            require(cls is not None and cls['id'] in ancestors and cls['id'] not in visited
                    and not cls['access'] & 0x200, 'Invalid virtual superclass chain')
            visited.add(cls['id'])
            method = _declared(sources, cls, signature)
            if method:
                return method
    candidates = {}
    for cid in ancestors - {symbolic['id']}:
        cls = sources.classes[cid]
        if cls['access'] & 0x200:
            method = _declared(sources, cls, signature)
            if method and not method[2]['access'] & 10:
                candidates[cid] = method
    maximal = [cid for cid in sorted(candidates) if not any(
        cid != other and cid in sources.types[other]['ancestors'] for other in candidates)]
    require(maximal, 'Missing inherited virtual declaration')
    concrete = [cid for cid in maximal if not candidates[cid][2]['access'] & 0x400]
    # Match hierarchy::resolve_method. Conflicts are handled by receiver selection.
    return candidates[concrete[0] if len(concrete) == 1 else maximal[0]]


def _declaration(sources, row):
    d = row['dispatch']
    cid, cp = row['caller_class'], row['constant']
    owner, slot = d['resolved_owner'], d['resolved_index']
    require(all(type(i) is int and i >= 0 for i in (cid, cp, owner, slot, row['resolved_method'],
                                                    d['symbolic_owner'], d['receiver_constraint']))
            and max(cid, owner, d['symbolic_owner']) < len(sources.classes)
            and type(d['interface']) is bool and row['opcode'] == (185 if d['interface'] else 182),
            'Expected a virtual declaration and original receiver constraint')
    host = sources.classes[cid]
    raw = sources.raw(host)
    require(host['id'] == cid and not host['origin'].get('generated')
            and raw.name == host['name'] and 0 < cp < len(raw.cp) and raw.cp[cp]
            and raw.cp[cp][0] == (11 if d['interface'] else 10), 'Original virtual Methodref required')
    member = raw.member(cp)
    loader = host['origin']['loader']
    symbolic = sources.lookup(loader, member['owner'])
    require(symbolic is not None and symbolic == sources.classes[d['symbolic_owner']]
            and symbolic['id'] == d['symbolic_owner'] and symbolic['name'] == member['owner']
            and bool(symbolic['access'] & 0x200) == d['interface'] and not symbolic['access'] & 0x10
            and (symbolic['access'] & 1 or _same_package(host, symbolic))
            and member['interface'] is d['interface'] and member['descriptor'] == row['descriptor']
            and not member['name'].startswith('<'), 'Virtual symbolic owner, loader or signature changed')
    resolved, index, method = _resolve(sources, symbolic, (member['name'], member['descriptor']))
    cls = sources.classes[owner]
    require((resolved, index) == (owner, slot) and cls['id'] == owner
            and cls['method_ids'][slot] == row['resolved_method'], 'Wrong virtual owner or method slot')
    flags = method['access']
    require(not flags & 0x1a and (not d['interface'] or flags & 1),
            'Expected an overridable instance declaration')
    constraint = symbolic['id']
    if not flags & 1 and not _same_package(host, cls):
        require(flags & 4 and owner in sources.types[cid]['ancestors'], 'Inaccessible virtual method')
        constraint = cid
    require(d['receiver_constraint'] == constraint, 'Different protected receiver constraint')
    return method


def _receivers(sources, owners):
    """Reproduce the batch compiler's inverted ancestry pass over candidate layouts."""
    result = {cid: [] for cid in owners}
    count = 0
    metadata = sources.summary['runtime_metadata']
    with ZipFile(T.A.checked(metadata['index'])) as archive:
        seen = set()
        for line in archive.open('types.jsonl'):
            row = json.loads(line)
            require(row['id'] not in seen and sources.types.get(row['id']) == row,
                    'Different original type inventory')
            seen.add(row['id'])
        require(len(seen) == len(sources.types), 'Incomplete original type inventory')
    with T.A.checked(sources.summary['layouts']).open('rb') as layouts:
        for cls, line in zip(sources.classes, layouts, strict=True):
            record = json.loads(line)
            cid = cls['id']
            require(record['class_id'] == cid and record['name'] == cls['name']
                    and record['source_sha256'] == cls['origin']['sha256']
                    and record['defining_loader'] == cls['origin']['loader'],
                    'Different original layout or class identity')
            if record['candidate'] is None:
                continue
            count += 1
            require(record['candidate']['class'] == cid and not cls['access'] & 0x200,
                    'Invalid layout or interface receiver')
            ty = sources.types[cid]
            require(ty['kind'] == 1 and ty['name'] == cls['name']
                    and ty['defining_loader'] == record['defining_loader']
                    and ty['source_sha256'] == record['source_sha256'], 'Different receiver type')
            for owner in owners.intersection([cid, *ty['ancestors']]):
                result[owner].append(cid)
    require(count == sources.summary['candidate_layouts'], 'Missing original layout candidates')
    return result


def _implementation(sources, receiver, method, owner):
    """Check concrete class implementations, including inherited ones.

    A default-method search or an indirect cross-package override needs the
    general hierarchy resolver. Never guess a target or discard the receiver.
    """
    visited = set()
    cls = sources.classes[receiver]
    while cls is not None:
        cid = cls['id']
        require(cid not in visited and not cls['access'] & 0x200, 'Invalid receiver class chain')
        visited.add(cid)
        raw = sources.raw(cls)
        require(raw.name == cls['name'] and raw.parent == cls['superclass']
                and len(raw.methods) == len(cls['method_ids']), 'Different receiver superclass or inventory')
        matches = [(i, m) for i, m in enumerate(raw.methods)
                   if m['name'] == method['name'] and m['descriptor'] == method['descriptor']]
        if matches:
            flags = matches[0][1]['access']
            access = method['access']
            require(len(matches) == 1 and not flags & 0x40a
                    and (not access & 1 or flags & 1)
                    and (not access & 4 or flags & 5)
                    and (access & 5 or _same_package(cls, sources.classes[owner])),
                    'Concrete implementation with compatible access required')
            return cls['method_ids'][matches[0][0]]
        cls = sources.lookup(cls['origin']['loader'], raw.parent) if raw.parent else None
    raise ValueError('Interface default or absent implementation needs full method selection')


def _table(sources, identity, method, receivers, count):
    uid, interface = _key(identity)
    owner = identity['dispatch']['resolved_owner']
    require(receivers and sources.classes[owner]['name'] != 'java/lang/Object'
            and receivers == sorted(set(receivers)), 'Expected all non-Object class receivers')
    # Append a stable range after the complete, dense original table index.
    number = count + 2 * uid + int(interface)
    require(number <= 0xffffffff, 'Dispatch table index overflow')
    return dict(id=number, resolved_method=uid, interface=interface, diagnostic=None, assembly_unit=None,
                rows=[dict(receiver=i, target=_implementation(sources, i, method, owner), error=0) for i in receivers],
                array_target=None, array_error=13)


def _indexed_callers(archive, labels):
    require(archive.namelist().count('sites.jsonl') == 1, 'Expected one virtual call index')
    sites = {}
    with archive.open('sites.jsonl') as stream:
        for line in stream:
            row = json.loads(line)
            label = row['label']
            if label in labels:
                require(label not in sites, 'Duplicate indexed caller')
                sites[label] = row
    return sites


def _index(contract, labels, keys):
    tables = {}
    with ZipFile(T.A.checked(contract['index'])) as archive:
        sites = _indexed_callers(archive, labels)
        count = 0
        for line in archive.open('tables.jsonl'):
            table = json.loads(line)
            require(table['id'] == count, 'Missing or reordered original dispatch table')
            count += 1
            key = table['resolved_method'], table['interface']
            if key in keys:
                require(key not in tables and table['diagnostic'] is None
                        and type(table['assembly_unit']) is int, 'Duplicate or unavailable dispatch table')
                tables[key] = table
    return sites, tables, count


def _targets(table, key, receivers):
    require(table['resolved_method'] == key[0] and table['interface'] is key[1]
            and table['diagnostic'] is None and table['array_target'] is None
            and table['array_error'] == 13, 'Wrong non-Object dispatch table or array handling')
    require([r['receiver'] for r in table['rows']] == receivers,
            'Missing, reordered or unexpected original receiver')
    targets = set()
    for row in table['rows']:
        target, error = row['target'], row['error']
        require(type(error) is int and ((target is None and error > 0)
                or (type(target) is int and target >= 0 and error == 0)), 'Invalid dispatch selection')
        if target is not None:
            targets.add(target)
    return targets


def _check_callers(sources, selected, methods, units, labels):
    rows, positions = A.requests(methods, labels)
    objects = {unit['UID']: unit for unit in units}
    compiled = {m['UID']: m for m in methods}
    require(len(objects) == len(units) == len(compiled) and objects.keys() == compiled.keys(),
            'Expected one machine object per replayed method')
    imports, wanted, calls = defaultdict(set), defaultdict(set), {}
    for uid, unit in objects.items():
        for label in rows.keys() & set(unit['imports']):
            imports[label].add(uid)
    for label, row in rows.items():
        identity = row['identity']
        require('dispatch' in identity and row['callers'] == imports[label],
                'Virtual binding and original machine imports differ')
        wanted[identity['caller_class']].add((identity['opcode'], identity['constant']))
    for cid, keys in wanted.items():
        host = sources.classes[cid]
        calls[cid] = T._callers(host, sources.raw(host), keys)
    live = defaultdict(list)
    for pos in positions:
        live[pos['label'], pos['caller']].append(pos['PC'])
    records = {}
    for label, row in rows.items():
        identity = row['identity']
        cls = identity['caller_class']
        require(sources.classes[cls]['origin']['sha256'] == row['class_sha256'],
                'Virtual caller class changed')
        original = calls[cls][identity['opcode'], identity['constant']]
        callers = [uid for uid, _, _, _ in original]
        require(len(set(callers)) == len(callers) and row['callers'] <= set(callers),
                'Original virtual invocation absent or duplicated')
        for uid, method, pcs, digest in original:
            if str(uid) not in selected:
                require(uid not in row['callers'], 'Machine caller has no selected Code')
                continue
            item = dict(class_id=cls, name=method['name'], descriptor=method['descriptor'],
                        code_sha256=digest, source_sha256=row['class_sha256'])
            require(selected[str(uid)] == item and uid in compiled
                    and X._paired_method(compiled[uid], objects[uid]) == item,
                    'Different original virtual caller Code or assembly')
            active = set(compiled[uid]['emitted_PCs'])
            require([pc for pc in pcs if pc in active] == live[label, uid],
                    'Replayed caller positions differ from original Code')
        records[label] = dict(identity, label=label, class_sha256=row['class_sha256'],
                              caller_methods=callers, selected_callers=sorted(row['callers']))
    return records, positions


def partition(sources, selection, methods, units, labels):
    """Route virtual calls before emitting cached adapters or replaying missing callers.

    An unselected method can share the same constant pool entry. Check all
    original Code in its class, even when every current COFF caller is indexed.
    The producers must still verify tables, target methods and assembly.
    """
    require(selection['dispatch_rows_pruned'] is False
            and not set(labels).intersection(selection['selected_dispatch_sites'])
            and not set(labels).intersection(selection['selected_function_sha256']),
            'Expected new virtual sites and full original dispatch data')
    records, positions = _check_callers(sources, selection['selected_methods'], methods, units, labels)
    index = sources.summary['dispatch']['index']
    with ZipFile(T.A.checked(index)) as archive:
        sites = _indexed_callers(archive, records)
    cached, absent, incomplete = [], [], {}
    for label, record in sorted(records.items()):
        if label not in sites:
            absent.append(label)
            continue
        row = sites[label]
        require(row['diagnostic'] is None and type(row['table']) is int and row['table'] >= 0
                and type(row['assembly_unit']) is int and row['assembly_unit'] >= 0
                and all(row.get(k) == v for k, v in record.items()
                        if k not in ('caller_methods', 'selected_callers')),
                'Indexed virtual declaration differs from original call')
        original, indexed = record['caller_methods'], row['caller_methods']
        require(all(type(uid) is int for uid in indexed)
                and sorted(set(indexed)) == indexed and set(indexed) <= set(original),
                'Unexpected or duplicate indexed virtual caller')
        if original == indexed:
            cached.append(label)
        else:
            missing = sorted(set(original) - set(indexed))
            require(missing, 'Reordered original virtual callers')
            incomplete[label] = missing
    return dict(cached=cached, replay=sorted(absent + list(incomplete)), absent=absent,
                incomplete=incomplete, positions=positions, index=index, linked=False, executed=False)


def _requests(sources, targets):
    """Prepare the bodies needed by tables that have no existing provider."""
    rows, deferred = {}, {}
    for cls in sources.classes:
        for slot, uid in enumerate(cls['method_ids']):
            if uid not in targets:
                continue
            require(uid not in rows and uid not in deferred and not cls['origin'].get('generated'),
                    'Missing unique original implementation')
            raw = sources.raw(cls)
            method = raw.methods[slot]
            code = raw.code(method)
            require(not method['access'] & 0x40a, 'Expected an instance implementation')
            if method['access'] & 0x100:
                require(code is None, 'Native implementation contains Java Code')
                deferred[uid] = dict(class_id=cls['id'], name=method['name'], descriptor=method['descriptor'])
                continue
            require(code and code['bytes'], 'Original implementation has no Java body')
            rows[uid] = X._request(uid, dict(class_id=cls['id'], name=method['name'],
                descriptor=method['descriptor'], code_sha256=sha256(code['bytes']).hexdigest(),
                source_sha256=cls['origin']['sha256']))
    require(rows.keys() | deferred.keys() == targets, 'Missing original virtual implementation')
    return [rows[i] for i in sorted(rows)], deferred


def _parts(sites, tables, retained):
    """Emit call procedures and immutable data only for complete receiver tables."""
    if not sites:
        return {}
    constraints, external, types, targets = [], set(), set(), set()
    data, code = [], []
    for number, table in sorted(tables.items()):
        if number in retained:
            external.add(f'boom_batch_vtable{number}')
            continue
        data.append(T.D.table_source(table))
        targets.update(f"boom_m{row['target']}" for row in table['rows'] if row['target'] is not None)
    for label, row in sorted(sites.items()):
        constraints.append('boom_batch_vconstraints_' + label)
        types.update('boom_t' + str(row['dispatch'][k]) for k in ('symbolic_owner', 'receiver_constraint'))
        data.append(T.D.constraint_source(row))
        code.append(A._dispatch_body(label, row['table']))
    values = types | targets
    declarations = external | set(constraints) | {f'boom_batch_vtable{i}' for i in tables}
    prelude = 'option casemap:none\n'
    text = (prelude + ''.join(f'EXTERN {n}:BYTE\n' for n in sorted(declarations))
            + 'EXTERN boom_batch_virtual_invoke:PROC\n'
            + ''.join(f'PUBLIC {n}\n' for n in sorted(sites)) + '.code\n' + '\n'.join(code) + '\nEND\n')
    body = (prelude + ''.join(f'EXTERN {n}:BYTE\n' for n in sorted(values))
            + ''.join(f'PUBLIC {n}\n' for n in constraints) + '\n'.join(data) + '\nEND\n')
    return dict(adapters=dict(assembly=text, imports=sorted(declarations | {'boom_batch_virtual_invoke'}),
                              exports=sorted(sites)),
                dispatch=dict(assembly=body, imports=sorted(values), exports=sorted(declarations - external)))


def prepare(sources, selection, methods, units, labels):
    """Resolve gaps left by the original site index before linking replayed Code.

    selection includes any previously paired tables and the methods already
    checked for this candidate. Retained tables with outstanding methods stay
    deferred, even if their labels exist in the old diagnostic executable.
    """
    require(selection['dispatch_rows_pruned'] is False
            and not set(labels).intersection(selection['selected_dispatch_sites'])
            and not set(labels).intersection(selection['selected_function_sha256']),
            'Expected new virtual sites and full original dispatch data')
    selected = selection['selected_methods']
    records, positions = _check_callers(sources, selected, methods, units, labels)
    contract = sources.summary['dispatch']
    inputs = [contract['index'], sources.summary['layouts'], sources.summary['runtime_metadata']['index']]
    indexed, original, count = _index(contract, records, {_key(r) for r in records.values()})
    owners = {r['dispatch']['resolved_owner'] for r in records.values()}
    receivers = _receivers(sources, owners)
    cache = T.B.Sources()
    checked_units = {}
    def unit(row):
        slot = row['assembly_unit']
        require(type(slot) is int and 0 <= slot < len(contract['units']), 'Invalid cached virtual assembly')
        if slot not in checked_units:
            ref = contract['units'][slot]['assembly']
            checked_units[slot] = T.A.checked(ref)
            inputs.append(ref)
        return checked_units[slot]

    tables, pending, retained, rebuilt = {}, {}, set(), set()
    for label, record in sorted(records.items()):
        method = _declaration(sources, record)
        owner, key = record['dispatch']['resolved_owner'], _key(record)
        table = original.get(key)
        if table is None:
            require(label not in indexed, 'Indexed call has no original table')
            table = _table(sources, record, method, receivers[owner], count)
            rebuilt.add(table['id'])
        number = table['id']
        if label in indexed:
            prior = indexed[label]
            require(prior['diagnostic'] is None and prior['table'] == number
                    and all(prior[k] == v for k, v in record.items() if k not in ('caller_methods', 'selected_callers'))
                    and sorted(set(prior['caller_methods'])) == prior['caller_methods']
                    and set(prior['caller_methods']) < set(record['caller_methods']),
                    'Only missing original callers can extend an indexed site')
            path = unit(prior)
            fragment = T.D.constraint_source(record)
            require(cache.function(path, label) == A._dispatch_body(label, number)
                    and cache.fragment(path, 'boom_batch_vconstraints_' + label, fragment) == fragment,
                    'Cached virtual call or constraints differ')
        record.update(table=number, indexed_callers=indexed[label]['caller_methods'] if label in indexed else None)
        if number in tables:
            require(tables[number] == table, 'Conflicting shared dispatch table')
            continue
        tables[number] = table
        targets = _targets(table, key, receivers[owner])
        if number not in rebuilt:
            text = T.D.table_source(table)
            require(cache.fragment(unit(table), f'boom_batch_vtable{number}', text) == text,
                    'Complete cached receiver assembly differs')
        old = selection['selected_dispatch_tables'].get(str(number))
        if old is not None:
            require(old == table and number not in rebuilt, 'Retained receiver table differs')
            retained.add(number)
        missing = sorted(i for i in targets if str(i) not in selected)
        if missing:
            pending[number] = missing
    for ref in inputs:
        T.A.checked(ref)
    new_targets = {i for number, missing in pending.items() if number not in retained for i in missing}
    requests, native = _requests(sources, new_targets)
    ready = {name: site for name, site in records.items() if site['table'] not in pending}
    complete = {i: t for i, t in tables.items() if i not in pending}
    return dict(records=records, positions=positions, rebuilt=sorted(rebuilt), retained=sorted(retained),
                tables=tables, missing=pending, ready=sorted(ready), requests=requests, native=native,
                parts=_parts(ready, complete, retained), inputs=inputs, receiver_pruning=False,
                linked=False, executed=False, actual_graph_installed=False)
