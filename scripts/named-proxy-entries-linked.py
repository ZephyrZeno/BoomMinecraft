"""Follow the new rows of named proxy tables through their linked method entries."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location('proxy_entries_' + name,
                                                  Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLS = _load('named-interface-call-path')
ENTRY = _load('original-dispatch-entries-linked')
require = ENTRY.require


def _targets(paths, members):
    """Resolve only the appended receivers. Existing rows can belong to other classes."""
    receiver = paths['receiver']
    classes = members['ClassRows64']
    require(isinstance(classes, list) and len(classes) == 1, 'Expected one appended class')
    catalog = classes[0]
    require(members['schema'] == 'ordinary_named_member_catalogue_append_v1'
            and catalog['type_id'] == receiver and type(receiver) is int
            and catalog['declared_method_count'] == len(members['members']),
            'Expected the generated receiver and its declared method slots')
    methods = {}
    for slot, method in enumerate(members['members']):
        uid = method['method_uid']
        require(method['declared_slot'] == slot and type(uid) is int
                and uid == catalog['first_method_uid'] + slot, 'Proxy method slots are out of order')
        methods[uid] = method

    targets = {}
    candidate = paths['candidate']
    for key, table in candidate['tables'].items():
        prior = paths['parent']['tables'][key]
        require(key == str(table['id']) and table['interface'] and table['rows']
                and dict(table, rows=table['rows'][:-1]) == prior
                and all(row['receiver'] != receiver for row in prior['rows']),
                'Proxy dispatch must append exactly one new receiver')
        row = table['rows'][-1]
        uid = row['target']
        require(row['receiver'] == receiver and not row['error']
                and type(uid) is int and uid in methods, 'Proxy target must belong to the new class')
        method = methods[uid]
        descriptors = {s['descriptor'] for s in candidate['sites'].values() if s['table'] == table['id']}
        # A generated proxy implementation is a public concrete instance method.
        require(descriptors == {method['descriptor']} and method['name'] not in ('<init>', '<clinit>')
                and method['access'] & (0x000f | 0x0100 | 0x0400) == 1 and method['Code_SHA256'],
                'Expected matching public instance Code')
        targets[uid] = method
    require(targets and candidate['sites'] == paths['parent']['sites']
            and candidate['calls'] == paths['parent']['calls']
            and candidate['tables'].keys() == paths['parent']['tables'].keys(),
            'Proxy call sites or table inventory changed')
    return targets


def _declarations(paths, targets, interfaces):
    """Resolve each table against the class file that declared its interface method.

    A descriptor can be shared by several unrelated methods. A consistent
    dispatch row and MethodHandle entry alone cannot tell them apart.
    """
    candidate = paths['candidate']
    parsed, bindings = {}, {}
    for site in candidate['sites'].values():
        key = str(site['table'])
        dispatch = site['dispatch']
        owner, index = dispatch.get('resolved_owner'), dispatch.get('resolved_index')
        require(key in candidate['tables'] and site['opcode'] == 185 and dispatch['interface']
                and type(owner) is int and owner in interfaces and type(index) is int and index >= 0,
                'Missing resolved interface declaration')
        if owner not in parsed:
            source, data = interfaces[owner]
            require(source['id'] == owner and sha256(data).hexdigest() == source['origin']['sha256'],
                    'Interface class file does not match its source')
            raw = CALLS.CALL.C.IR.Source(data)
            ids = source['method_ids']
            require(raw.name == source['name'] and raw.access == source['access'] and raw.access & 0x0200
                    and len(raw.methods) == len(ids) == len(set(ids)),
                    'Interface class or method inventory changed')
            parsed[owner] = ids, raw.methods
        ids, methods = parsed[owner]
        table = candidate['tables'][key]
        require(index < len(ids) and ids[index] == site['resolved_method'] == table['resolved_method'],
                'Interface method slot does not match the dispatch table')
        method = methods[index]
        uid = table['rows'][-1]['target']
        target = targets[uid]
        require(method['access'] & 0x000f == 1 and method['name'] == target['name']
                and method['descriptor'] == site['descriptor'] == target['descriptor'],
                'Proxy target does not implement the declared interface method')
        binding = dict(owner=owner, index=index, resolved_method=ids[index], target=uid,
                       name=method['name'], descriptor=method['descriptor'])
        require(bindings.setdefault(key, binding) == binding, 'Conflicting declarations for one table')
    require(bindings.keys() == candidate['tables'].keys(), 'Incomplete interface declaration coverage')
    return bindings


def verify(image, symbols, paths, members, directory, *, interfaces=None):
    """Check caller, dispatch, MethodHandle directory and actual entry jump together."""
    targets = _targets(paths, members)
    declarations = _declarations(paths, targets, interfaces) if interfaces is not None else None
    calls = CALLS.verify(image, symbols, paths, appended=True)
    require(directory['schema'] == 'mhn_raw_Java_call_target_source_v1'
            and (directory['ABI'], directory['pool_bytes'], directory['row_bytes']) == (1, 128, 32),
            'Unknown method directory layout')
    header = image.at(symbols['boom_mhn_call_target_pool'], 128)
    rows = struct.unpack_from('<Q', header, 48)[0] - image.base
    require(rows > 0 and rows % 8 == 0 and struct.unpack_from('<4I', header)
            == (0x5443484D, 1, 128, len(directory['rows'])), 'Wrong linked method directory')
    frames = {start for start, end, _ in image.frames if start < end}
    seen, entries, addresses = set(), [], set()
    for index, record in enumerate(directory['rows']):
        uid = record[0]
        if uid not in targets:
            continue
        method, name = targets[uid], f'boom_m{uid}'
        owner, flags = paths['receiver'], method['access']
        require(uid not in seen and tuple(record) == (uid, owner, flags, 1, name, None),
                'Expected one ready method owned by the proxy')
        entry, body = symbols[name], symbols[name + '_body']
        require(entry not in addresses and body not in addresses, 'Aliased proxy implementations')
        data = image.at(rows + index * 32, 32)
        require(struct.unpack('<4I2Q', data) == (uid, owner, flags, 1, image.base + entry, 0),
                'MethodHandle and dispatch entries disagree')
        kind = ENTRY.instance_entry(image, symbols, uid, flags, frames)
        entries.append(dict(uid=uid, name=method['name'], descriptor=method['descriptor'],
                            entry=entry, body=body, kind=kind, directory_index=index))
        seen.add(uid)
        addresses.update((entry, body))
    require(seen == targets.keys(), 'Missing named method in the loaded directory')
    result = dict(verified=True, receiver=paths['receiver'], calls=calls, entries=entries,
                  execution_inferred=False)
    if declarations is not None:
        result['declarations'] = declarations
    return result
