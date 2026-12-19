"""Trace a Java factory through its constructors and helpers in a linked Win64 image."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location('construction_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BATCH = _load('original-method-batch-linked')
CTORS = _load('original-constructor-family-linked')
ADAPTERS = _load('original-dispatch-adapters-linked')
MIXED = _load('original-mixed-call-path')
require = BATCH.require
DISPATCH_KINDS = {182: 'virtual-dispatch', 185: 'interface-dispatch'}


def _receivers(call, method, site, tables, by_id):
    """Interface calls can name the declaration only through their dispatch site."""
    opcode = call['opcode']
    interface = opcode == 185
    require(site and DISPATCH_KINDS.get(opcode) == call['kind'] and site['opcode'] == opcode
            and site['constant'] == call['constant'] and method['UID'] in site['caller_methods']
            and site['caller_class'] == method['Class'] and site['class_sha256'] == method['Class_SHA256']
            and site['descriptor'] == call['member']['descriptor']
            and site['dispatch']['interface'] is interface and call['member']['interface'] is interface,
            'Mismatched dispatch declaration')
    resolved = site['resolved_method']
    require(type(resolved) is int and resolved >= 0
            and (interface or 'target' in call) and call.get('target', resolved) == resolved,
            'Different resolved method')
    table = tables.get(str(site['table']))
    require(table and table['id'] == site['table'] and table['resolved_method'] == resolved
            and table['interface'] is interface, 'Mismatched receiver table')
    targets = {row['target'] for row in table['rows'] if not row['error'] and row['target'] in by_id}
    for target in targets:
        body = by_id[target]
        require(not body['access'] & 8 and body['name'] != '<init>'
                and all(call['member'][key] == body[key] for key in ('name', 'descriptor')),
                'Incompatible dispatch implementation')
    return targets


def project(root, methods, calls, selected, sites, tables):
    """Require a complete, reachable set of original methods with no handlers."""
    by_id = {m['UID']: m for m in methods}
    require(root in by_id and len(by_id) == len(methods)
            and set(selected) == set(calls) == {str(uid) for uid in by_id},
            'Incomplete or repeated construction batch')
    constructors = {m['UID'] for m in methods if m['name'] == '<init>'}
    require(constructors and root not in constructors, 'Expected a factory and constructor bodies')
    edges = {uid: set() for uid in by_id}
    used = set()
    for uid, method in by_id.items():
        code = bytes.fromhex(method['Code_hex'])
        item = selected[str(uid)]
        require(not method['access'] & 0x520 and not method['original_handlers']
                and not (uid in constructors and method['access'] & 8)
                and method['name'] != '<clinit>' and item['class_id'] == method['Class']
                and item['source_sha256'] == method['Class_SHA256']
                and item['code_sha256'] == method['Code_SHA256'] == sha256(code).hexdigest()
                and all(item[k] == method[k] for k in ('name', 'descriptor')),
                'Expected a selected original body without handlers')
        ops = list(BATCH.IR.stream(code))
        require([op['pc'] for op in ops] == method['emitted_PCs'], 'Incomplete method trace')
        invokes = [op for op in ops if 182 <= op['opcode'] <= 186]
        for op, call in zip(invokes, calls[str(uid)], strict=True):
            pc, opcode = op['pc'], op['opcode']
            cp = int.from_bytes(code[pc+1:pc+3], 'big')
            require(opcode != 186 and (uid, pc, op['next'], opcode, cp) ==
                    tuple(call[k] for k in ('caller', 'PC', 'end_PC', 'opcode', 'constant')),
                    'Invocation differs from original Code')
            target, label = call.get('target'), call['label']
            if call['kind'] in DISPATCH_KINDS.values():
                edges[uid].update(_receivers(call, method, sites.get(label), tables, by_id))
                used.add(label)
            else:
                require(type(target) is int and target >= 0
                        and call['kind'] == ('original-code' if target in by_id else 'selected')
                        and label == f'boom_m{target}' and opcode in (182, 183, 184),
                        'Unexpected direct method target')
                if target in by_id:
                    require(bool(by_id[target]['access'] & 8) == (opcode == 184)
                            and call['defining_class'] == by_id[target]['Class']
                            and (target not in constructors or opcode == 183)
                            and all(call['member'][k] == by_id[target][k] for k in ('name', 'descriptor')),
                            'Changed constructor or helper signature')
                    edges[uid].add(target)
    require(used == set(sites) and {str(s['table']) for s in sites.values()} == set(tables),
            'Unused or missing dispatch data')
    pending, reachable = [root], set()
    while pending:
        uid = pending.pop()
        if uid not in reachable:
            reachable.add(uid)
            pending.extend(edges[uid] - reachable)
    require(reachable == set(by_id), 'Method outside the factory call graph')
    return dict(constructors=sorted(constructors), ordinary=sorted(reachable - constructors),
                edges={str(k): sorted(v) for k, v in edges.items()}, execution_inferred=False)


def verify(image, symbols, material, assembly, *, root, methods, calls, changes, directory,
           constructors, dispatch):
    """Check both method directories, all direct calls and the full runtime receiver set."""
    selected, sites = changes['selected_methods'], changes['selected_dispatch_sites']
    new = BATCH.DISPATCH._extended_tables(changes['selected_dispatch_tables'], dispatch['new_interface_rows'])
    tables = BATCH.DISPATCH.R.runtime_tables(new, dispatch['retained_tables'])
    graph = project(root, methods, calls, selected, sites, tables)
    ordinary = BATCH.DIRECTORY.verify(image, symbols, directory, graph['ordinary'], selected)
    created = CTORS.verify(image, symbols, constructors)
    require(sorted(r['UID'] for r in created) == graph['constructors']
            and all(row['state'] == 1 and not row['diagnostic_RVA'] for row in ordinary)
            and all(r['entry_RVA'] == symbols[f"boom_m{r['UID']}"] for r in ordinary + created),
            'Constructor or method entry is missing or pending')
    frames = {lo: hi for lo, hi, _ in material['runtime_functions']}
    require(material['verified'] and len(frames) == len(material['runtime_functions']),
            'Missing or ambiguous unwind data')
    linked, static_entries = [], {}
    for method in methods:
        uid = method['UID']
        if method['access'] & 8:
            row = dict(target=uid, label=f'boom_m{uid}', owner=method['Class'])
            static_entries[str(uid)] = MIXED.static_entry(image, symbols, frames, row)
        else:
            BATCH.ENTRIES.instance_entry(image, symbols, uid, method['access'], frames)
        if calls[str(uid)]:
            linked.extend(BATCH.STEPS.verify(image, symbols, material, method, assembly, calls[str(uid)]))
    require(len({c['call_RVA'] for c in linked}) == len(linked), 'Overlapping call instructions')
    indirect = [r for r in linked if r['kind'] in DISPATCH_KINDS.values()]
    adapters = ADAPTERS.verify(image, symbols, indirect, sites) if sites else None
    verified = BATCH.DISPATCH.verify_linked(image, symbols, dispatch, changes) if sites else None
    return dict(verified=True, graph=graph, entries=ordinary, constructors=created, calls=linked,
                dispatch=verified, adapters=adapters, static_entries=static_entries, execution_inferred=False)
