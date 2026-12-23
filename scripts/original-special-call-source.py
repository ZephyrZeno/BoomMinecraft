"""Recover invokespecial calls which selected an abstract class method.

The compiler has resolved the reference but emits an external if special
selection cannot invoke a body. Verify the original Methodref and repeat
class lookup, including ACC_SUPER, before emitting the exception path.
"""
from hashlib import sha256


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _class(sources, cls):
    _require(cls is not None and not cls['access'] & 0x200 and not cls['origin'].get('generated'),
             'Expected an original class for invokespecial')
    raw = sources.raw(cls)
    _require(raw.name == cls['name'] and raw.access == cls['access']
             and raw.parent == cls['superclass'] and len(raw.methods) == len(cls['method_ids']),
             'Changed invokespecial class inventory')
    return raw


def _lineage(sources, host):
    chain, seen = [], set()
    cls = host
    while True:
        cid = cls['id']
        _require(cid not in seen and cls == sources.classes[cid], 'Invalid invokespecial superclass chain')
        seen.add(cid)
        raw = _class(sources, cls)
        chain.append((cls, raw))
        if not raw.parent:
            return chain
        cls = sources.lookup(cls['origin']['loader'], raw.parent)
        _require(cls is not None and cls['name'] == raw.parent
                 and cls['id'] in sources.types[cid]['ancestors'], 'Missing invokespecial superclass')


def _lookup(chain, start, member):
    for cls, raw in chain[start:]:
        matches = [(i, m) for i, m in enumerate(raw.methods)
                   if m['name'] == member['name'] and m['descriptor'] == member['descriptor']]
        if not matches:
            continue
        _require(len(matches) == 1, 'Ambiguous invokespecial declaration')
        slot, method = matches[0]
        _require(method['access'] & 0xf == 1, 'Public instance declaration required')
        uid = cls['method_ids'][slot]
        return dict(class_id=cls['id'], slot=slot, method=uid, flags=method['access'],
                    class_sha256=cls['origin']['sha256']), raw.code(method)
    raise ValueError('No class declaration for invokespecial')


def replay(sources, selected, row, methods, positions, stream):
    """Require a selected caller and its exact instruction positions in the original class."""
    spec = row['identity']
    cid, cp = spec['caller_class'], spec['constant']
    _require(type(cid) is int and 0 <= cid < len(sources.classes)
             and type(cp) is int and 0 < cp <= 65535 and spec['opcode'] == 183,
             'Invalid invokespecial identity')
    label = f'boom_batch_call_{cid}_{cp}_183'
    host = sources.classes[cid]
    chain = _lineage(sources, host)
    raw = chain[0][1]
    _require(host['id'] == cid and host['origin']['sha256'] == row['class_sha256']
             and cp < len(raw.cp) and raw.cp[cp] and raw.cp[cp][0] == 10,
             'Original invokespecial Methodref required')
    member = raw.member(cp)
    _require(member['interface'] is False and not member['name'].startswith('<')
             and member['descriptor'] == spec['descriptor'], 'Wrong invokespecial name or type')
    loader = host['origin']['loader']
    owner = sources.lookup(loader, member['owner'])
    _require(owner is not None and owner['name'] == member['owner']
             and (owner['access'] & 1 or (owner['origin']['loader'] == loader
                  and owner['name'].rpartition('/')[0] == host['name'].rpartition('/')[0])),
             'Inaccessible invokespecial owner')
    offsets = [i for i, (cls, _) in enumerate(chain) if cls == owner]
    _require(len(offsets) == 1, 'Expected this class or a superclass for invokespecial')
    start = offsets[0]
    resolved, _ = _lookup(chain, start, member)
    _require(resolved['method'] == spec['resolved_method'], 'Different resolved invokespecial method')
    lookup = 1 if start and host['access'] & 0x20 else start
    target, code = _lookup(chain, lookup, member)
    _require(target['flags'] & 0x400 and not target['flags'] & 0x110 and code is None,
             'Expected abstract invokespecial selection without Code')

    calls = {}
    for uid, declaration in zip(host['method_ids'], raw.methods, strict=True):
        original = raw.code(declaration)
        if original is None:
            continue
        pcs = [op['pc'] for op in stream(original['bytes'])
               if op['opcode'] == 183 and op['operand']['Constant'] == cp]
        if not pcs:
            continue
        calls[uid] = pcs
        if uid not in row['callers']:
            continue
        caller = methods[uid]
        expected = dict(class_id=cid, name=declaration['name'], descriptor=declaration['descriptor'],
                        source_sha256=row['class_sha256'], code_sha256=sha256(original['bytes']).hexdigest())
        _require(not declaration['access'] & 0x500 and selected.get(str(uid)) == expected
                 and caller['Code_SHA256'] == expected['code_sha256']
                 and [pc for pc in pcs if pc in caller['emitted_PCs']] ==
                     [p['PC'] for p in positions if p['label'] == label and p['caller'] == uid],
                 'Different original invokespecial caller or PC')
    _require(row['callers'] and row['callers'] <= calls.keys(), 'Missing original invokespecial caller')
    return dict(spec, label=label, class_sha256=row['class_sha256'], caller_methods=sorted(calls),
                symbolic_owner=owner['id'], lookup_class=chain[lookup][0]['id'],
                resolved=resolved, selected=target, error=14)


def body(site):
    """The caller already guards null and records its Java PC and method ID."""
    name = site['label']
    target = site['selected']
    _require(site['opcode'] == 183 and site['error'] == 14
             and site['resolved_method'] == site['resolved']['method']
             and target['flags'] & 0x51f == 0x401
             and name == f"boom_batch_call_{site['caller_class']}_{site['constant']}_183",
             'Unsupported special selection error')
    return (f'{name} PROC\n mov DWORD PTR [rcx],14\n xor eax,eax\n ret\n{name} ENDP\n')
