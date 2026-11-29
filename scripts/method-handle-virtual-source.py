"""Project source-bound ordinary-class virtual declaration identities.

This is immutable metadata, not executable target admission. Logical selector
indices are distinct from HotSpot vtable slots and every legacy DSPV table ID.
No Java Code, MemberName field, RMN field, native row or heap root is invented.
"""
import hashlib
import json


MAGIC = 0x5256484d
POOL = 'boom_mhn_virtual_pool'
ROWS = 'boom_mhn_virtual_rows'
SELECTORS = 'boom_mhn_virtual_selectors'
MODIFIERS = 0x1dff


def require(value, message):
    if not value:
        raise ValueError(message)


def _integer(value, low, high):
    return isinstance(value, int) and not isinstance(value, bool) and low <= value < high


def canonical(modifiers, class_access, caller_sensitive):
    """Ordinary class declaration after source access/lookup, not REF7 lookup."""
    require(_integer(modifiers, 0, 65536) and modifiers & ~MODIFIERS == 0,
            'Recognized original method modifiers required')
    require(_integer(class_access, 0, 65536) and not class_access & 0x8200,
            'Ordinary declaring Class required')
    require(caller_sensitive in (0, 1), 'Original CallerSensitive fact required')
    require(not modifiers & 8, 'Static declaration is not ordinary virtual metadata')
    # A resolved declaration that cannot be overridden uses a direct call.
    kind = 7 if modifiers & (2 | 16) or class_access & 16 else 5
    return (kind << 24) | 0x10000 | modifiers | (0x100000 if caller_sensitive else 0)


def project(classes, class_records, method_ranges, normal_rows, method_facts,
            *, method_capacity, source_epoch, namespace_token):
    """Consume complete original Class/NMTH facts from one fixed source domain.

    Rows include unavailable signatures, native and abstract declarations as
    metadata only. Original unsupported class-source rows, interface holders,
    static declarations and initializers stay status=0. Source access, module,
    signature matching, Java Code/provider availability and receiver selection
    are separate obligations. None is made successful by this directory.
    """
    require(_integer(method_capacity, 1, 2**32), 'Original MethodUID capacity required')
    require(_integer(source_epoch, 1, 2**64) and _integer(namespace_token, 1, 2**64),
            'Explicit source epoch and namespace required')
    require(isinstance(classes, list) and len(classes) == len(class_records) == len(method_ranges)
            and classes and [c['id'] for c in classes] == list(range(len(classes))),
            'Complete dense original Class/range metadata required')
    require(len(method_facts) == method_capacity and all(type(f) is int and f in (0, 1) for f in method_facts),
            'Complete original CallerSensitive facts required')
    rows = [None] * method_capacity
    identities = set()
    for cls, facts, ranges in zip(classes, class_records, method_ranges):
        owner = cls['id']; ids = cls['method_ids']; first = ids[0] if ids else 0
        require(isinstance(ids, list) and all(_integer(uid, 0, method_capacity) for uid in ids)
                and ids == list(range(first, first + len(ids))) and ranges == [first, len(ids)],
                'Original ClassMethodRange8/MethodUID ownership differs')
        require(isinstance(cls.get('origin'), dict) and isinstance(cls['origin'].get('loader'), str)
                and isinstance(cls.get('name'), str) and isinstance(cls['origin'].get('source_id'), str)
                and len(cls['origin'].get('sha256', '')) == 64, 'Original Class identity required')
        identity = cls['origin']['loader'], cls['name']
        require(identity not in identities, 'Duplicate original loader/Class identity')
        identities.add(identity)
        require(_integer(cls['access'], 0, 65536) and facts['access'] == cls['access']
                and type(facts['status']) is int and facts['status'] in (0, 1),
                'Original Class access/source status differs')
        for slot, uid in enumerate(ids):
            require(rows[uid] is None, 'Duplicate original MethodUID owner')
            rows[uid] = [uid, owner, slot, 0, 0, 0]
    require(all(row is not None for row in rows), 'Incomplete original MethodUID ownership')
    seen = set(); selector_candidates = []; ordinal_facts = {}; reasons = {}; input_hash = hashlib.sha256()
    counts = dict(supported=0, virtual=0, direct=0, abstract=0, native=0, unavailable_signature=0)
    for ordinal, source in enumerate(normal_rows):
        uid = source['method']; owner = source['owner']; slot = source['slot']
        require(_integer(uid, 0, method_capacity) and uid not in seen
                and _integer(owner, 0, len(classes)) and _integer(slot, 0, len(classes[owner]['method_ids'])),
                'Duplicate/out-of-domain normal Method identity')
        seen.add(uid); cls = classes[owner]; facts = class_records[owner]
        require(cls['method_ids'][slot] == uid and method_ranges[owner][0] + slot == uid
                and source['source_sha256'] == cls['origin']['sha256'],
                'Original NMTH row/Class SHA/declared slot identity differs')
        require(type(source['access']) is int and source['modifiers'] == source['access'] & MODIFIERS,
                'Original recognized method modifiers differ')
        require(isinstance(source['name'], str) and isinstance(source['descriptor'], str)
                and source['name'] not in ('<init>', '<clinit>') and source['descriptor'].startswith('('),
                'Original ordinary NMTH method declaration required')
        require(type(source['unavailable']) is bool, 'Original unavailable-signature fact required')
        input_hash.update(json.dumps([ordinal, source], sort_keys=True, separators=(',', ':')).encode() + b'\n')
        reason = ('unsupported_original_Class' if facts['status'] != 1 else
                  'interface_holder' if cls['access'] & 0x200 else
                  'module_info' if cls['access'] & 0x8000 else
                  'static' if source['modifiers'] & 8 else None)
        if reason:
            reasons[reason] = reasons.get(reason, 0) + 1
            continue
        flags = canonical(source['modifiers'], cls['access'], method_facts[uid]); kind = flags >> 24
        rows[uid][3:] = [flags, -2 if kind == 7 else 0, 1]
        counts['supported'] += 1; counts['virtual' if kind == 5 else 'direct'] += 1
        counts['abstract'] += bool(source['modifiers'] & 0x400)
        counts['native'] += bool(source['modifiers'] & 0x100)
        counts['unavailable_signature'] += source['unavailable']
        ordinal_facts[uid] = ordinal
        if kind == 5:
            key = tuple(part.encode('utf-8') for part in
                        (cls['origin']['loader'], cls['name'], source['name'], source['descriptor']))
            selector_candidates.append((key, uid, owner, slot, ordinal))
    selectors = []; selector_hash = hashlib.sha256(); previous = None
    for index, (key, uid, owner, slot, ordinal) in enumerate(sorted(selector_candidates)):
        require(previous is None or previous < key, 'Duplicate logical virtual selector identity')
        previous = key; rows[uid][4] = index
        selectors.append([uid, owner, slot, ordinal])
        selector_hash.update(json.dumps([index, [p.decode('utf-8') for p in key],
            classes[owner]['origin'], uid, owner, slot, ordinal], sort_keys=True, separators=(',', ':')).encode() + b'\n')
    require(len(selectors) == counts['virtual'] and counts['supported'] == counts['virtual'] + counts['direct'],
            'Logical selector cardinality differs')
    return dict(schema='mhn_virtual_identity_source_v1', ABI='MHVR128/1', source_epoch=source_epoch,
        namespace_token=namespace_token, original_method_capacity=method_capacity, original_Class_count=len(classes),
        normal_method_rows=len(seen), original_NMTH_rows_SHA256=input_hash.hexdigest(), counts=counts,
        unsupported_normal_rows=reasons, absent_NMTH_rows=method_capacity-len(seen),
        selector_identity_SHA256=selector_hash.hexdigest(), selector_order='UTF8(loader,Class.binaryName,method.name,descriptor)',
        vmindex_semantics='source-bound logical virtual selector v1; not HotSpot vtable slot, MethodUID or legacy DSPV table ID',
        rows=rows, selectors=selectors, Code_or_target_availability_required=False,
        original_UID_Class_Frame_and_DSPV_identities_unchanged=True,
        interface_resolution_supported=False, receiver_dispatch_implemented=False,
        new_Java_fields=[], new_oop_roots=[], new_executable_Code=False)


def query(model, uid, *, holder=None, slot=None, normal_ordinal=None):
    """Validate the complete UID/selector identity for a metadata consumer."""
    require(_integer(uid, 0, model['original_method_capacity']), 'Original MethodUID required')
    row = model['rows'][uid]
    require(row[0] == uid and row[5] == 1, 'Unsupported virtual declaration')
    if holder is not None: require(row[1] == holder, 'Declaring Class differs')
    if slot is not None: require(row[2] == slot, 'Declared method slot differs')
    kind = row[3] >> 24
    if kind == 5:
        require(_integer(row[4], 0, len(model['selectors'])), 'Logical selector out of range')
        selector = model['selectors'][row[4]]
        require(selector[:3] == row[:3], 'Logical selector inverse identity differs')
        if normal_ordinal is not None: require(selector[3] == normal_ordinal, 'Original NMTH ordinal differs')
    else:
        require(kind == 7 and row[4] == -2, 'Direct canonical identity differs')
    return row


def render(model):
    require(model['ABI'] == 'MHVR128/1' and len(model['rows']) == model['original_method_capacity'],
            'MHVR source model required')
    counts = model['counts']; rows = model['rows']; selectors = model['selectors']
    text = ['option casemap:none', 'EXTERN boom_mhn_method_pool:BYTE', 'EXTERN boom_normal_method_pool:BYTE',
            '.const', 'ALIGN 8', 'PUBLIC '+POOL, 'PUBLIC '+ROWS, 'PUBLIC '+SELECTORS,
            POOL+' DWORD 05256484Dh,1,128,'+str(len(rows)),
            ' QWORD OFFSET boom_mhn_method_pool,OFFSET boom_normal_method_pool,OFFSET '+ROWS+',OFFSET '+SELECTORS,
            ' QWORD '+str(model['source_epoch'])+','+str(model['namespace_token']),
            ' DWORD 32,'+str(len(selectors))+',16,'+str(model['original_Class_count']),
            ' DWORD '+','.join(str(counts[k]) for k in ('supported','virtual','direct'))+',1',
            ' QWORD 0,0,0,0', ROWS+' LABEL BYTE']
    for uid, owner, slot, flags, index, status in rows:
        text += [' DWORD '+','.join(map(str, (uid,owner,slot,flags))),
                 ' QWORD '+str(index), ' DWORD '+str(status)+',0']
    text.append(SELECTORS+' LABEL BYTE')
    text += [' DWORD '+','.join(map(str, row)) for row in selectors]
    text += ['END', '']
    return '\n'.join(text), ['boom_mhn_method_pool', 'boom_normal_method_pool']
