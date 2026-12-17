"""Bind the Win64 volume queries in a Java 21 WindowsNativeDispatcher."""
from pathlib import Path
import copy
import hashlib
import importlib.util


spec = importlib.util.spec_from_file_location('volume_path', Path(__file__).with_name('windows-volume-path-source.py'))
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
A, R, I, Z, require = V.A, V.R, V.I, V.Z, V.require
OWNER, POOL = V.OWNER, V.POOL
VOLUME = OWNER+'$VolumeInformation'
DISK = OWNER+'$DiskFreeSpace'
STRING = 'Ljava/lang/String;'
SERVICE = 'boom_windows_nio_volume_info'
KERNEL = V.ROOT/'native/providers/windows_nio_volume_info.asm.inc'
RULE = 'WindowsNativeDispatcher.volume_queries'
# The operation index is passed in R9D by each generated adapter.
QUERIES = (('WVI_VOLUME', 'GetVolumeInformation', VOLUME), ('WVI_DRIVE', 'GetDriveType', None),
           ('WVI_SPACE', 'GetDiskFreeSpaceEx', DISK), ('WVI_SECTOR', 'GetDiskFreeSpace', DISK))
FIELDS = {
    VOLUME: (('WVI_FS_NAME', 'fileSystemName', STRING), ('WVI_LABEL', 'volumeName', STRING),
             ('WVI_SERIAL', 'volumeSerialNumber', 'I'), ('WVI_FLAGS', 'flags', 'I')),
    DISK: (('WVI_AVAILABLE', 'freeBytesAvailable', 'J'), ('WVI_TOTAL', 'totalNumberOfBytes', 'J'),
           ('WVI_FREE', 'totalNumberOfFreeBytes', 'J'), ('WVI_BYTES_PER_SECTOR', 'bytesPerSector', 'J')),
}


def descriptors(result):
    if result is None:
        return '('+STRING+')I', '(J)I'
    obj = 'L'+result+';'
    return '('+STRING+')'+obj, '(J'+obj+')V'


def checked_layout(cls, raw, layout):
    """Replay ABI 2 packing from all original instance fields before using any offset."""
    owner = cls['name']
    cid = cls['id']
    require(owner in FIELDS and raw.name == owner and raw.parent == 'java/lang/Object'
            and layout['class_id'] == cid and layout['name'] == owner and layout['diagnostic'] is None
            and layout['defining_loader'] == 'bootstrap' and layout['source_sha256'] == cls['origin']['sha256'],
            'Wrong dispatcher result class, source identity or layout')
    expected = {(n, d): alias for alias, n, d in FIELDS[owner]}
    fields = []
    for index, field in enumerate(raw.fields):
        if field['access'] & 8:
            continue
        name, desc = field['name'], field['descriptor']
        require((name, desc) in expected and field['access'] == 2, 'Unexpected instance field')
        member = dict(owner=cid, index=index, name=name, descriptor=desc, access=field['access'])
        fields.append(dict(member=member, reference=desc == STRING, storage_bytes=4 if desc == 'I' else 8))
    fields.sort(key=lambda f: (not f['reference'], -f['storage_bytes']))
    offsets, size = {}, 0
    for field in fields:
        width = field['storage_bytes']
        size = (size+width-1) & -width
        field['offset'] = size
        member = field['member']
        offsets[expected[member['name'], member['descriptor']]] = size
        size += width
    refs = sum(f['reference'] for f in fields)
    require(len(fields) == len(offsets) == len(expected) and layout['candidate'] == {
        'class': cid, 'payload_bytes': size, 'reference_prefix': refs, 'fields': fields},
        'Incomplete result object or different field packing')
    return dict(class_id=cid, owner=owner, payload_bytes=size, reference_prefix=refs, offsets=offsets)


def call_site(raw, wrapper, query):
    _, name, result = query
    desc, native = descriptors(result)
    code = raw.code(wrapper)
    require(wrapper['access'] == 8 and wrapper['name'] == name and wrapper['descriptor'] == desc and code,
            'Expected original static Java volume wrapper')
    ops = list(I.stream(code['bytes']))
    sites = []
    for index, op in enumerate(ops):
        if op['opcode'] != 184:
            continue
        cp = op['operand']['Constant']
        method = raw.member(cp)
        if method != dict(owner=OWNER, name=name+'0', descriptor=native, interface=False):
            continue
        pos = index - (2 if result else 1)
        require(pos >= 0 and ops[pos]['opcode'] == 182 and (not result or ops[index-1]['opcode'] == 44),
                'Expected NativeBuffer.address followed by the optional result local')
        address = ops[pos]
        require(raw.member(address['operand']['Constant']) == dict(
            owner='sun/nio/fs/NativeBuffer', name='address', descriptor='()J', interface=False),
            'Wrong native path address source')
        if result:
            require(pos >= 3 and [x['opcode'] for x in ops[pos-3:pos]] == [183, 77, 43]
                    and raw.member(ops[pos-3]['operand']['Constant']) == dict(
                        owner=result, name='<init>', descriptor='()V', interface=False),
                    'Expected original result initialization and NativeBuffer local')
        sites.append(dict(PC=op['pc'], CP=cp, opcode=184, target=method, address_PC=address['pc']))
    require(len(sites) == 1, 'Exactly one matching native invocation required')
    return sites[0], hashlib.sha256(code['bytes']).hexdigest()


def qualify(summary, classes, layouts, selection, trace, diagnostics, observation, reference):
    ref = A.artifact(reference)
    require(ref['digest']['sha256'] == V.N.PINNED['WindowsNativeDispatcher.c'], 'Wrong JDK native source')
    hosts = {c['name']: c for c in classes}
    require(set(hosts) == {OWNER, VOLUME, DISK} and len(classes) == 3, 'Incomplete original volume classes')
    inputs = [ref, *[A.artifact(p) for p in (KERNEL, __file__, V.__file__, V.W.__file__, V.N.__file__,
                                           V.W.C.__file__, I.__file__, R.__file__, Z.__file__)]]
    declared, results = {}, {}
    for name, cls in hosts.items():
        origin = cls['origin']
        require(origin['loader'] == 'bootstrap' and origin['source_id'] == 'jdk:java.base'
                and origin['java_class_major'] == 65 and not origin.get('generated')
                and any(c['class_id'] == cls['id'] and c['source_sha256'] == origin['sha256']
                        for c in selection['selected_classes']), 'Selected Java 21 bootstrap class required')
        blob, backing = A.original_class(summary, cls)
        inputs.extend(backing)
        raw = I.Source(blob)
        require(raw.name == name and hashlib.sha256(blob).hexdigest() == origin['sha256']
                and len(cls['method_ids']) == len(raw.methods), 'Wrong class bytes or method inventory')
        declared[name] = raw
        if name in FIELDS:
            matches = [row for row in layouts if row['class_id'] == cls['id']]
            require(len(matches) == 1, 'Missing or duplicate result layout')
            results[name] = checked_layout(cls, raw, matches[0])

    def find(owner, name, desc):
        cls, raw = hosts[owner], declared[owner]
        rows = [(uid, m) for uid, m in zip(cls['method_ids'], raw.methods, strict=True)
                if m['name'] == name and m['descriptor'] == desc]
        require(len(rows) == 1, 'Missing or duplicate original method')
        return rows[0]

    def selected(owner, uid, method, digest):
        cls = hosts[owner]
        fact = dict(class_id=cls['id'], name=method['name'], descriptor=method['descriptor'],
                    code_sha256=digest, source_sha256=cls['origin']['sha256'])
        require(selection['selected_methods'].get(str(uid)) == fact, 'Original method must already be compiled')
        return dict(method=uid, **fact)

    for name, row in results.items():
        uid, ctor = find(name, '<init>', '()V')
        row['constructor'] = selected(name, uid, ctor, hashlib.sha256(declared[name].code(ctor)['bytes']).hexdigest())

    dispatcher = hosts[OWNER]
    cid = dispatcher['id']
    origin = dispatcher['origin']
    bindings = []
    for operation, query in enumerate(QUERIES):
        _, name, result = query
        desc, native_desc = descriptors(result)
        uid, method = find(OWNER, name+'0', native_desc)
        caller, wrapper = find(OWNER, name, desc)
        site, digest = call_site(declared[OWNER], wrapper, query)
        fact = selected(OWNER, caller, wrapper, digest)
        symbol = 'boom_m'+str(uid)
        require(method['access'] == 266 and declared[OWNER].code(method) is None
                and str(uid) not in selection['selected_methods']
                and str(uid) not in selection['selected_runtime_provider_natives']
                and symbol in selection['unprovided_diagnostic_symbols'], 'Expected an unprovided static native')
        matches = [m for m in Z.STUB.finditer(diagnostics) if m[1] == symbol]
        require(len(matches) == 1, 'Expected one canonical diagnostic')
        row = int(matches[0][2])
        words = [row, 2, cid, uid, site['CP'], 184]
        require(diagnostics.count(f'boom_diagnostic_row{row} DWORD '+','.join(map(str, words))+'\n') == 1
                and trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n DWORD 0,{cid}\n QWORD 0\n') == 1,
                'Native diagnostic or trace row differs')
        observed = observation['target']['UID'] == uid
        if observed:
            require(observation['verified'] and observation['diagnostic']['DWORDs'] == words
                    and observation['diagnostic']['canonical_stop'] == matches[0][0]
                    and observation['original_Context']['UID'] == caller
                    and observation['original_Context']['PC'] == site['address_PC']
                    and observation['target']['origin'] == origin, 'Observed entry does not match the native call')
        native = dict(method=uid, class_id=cid, owner=OWNER, name=name+'0', descriptor=native_desc,
                      class_sha256=origin['sha256'], access=266, loader='bootstrap', source_id='jdk:java.base',
                      operation=operation, diagnostic_row=row)
        bindings.append(dict(native=native, caller=fact, site=site, observed=observed))
    require(sum(b['observed'] for b in bindings) == 1, 'Missing original launch observation')
    return dict(verified=True, rule=RULE, bindings=bindings, layouts=results, inputs=inputs,
                new_registered_root_cells=0, new_original_Java_Code=0, new_namespace_IDs=0,
                Source_only=True, full_game_ready=False)


def validated(proof):
    require(proof['verified'] and proof['rule'] == RULE and A.artifact(KERNEL) in proof['inputs']
            and len(proof['bindings']) == len(QUERIES), 'Expected the complete qualified volume source')
    natives = [b['native'] for b in proof['bindings']]
    for op, (n, (_, name, result)) in enumerate(zip(natives, QUERIES, strict=True)):
        require((n['owner'], n['name'], n['descriptor'], n['access'], n['operation']) ==
                (OWNER, name+'0', descriptors(result)[1], 266, op), 'Unexpected volume operation')
    require(len({n['method'] for n in natives}) == len(natives), 'Duplicate method ID')
    return natives


def project(previous, proof, path, directory):
    natives = validated(proof)
    module = V.W.C.SPECS['attributes'][0]
    attributes, _ = V.W.C.project((V.ROOT/'native/providers'/module).read_text('utf8'), 'attributes')
    start = V.W.project('option casemap:none\n'+attributes+'\nEND\n', directory)
    require(previous == V.project(start, path, directory) and all(
        (n['class_id'], n['class_sha256']) == (path['native']['class_id'], path['native']['class_sha256'])
        for n in natives), 'Wrong dispatcher or installed NIO service')
    header = [f'{alias} EQU {op}' for op, (alias, _, _) in enumerate(QUERIES)]
    for owner, layout in ((VOLUME, 'WVI_VOLUME_LAYOUT'), (DISK, 'WVI_DISK_LAYOUT')):
        row = proof['layouts'][owner]
        symbol = 'boom_layout'+str(row['class_id'])
        header.extend([f'EXTERN {symbol}:BYTE', f'{layout} TEXTEQU <{symbol}>'])
        header.extend(f'{alias} EQU {row["offsets"][alias]}' for alias, _, _ in FIELDS[owner])
    entries = []
    for n in natives:
        uid = n['method']
        header.append(f'EXTERN boom_trace_method{uid}:BYTE')
        entries.append(f'PUBLIC boom_m{uid}\nPUBLIC boom_m{uid}_native\n')
        entries.append(R.native_adapter(uid, n['class_id'], POOL, SERVICE, n['operation']))
    return previous[:-4]+'\n'.join(header)+'\n'+KERNEL.read_text('utf8')+'\n'+''.join(entries)+'END\n'


def install(selection, diagnostics, proof, source_ref):
    natives = validated(proof)
    symbols = ['boom_m'+str(n['method']) for n in natives]
    after, retirement = Z.retire(diagnostics, symbols, factories=set(), allowed_missing=set())
    require(Z.restore(after, retirement) == diagnostics and
            [r['row'] for r in retirement['retired']] == [n['diagnostic_row'] for n in natives],
            'Only the four exact original stops may be retired')
    updated = copy.deepcopy(selection)
    table = updated['selected_runtime_provider_natives']
    for n, symbol in zip(natives, symbols, strict=True):
        key = str(n['method'])
        require(key not in table and symbol in selection['unprovided_diagnostic_symbols'], 'Already installed')
        table[key] = dict(n, family='Windows_NIO_volume_queries', qualified_Source=source_ref)
    updated['unprovided_diagnostic_symbols'] = sorted(set(selection['unprovided_diagnostic_symbols'])-set(symbols))
    delta = A.source_difference(selection, updated)
    require(not delta['new_method_ids'] and not delta['new_Class_states']
            and delta['source_map_added_counts']['selected_runtime_provider_natives'] == len(natives),
            'Unexpected change to the original selection')
    return updated, after, retirement, delta
