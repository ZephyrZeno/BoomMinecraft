"""Bind JNA's Windows wide-string reader to checked native spans and compact Java strings."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import json
import struct


spec = importlib.util.spec_from_file_location('wide_read', Path(__file__).with_name('jna-scalar-store.py'))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
M, J, require = F.M, F.J, F.require
KERNEL = J.PROVIDERS / 'jna_wide_read.asm.inc'
NAME = 'getWideString'
SIGNATURE = '(J)Ljava/lang/String;'
NATIVE = '(Lcom/sun/jna/Pointer;JJ)Ljava/lang/String;'
MEMORY = 'com/sun/jna/Memory'
STRING = 'java/lang/String'
ROLE = 'JNA-wide-read'
JAVA_ROLE = 'original-wide-read-methods'
EVIDENCE = 'wide_read'
SERVICE = 'boom_jna_wide_read_service'
REPORT = 'boom_jna_wide_read_report'
REPORT_FILE = 'boom-jna-wide-read.bin'
REPORT_SIZE = 64
OWNER_CALLS = 3
STRING_MEMORY = 'com/sun/jna/NativeString$StringMemory'


def check_pointer(raw, data):
    require(len(data) == 10 and data[:3] == b'\x2a\x2a\xb4' and data[5:7] == b'\x1f\xb8'
            and data[9] == 0xb0, 'Unexpected wide pointer reader')
    field, call = (int.from_bytes(data[i:i+2], 'big') for i in (3, 7))
    require(field and call and raw.member(field) == dict(owner=F.POINTER, name='peer', descriptor='J')
            and raw.member(call) == dict(owner=J.OWNER, name=NAME, descriptor=NATIVE, interface=False),
            'Expected Pointer.peer and the original native reader')
    return call


def check_memory(raw, data):
    # Memory checks the offset with a zero length. The owner must bound the scan.
    require(len(data) == 12 and data[:4] == b'\x2a\x1f\x09\xb6'
            and data[6:9] == b'\x2a\x1f\xb7' and data[11] == 0xb0, 'Unexpected wide Memory reader')
    refs = [raw.member(int.from_bytes(data[i:i+2], 'big')) for i in (4, 9)]
    require(refs == [dict(owner=MEMORY, name='boundsCheck', descriptor='(JJ)V', interface=False),
                     dict(owner=F.POINTER, name=NAME, descriptor=SIGNATURE, interface=False)],
            'Memory must check the offset before calling Pointer')


def check_layouts(layouts, shape, compact):
    """Each offset used by the reader depends on the concrete receiver class."""
    require(compact is True and set(layouts) == {F.POINTER, MEMORY, STRING_MEMORY, STRING},
            'Expected three concrete receivers and compact strings')
    ids = {key: row['class_id'] for key, row in layouts.items()}
    require(len(set(ids.values())) == 4 and all(type(i) is int and i > 0 for i in ids.values()),
            'Expected distinct receiver types')
    for name, row in layouts.items():
        loader = 'bootstrap' if name == STRING else 'vanilla-application'
        require(row['name'] == name and row['defining_loader'] == loader and row['candidate']['class'] == ids[name],
                'Unexpected layout or loader')

    def fields(name, payload, refs, expected):
        obj = layouts[name]['candidate']
        actual = [(v['member']['owner'], v['member']['index'], v['member']['name'], v['member']['descriptor'],
                   v['offset'], v['storage_bytes'], v['reference']) for v in obj['fields']]
        require((obj['payload_bytes'], obj['reference_prefix'], actual) == (payload, refs, expected),
                'Unsupported field layout for ' + name)

    def peer(offset):
        return ids[F.POINTER], 1, 'peer', 'J', offset, 8, False

    def size(offset):
        return ids[MEMORY], 3, 'size', 'J', offset, 8, False

    cleaner = (ids[MEMORY], 2, 'cleanable', 'Lcom/sun/jna/internal/Cleaner$Cleanable;', 0, 8, True)
    outer = (ids[STRING_MEMORY], 0, 'this$0', 'Lcom/sun/jna/NativeString;', 8, 8, True)
    fields(F.POINTER, 8, 0, [peer(0)])
    fields(MEMORY, 24, 1, [cleaner, peer(8), size(16)])
    fields(STRING_MEMORY, 32, 2, [cleaner, outer, peer(16), size(24)])
    sid = ids[STRING]
    fields(STRING, 14, 1, [(sid, 0, 'value', '[B', 0, 8, True), (sid, 2, 'hash', 'I', 8, 4, False),
                           (sid, 1, 'coder', 'B', 12, 1, False), (sid, 3, 'hashIsZero', 'Z', 13, 1, False)])
    expected = dict(class_id=sid, source_sha256=layouts[STRING]['source_sha256'], payload_bytes=14,
                    reference_prefix=1, fields=4, value_offset=0, coder_offset=12, hash_offset=8,
                    hash_is_zero_offset=13)
    require(all(shape[k] == v for k, v in expected.items()), 'String literal and runtime layouts differ')


def qualify(summary, sources, selection, memory, trace, request, stops):
    """Require original, not yet linked wrappers and their unique native dependency."""
    M.validate(memory)
    for item in memory['entries']:
        implementation = selection['selected_runtime_provider_natives'][str(item['method'])]
        require(implementation['family'] == 'jna_memory' and all(implementation[k] == v for k, v in item.items()),
                'Expected the active JNA memory owner')

    def original_class(owner):
        loader = 'bootstrap' if owner == STRING else 'vanilla-application'
        cls = sources.lookup(loader, owner)
        require(cls and cls['name'] == owner and cls['origin']['loader'] == loader
                and not cls['origin'].get('generated'), 'Incorrect class or loader')
        blob, refs = J.A.original_class(summary, cls)
        digest = sha256(blob).hexdigest()
        selected = [v for v in selection['selected_classes'] if v['class_id'] == cls['id']]
        require(len(selected) == 1 and selected[0]['name'] == owner
                and selected[0]['source_sha256'] == cls['origin']['sha256'] == digest,
                'Changed original class')
        if owner == STRING:
            require(cls['origin']['source_id'] == 'jdk:java.base', 'Unexpected String source')
        else:
            require(cls['origin']['source_id'] == J.JAR and len(refs) == 1
                    and refs[0]['digest']['sha256'] == J.JAR_SHA, 'Unexpected JNA version')
        raw = J.I.Source(blob)
        require(raw.name == owner, 'Unexpected class name')
        return cls, raw, digest

    def original(owner, name, descriptor):
        cls, raw, digest = original_class(owner)
        uid, method = M._unique(cls, raw, name, descriptor)
        code = raw.code(method)
        require(raw.name == owner and method['access'] == (264 if owner == J.OWNER else 1)
                and (code is None) == (owner == J.OWNER), 'Unexpected method signature or access')
        data = code['bytes'] if code else None
        fact = dict(UID=uid, class_id=cls['id'], name=name, descriptor=descriptor, source_sha256=digest,
                    code_sha256=sha256(data).hexdigest() if code else None)
        return fact, raw, data

    native, _, _ = original(J.OWNER, NAME, NATIVE)
    pointer, raw, data = original(F.POINTER, NAME, SIGNATURE)
    constant = check_pointer(raw, data)
    checked, raw, data = original(MEMORY, NAME, SIGNATURE)
    check_memory(raw, data)
    originals = {name: original_class(name)[0] for name in (STRING, STRING_MEMORY, MEMORY, F.POINTER)}
    layouts = {}
    with J.A.checked(summary['layouts']).open(encoding='utf8') as stream:
        for line in stream:
            row = json.loads(line)
            cls = originals.get(row['name'])
            if cls and row['class_id'] == cls['id']:
                require(row['name'] not in layouts and row['source_sha256'] == cls['origin']['sha256'],
                        'Ambiguous or stale layout')
                layouts[row['name']] = row
    literals = summary['string_literals']
    uid, cid = native['UID'], native['class_id']
    require(cid == memory['class_id'] and native['source_sha256'] == memory['class_sha256']
            and trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                            f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Missing original native frame')
    require(request['verified'] and not request['deferred_UIDs'] and not request['dispatch_rows_pruned'],
            'Unresolved or pruned request')
    roots = {row['UID']: row for row in request['original_method_roots']}
    for item in (pointer, checked):
        host = roots[item['UID']]
        require(host['ClassID'] == item['class_id'] and host['origin']['sha256'] == item['source_sha256']
                and host['Code_SHA256'] == item['code_sha256'] and host['name'] == NAME
                and host['descriptor'] == SIGNATURE and not host['already_selected_Code'],
                'Unverified original getter')
    calls = [v for v in request['calls'] if v['kind'] == 'native']
    require(len(calls) == 1 and calls[0] == dict(caller=pointer['UID'], PC=6, constant=constant, opcode=184,
            target=uid, defining_class=cid, kind='native',
            member=dict(owner=J.OWNER, name=NAME, descriptor=NATIVE, interface=False)),
            'Missing original native read edge')
    require(len(stops) >= 2 and len({s['actual_execution']['path'] for s in stops}) == len(stops),
            'Independent observations required')
    for stop in stops:
        target = stop['target']
        require(stop['verified'] and stop['next_is_original_Java_Code_gap']
                and stop['actual_build'] == request['actual_build'] and stop['actual_PE'] == request['actual_PE']
                and target['UID'] == checked['UID'] and target['Code_SHA256'] == checked['code_sha256']
                and stop['diagnostic']['canonical_symbol'] == 'boom_m' + str(checked['UID']),
                'Observed a different Memory method')
    entry = dict(method=uid, class_id=cid, owner=J.OWNER, name=NAME, descriptor=NATIVE, access=264,
                 class_sha256=native['source_sha256'], loader='vanilla-application', source_id=J.JAR,
                 operation=1, width=2)
    proof = dict(verified=True, class_id=cid, class_sha256=native['source_sha256'], entries=[entry],
                 pointer=pointer, memory=checked, layouts=layouts, shape=literals['source_layout'],
                 compact=literals['compact_strings'], pointer_id=pointer['class_id'],
                 pointer_sha256=pointer['source_sha256'],
                 calls=[dict(edge=calls[0], Code_SHA256=pointer['code_sha256'], descriptor=SIGNATURE)],
                 actual_parent=request['actual_build'],
                 actual_PE=request['actual_PE'], native_executed=False, full_game_ready=False)
    validate(proof)
    return proof


def validate(proof):
    entry, = proof['entries']
    wrapper, = proof['calls']
    call, pointer = wrapper['edge'], proof['pointer']
    uid, cid = entry['method'], proof['class_id']
    layouts = proof['layouts']
    check_layouts(layouts, proof['shape'], proof['compact'])
    require(proof['verified'] and type(uid) is int and uid > 0
            and entry == dict(method=uid, class_id=cid, owner=J.OWNER, name=NAME, descriptor=NATIVE,
                              access=264, class_sha256=proof['class_sha256'], loader='vanilla-application',
                              source_id=J.JAR, operation=1, width=2)
            and all(proof[key]['class_id'] == layouts[name]['class_id']
                    and proof[key]['source_sha256'] == layouts[name]['source_sha256']
                    for key, name in [('memory', MEMORY), ('pointer', F.POINTER)])
            and all(proof[k]['name'] == NAME and proof[k]['descriptor'] == SIGNATURE for k in ('memory', 'pointer'))
            and proof['pointer_id'] == pointer['class_id'] and proof['pointer_sha256'] == pointer['source_sha256']
            and wrapper['Code_SHA256'] == pointer['code_sha256'] and wrapper['descriptor'] == SIGNATURE
            and call['member'] == dict(owner=J.OWNER, name=NAME, descriptor=NATIVE, interface=False)
            and call['defining_class'] == cid and call['kind'] == 'native'
            and call['target'] == uid and call['caller'] == proof['pointer']['UID'] and call['PC'] == 6
            and call['opcode'] == 184 and 0 < call['constant'] <= 65535,
            'Wrong Windows wide string contract')


def providers(proof, reference):
    validate(proof)
    entry, = proof['entries']
    return {str(entry['method']): dict(entry, family='jna_wide_read', qualified_Source=reference)}


def install(selection, proof, reference):
    validate(proof)
    entry, = proof['entries']
    key = str(entry['method'])
    natives = dict(selection['selected_runtime_provider_natives'])
    require(key not in natives and key not in selection['selected_methods']
            and 'boom_m' + key not in selection['unprovided_diagnostic_symbols'], 'Unexpected provider collision')
    natives.update(providers(proof, reference))
    return dict(selection, selected_runtime_provider_natives=natives)


def project(proof):
    validate(proof)
    names = {'JWR_STRING_MEMORY': STRING_MEMORY, 'JWR_MEMORY': MEMORY, 'JWR_POINTER': F.POINTER, 'JWR_STRING': STRING}
    labels = {tag: 'boom_layout' + str(proof['layouts'][name]['class_id']) for tag, name in names.items()}
    imports = dict.fromkeys(labels.values(), 'BYTE')
    imports.update(boom_heap_ptr='QWORD', boom_heap_contains='PROC', boom_object_check='PROC',
                   boom_heap_alloc='PROC', boom_object_new='PROC')
    source = F.render_adapters(proof, KERNEL, SERVICE, **imports)
    for tag, label in labels.items():
        source = source.replace(tag, label)
    return source


def project_entry(previous):
    return F.append_writer(previous, 'jbp_report_name', 'boom_jna_invoke_pointer_report',
                           'jna_wide_read_report_name', REPORT, REPORT_FILE, REPORT_SIZE, old_size=96)


def decode(data):
    require(len(data) == REPORT_SIZE, 'Truncated wide read report')
    fields = struct.unpack('<12IQ2I', data)
    require(fields[:4] == (0x4452574a, 1, REPORT_SIZE, 2), 'Wrong wide read report')
    completed, rejected, borrowed, released, latin, wide, empty, missing, units, scans, errors = fields[4:]
    require(completed + missing <= borrowed == released <= completed + rejected and not errors
            and completed == latin + wide and empty <= latin and scans <= completed + rejected
            and units >= completed - empty and (completed > empty or not units),
            'Inconsistent wide read accounting')
    return dict(completed=completed, rejected=rejected, borrowed=borrowed, released=released,
                latin=latin, utf16=wide, empty=empty, unterminated=missing, units=units, pointer_scans=scans)


def empty_report():
    return dict(completed=0, rejected=0, borrowed=0, released=0, latin=0, utf16=0, empty=0, unterminated=0,
                units=0, pointer_scans=0)
