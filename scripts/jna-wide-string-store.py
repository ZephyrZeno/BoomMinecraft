"""Bind JNA's Windows wide-string writer to the original char[] conversion and Job128."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('wide_store', Path(__file__).with_name('jna-scalar-store.py'))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
M, J, require = F.M, F.J, F.require
KERNEL = J.PROVIDERS / 'jna_wide_store.asm.inc'
NAME = 'setWideString'
SIGNATURE = '(JLjava/lang/String;)V'
NATIVE = '(Lcom/sun/jna/Pointer;JJLjava/lang/String;)V'
MEMORY = 'com/sun/jna/Memory'
STRING = 'java/lang/String'
ROLE = 'JNA-wide-store'
JAVA_ROLE = 'original-wide-store-methods'
EVIDENCE = 'wide_store'
SERVICE = 'boom_jna_wide_store_service'
REPORT = 'boom_jna_wide_store_report'
REPORT_FILE = 'boom-jna-wide-store.bin'
REPORT_SIZE = 48
OWNER_CALLS = 2


def check_pointer(raw, data):
    require(len(data) == 11 and data[:3] == b'\x2a\x2a\xb4'
            and data[5:8] == b'\x1f\x2d\xb8' and data[10] == 0xb1, 'Unexpected wide pointer wrapper')
    field, call = (int.from_bytes(data[i:i+2], 'big') for i in (3, 8))
    require(field and call and raw.member(field) == dict(owner=F.POINTER, name='peer', descriptor='J')
            and raw.member(call) == dict(owner=J.OWNER, name=NAME, descriptor=NATIVE, interface=False),
            'Expected Pointer.peer and the original native wide string setter')
    return call


def check_memory(raw, data):
    # boundsCheck(offset, (value.length() + 1L) * Native.WCHAR_SIZE)
    require(len(data) == 24 and data[:4] == b'\x2a\x1f\x2d\xb6'
            and data[6:10] == b'\x85\x0a\x61\xb2' and data[12:15] == b'\x85\x69\xb6'
            and data[17:21] == b'\x2a\x1f\x2d\xb7' and data[23] == 0xb1,
            'Unexpected wide Memory bounds check')
    refs = [raw.member(int.from_bytes(data[i:i+2], 'big')) for i in (4, 10, 15, 21)]
    require(refs == [dict(owner=STRING, name='length', descriptor='()I', interface=False),
                     dict(owner=J.OWNER, name='WCHAR_SIZE', descriptor='I'),
                     dict(owner=MEMORY, name='boundsCheck', descriptor='(JJ)V', interface=False),
                     dict(owner=F.POINTER, name=NAME, descriptor=SIGNATURE, interface=False)],
            'Wide Memory store must check the full span before calling Pointer')


def qualify(summary, sources, selection, memory, trace, request, stops):
    """Require original, not yet linked wrappers and their unique native dependency."""
    M.validate(memory)
    for item in memory['entries']:
        implementation = selection['selected_runtime_provider_natives'][str(item['method'])]
        require(implementation['family'] == 'jna_memory' and all(implementation[k] == v for k, v in item.items()),
                'Expected the active JNA memory owner')

    def original(owner, name, descriptor):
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
    chars, _, _ = original(STRING, 'toCharArray', '()[C')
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
                'Unverified original setter')
    calls = [v for v in request['calls'] if v['kind'] == 'native']
    require(len(calls) == 1 and calls[0] == dict(caller=pointer['UID'], PC=7, constant=constant, opcode=184,
            target=uid, defining_class=cid, kind='native',
            member=dict(owner=J.OWNER, name=NAME, descriptor=NATIVE, interface=False)),
            'Missing original native write edge')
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
                 pointer=pointer, memory=checked, chars=chars, pointer_id=pointer['class_id'],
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
    chars = proof['chars']
    require(proof['verified'] and type(uid) is int and uid > 0
            and entry == dict(method=uid, class_id=cid, owner=J.OWNER, name=NAME, descriptor=NATIVE,
                              access=264, class_sha256=proof['class_sha256'], loader='vanilla-application',
                              source_id=J.JAR, operation=1, width=2)
            and (chars['name'], chars['descriptor']) == ('toCharArray', '()[C')
            and all(proof[k]['name'] == NAME and proof[k]['descriptor'] == SIGNATURE for k in ('memory', 'pointer'))
            and proof['pointer_id'] == pointer['class_id'] and proof['pointer_sha256'] == pointer['source_sha256']
            and wrapper['Code_SHA256'] == pointer['code_sha256'] and wrapper['descriptor'] == SIGNATURE
            and call['member'] == dict(owner=J.OWNER, name=NAME, descriptor=NATIVE, interface=False)
            and call['defining_class'] == cid and call['kind'] == 'native'
            and call['target'] == uid and call['caller'] == proof['pointer']['UID'] and call['PC'] == 7
            and call['opcode'] == 184 and 0 < call['constant'] <= 65535,
            'Wrong Windows wide string contract')


def providers(proof, reference):
    validate(proof)
    entry, = proof['entries']
    return {str(entry['method']): dict(entry, family='jna_wide_store', qualified_Source=reference)}


def install(selection, proof, reference):
    validate(proof)
    entry, = proof['entries']
    key = str(entry['method'])
    natives = dict(selection['selected_runtime_provider_natives'])
    chars = proof['chars']
    require(key not in natives and key not in selection['selected_methods']
            and 'boom_m' + key not in selection['unprovided_diagnostic_symbols']
            and selection['selected_methods'][str(chars['UID'])] ==
            {k: v for k, v in chars.items() if k != 'UID'}, 'Unexpected provider collision or String method')
    natives.update(providers(proof, reference))
    return dict(selection, selected_runtime_provider_natives=natives)


def project(proof):
    validate(proof)
    layout = 'boom_layout' + str(proof['chars']['class_id'])
    chars = 'boom_m' + str(proof['chars']['UID'])
    imports = {layout: 'BYTE', chars: 'PROC', 'boom_heap_ptr': 'QWORD',
               'boom_heap_contains': 'PROC', 'boom_object_check': 'PROC'}
    source = F.render_adapters(proof, KERNEL, SERVICE, **imports)
    return source.replace('JWS_STRING_LAYOUT', layout).replace('JWS_STRING_CHARS', chars)


def project_entry(previous):
    return F.append_writer(previous, 'jpl_report_name', 'boom_jna_pointer_load_report',
                           'jws_report_name', REPORT, REPORT_FILE, REPORT_SIZE, old_size=32)


def decode(data):
    require(len(data) == REPORT_SIZE, 'Truncated wide store report')
    fields = struct.unpack('<8I2Q', data)
    require(fields[:4] == (0x53574e4a, 1, REPORT_SIZE, 2) and not fields[-1], 'Wrong wide store report')
    completed, rejected, borrowed, released, size = fields[4:9]
    require(completed <= borrowed == released <= completed + rejected and size % 2 == 0
            and size >= completed * 2 and (completed or not size), 'Inconsistent wide store accounting')
    return dict(completed=completed, rejected=rejected, borrowed=borrowed, released=released, written_bytes=size)


def empty_report():
    return dict(completed=0, rejected=0, borrowed=0, released=0, written_bytes=0)
