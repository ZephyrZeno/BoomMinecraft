"""Bind Windows local-hostname natives to original declarations and ASM Code.

The compiler emits immutable metadata and original native trace boundaries.
Winsock lifetime, bounded queries, String allocation and codec execution are
assembly. General charset conversion calls selected original Java-to-ASM
methods, never a JVM or a host-language decoder.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import re

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location('hostname_' + name, ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


A = load('original-source-delta')
Z = load('original-diagnostic-retirement-source')
T = load('windows-timezone-source')
need = A.require
KERNEL = ROOT / 'native/providers/inet_local_hostname.asm.inc'
HEAP = ROOT / 'native/runtime/heap.asm'
POOL = 'boom_inet_local_hostname_pool'
SERVICE = 'boom_inet_local_hostname_service'
HOSTS = ('java/net/Inet4AddressImpl', 'java/net/Inet6AddressImpl')
CALLBACKS = (
    ('constructor', 'java/lang/String', '<init>', '([BLjava/nio/charset/Charset;)V', 1),
    ('charset', 'java/nio/charset/Charset', 'forName', '(Ljava/lang/String;)Ljava/nio/charset/Charset;', 9),
    ('encoding', 'jdk/internal/util/StaticProperty', 'jnuEncoding', '()Ljava/lang/String;', 9),
)
ENCODINGS = [('UTF-8', 1), ('8859_1', 2), ('ISO8859-1', 2), ('ISO8859_1', 2),
             ('ISO646-US', 3), ('Cp1252', 4), ('utf-16le', 4)]
REFERENCES = {
    'Inet4AddressImpl.c': '0501d7501827f229362971efaa394486dbc4a9ca942adcdfb5e5125277a8d3f3',
    'Inet6AddressImpl.c': 'f1d44b786f7406900da56845365b5069b6a515d50bfba4dd21916488ccf4fd5b',
    'jni_util.c': '31596047469d6107b1e515eb04f3e9a9d98719ba50d2d9d753309eef51b2ce94',
}


def references(refs):
    need(set(refs) == set(REFERENCES), 'Exact Windows/JNU reference set required')
    rows = []
    for name, expected in REFERENCES.items():
        ref = refs[name]
        path = A.checked(ref)
        need(ref['digest']['sha256'] == expected, 'Locked upstream native semantics required: ' + name)
        rows.append(ref)
    return rows


def qualify(sources, selection, trace, diagnostics, refs):
    inputs = references(refs)
    heap = HEAP.read_text('utf8')
    contains = heap.split('boom_heap_contains PROC\n', 1)[1].split('boom_heap_contains ENDP', 1)[0]
    need(not re.search(r'(?m)^\s*call\b', contains)
         and 'xchg DWORD PTR [rcx+8], eax' in heap and 'mov DWORD PTR [rbx+8], 0' in heap,
         'Source heap lock8 and nonallocating/nonsynchronizing contains contract required')
    inputs.append(A.artifact(HEAP))
    selected_classes = {row['class_id']: row for row in selection['selected_classes']}
    classes = {}
    raws = {}

    def original(name):
        if name not in classes:
            host = sources.lookup('bootstrap', name)
            need(host is not None and host['origin']['source_id'] == 'jdk:java.base'
                 and host['origin']['loader'] == 'bootstrap' and host['origin']['java_class_major'] == 65
                 and not host['origin'].get('generated') and not host['origin'].get('transformed'),
                 'Untransformed original bootstrap Java21 class required')
            need(host['id'] in selected_classes and selected_classes[host['id']]['source_sha256'] == host['origin']['sha256'],
                 'Source-bound selected original Class state required')
            raw = sources.raw(host)
            need(raw.name == name and len(raw.methods) == len(host['method_ids']), 'Complete original method inventory required')
            _, backing = A.original_class(sources.summary, host)
            inputs.extend(backing)
            classes[name], raws[name] = host, raw
        return classes[name], raws[name]

    def member(owner, name, descriptor):
        host, raw = original(owner)
        matches = [(uid, method) for uid, method in zip(host['method_ids'], raw.methods)
                   if (method['name'], method['descriptor']) == (name, descriptor)]
        need(len(matches) == 1, 'Unique original declaration required')
        uid, method = matches[0]
        code = raw.code(method)
        return host, raw, uid, method, code

    methods = []
    for operation, owner in enumerate(HOSTS):
        host, raw, uid, method, code = member(owner, 'getLocalHostName', '()Ljava/lang/String;')
        need(method['access'] == 0x101 and code is None and str(uid) not in selection['selected_methods'],
             'Original unprovided public instance native required')
        row = f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{host["id"]}\n DWORD 0,{host["id"]}\n QWORD 0\n'
        need(trace.count(row) == 1, 'Complete original native Trace row required')
        stops = [match for match in Z.STUB.finditer(diagnostics) if match[1] == 'boom_m' + str(uid)]
        need(len(stops) == 1, 'Canonical current native diagnostic owner required')
        ident = int(stops[0][2])
        need(diagnostics.count(f'boom_diagnostic_row{ident} DWORD {ident},2,{host["id"]},{uid},') == 1,
             'Original native diagnostic category and identity required')
        methods.append(dict(method=uid, class_id=host['id'], owner=owner, name=method['name'],
            descriptor=method['descriptor'], access=method['access'], source_sha256=host['origin']['sha256'],
            diagnostic_row=ident, trace_row=row, operation=operation, native_Code_absent=True))

    callbacks = {}
    for key, owner, name, descriptor, access in CALLBACKS:
        host, raw, uid, method, code = member(owner, name, descriptor)
        need(method['access'] == access and code is not None, 'Original Java callback Code required')
        fact = dict(class_id=host['id'], name=name, descriptor=descriptor,
                    code_sha256=hashlib.sha256(code['bytes']).hexdigest(), source_sha256=host['origin']['sha256'])
        symbol = 'boom_m' + str(uid)
        need(selection['selected_methods'].get(str(uid)) == fact and symbol in selection['selected_function_sha256']
             and not any(match[1] == symbol for match in Z.STUB.finditer(diagnostics)),
             'Callback must be selected original ASM Code, not a diagnostic')
        pattern = (rf'^boom_trace_method{uid} DWORD {uid},(\d+)\n QWORD OFFSET boom_t{host["id"]}\n'
                   rf' DWORD {len(code["bytes"])},{host["id"]}\n QWORD 0\n')
        rows = re.findall(pattern, trace, re.M)
        need(len(rows) == 1 and int(rows[0]) & (32 | 128) == 0, 'Exact available original callback Trace row required')
        callbacks[key] = dict(method=uid, symbol=symbol, entry_sha256=selection['selected_function_sha256'][symbol], **fact)

    string, raw = original('java/lang/String')
    shape = sources.summary['string_literals']['source_layout']
    need(shape['class_id'] == string['id'] and shape['source_sha256'] == string['origin']['sha256']
         and shape['value_offset'] == 0 and shape['reference_prefix'] == 1
         and 8 <= shape['coder_offset'] < shape['payload_bytes'] <= 65536,
         'Exact source compact String shape required')
    layout_ref = sources.summary['layouts']
    with A.checked(layout_ref).open(encoding='utf8') as stream:
        layout = next((row for line in stream if (row := json.loads(line))['class_id'] == string['id']), None)
    need(layout is not None and layout['diagnostic'] is None and layout['source_sha256'] == string['origin']['sha256']
         and layout['candidate']['payload_bytes'] == shape['payload_bytes']
         and layout['candidate']['reference_prefix'] == 1, 'Whole original String layout required')
    for name, descriptor, width, reference in [('value', '[B', 8, True), ('coder', 'B', 1, False)]:
        indices = [i for i, field in enumerate(raw.fields) if (field['name'], field['descriptor'], field['access']) == (name, descriptor, 0x12)]
        need(len(indices) == 1, 'Original final String value/coder field required')
        fields = [field for field in layout['candidate']['fields']
                  if field['member']['owner'] == string['id'] and field['member']['index'] == indices[0]]
        need(len(fields) == 1 and fields[0]['offset'] == shape[name + '_offset']
             and fields[0]['storage_bytes'] == width and fields[0]['reference'] is reference,
             'Source String reference/scalar field mapping differs')
    compact = sources.summary['string_literals']['compact_strings']
    need(type(compact) is bool, 'Explicit compact Strings compiler setting required')
    inputs += [layout_ref, A.artifact(__file__), A.artifact(KERNEL), A.artifact(T.__file__), A.artifact(Z.__file__)]
    for ref in inputs:
        A.checked(ref)
    return dict(verified=True, rule='original_windows_local_hostname_v1', methods=methods, callbacks=callbacks,
        string_shape=shape, compact_strings=compact, encodings=ENCODINGS, upstream_native_references=refs,
        policy=dict(host_query='Winsock gethostname, 256 bytes including NUL', socket_error='localhost',
                    canonicalization=False, Win32_lease='retained NETM80/2 acquired only around OS query',
                    JNU_fast_modes='UTF8 ASCII, Latin1, US ASCII replacement, CP1252 including utf-16le alias',
                    general_decoder='actual original ASM Charset.forName and String(byte[],Charset)',
                    fallback='clear only Java charset-lookup exceptions before UTF8 retry; retain backend diagnostics',
                    startup_domain='initialized System/StaticProperty and libnet; unavailable bindings stay error20',
                    roots='no new persistent roots; explicit quiescent nonmoving GC, no automatic collection during callbacks',
                    heap_validation='serialize used/end validation with original allocation lock8; never hold across callbacks',
                    invalid_metadata=7, allocation_failure=3), inputs=inputs,
        source_only=True, Native_executed=False, full_game_ready=False)


def boundary(row):
    original = T.boundary(row['method'], row['class_id'], row['operation'])
    result = original.replace(T.POOL, POOL).replace(T.SERVICE, SERVICE).replace('wtz_m', 'hnam_m')
    need(result.replace(POOL, T.POOL).replace(SERVICE, T.SERVICE).replace('hnam_m', 'wtz_m') == original,
         'Complete native trace-boundary Source inverse required')
    return result


def assembly(proof):
    need(proof['verified'] and proof['rule'] == 'original_windows_local_hostname_v1'
         and [tuple(row) for row in proof['encodings']] == ENCODINGS, 'Qualified original hostname native model required')
    shape, callbacks = proof['string_shape'], proof['callbacks']
    text = f'HNAM_STRING_CLASS EQU {shape["class_id"]}\n.const\nALIGN 2\n'
    for index, (name, mode) in enumerate(ENCODINGS):
        text += f'hnam_enc{index} WORD ' + ','.join(str(ord(char)) for char in name) + '\n'
    text += 'hnam_utf8 BYTE 85,84,70,45,56\nALIGN 8\nhnam_encodings LABEL BYTE\n'
    for index, (name, mode) in enumerate(ENCODINGS):
        text += f' QWORD OFFSET hnam_enc{index}\n DWORD {len(name)},{mode}\n'
    text += (f'PUBLIC {POOL}\n{POOL} DWORD 04D414E48h,1,128,256\n'
             f' QWORD OFFSET boom_heap_ptr,OFFSET boom_builtin_net_pool,OFFSET boom_layout{shape["class_id"]},OFFSET boom_class{shape["class_id"]}\n'
             f' QWORD OFFSET {callbacks["constructor"]["symbol"]},OFFSET {callbacks["encoding"]["symbol"]},OFFSET {callbacks["charset"]["symbol"]},OFFSET hnam_encodings\n'
             f' DWORD 7,{shape["value_offset"]},{shape["coder_offset"]},{shape["payload_bytes"]}\n'
             f' DWORD {int(proof["compact_strings"])},264\n QWORD OFFSET hnam_utf8\n DWORD 5,0\n QWORD 0\n')
    text += KERNEL.read_text('utf8') + '\n' + ''.join(boundary(row) for row in proof['methods'])
    definitions = set(re.findall(r'(?m)^\s*(\w+) (?:PROC|LABEL|DWORD|QWORD|BYTE|WORD|EQU)\b', text))
    symbols = set(re.findall(r'\bboom_\w+\b', text)) | {'gethostname'}
    calls = set(re.findall(r'(?m)^\s*(?:call|jmp) (\w+)$', text))
    head = 'option casemap:none\n' + ''.join('EXTERN ' + name + ':' +
        ('PROC' if name in calls else 'QWORD' if name == 'boom_heap_ptr' else 'BYTE') + '\n'
        for name in sorted(symbols - definitions))
    return head + text + '\nEND\n'
