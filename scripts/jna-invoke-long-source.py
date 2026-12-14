"""Bind JNA Native.invokeLong to verified Win64 signatures without arbitrary calls."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('jna_symbol', Path(__file__).with_name('jna-symbol-source.py'))
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
J, require = S.J, S.require
KERNEL = J.PROVIDERS / 'jna_invoke_long.asm.inc'
SERVICE = 'boom_jna_invoke_long_service'
REPORT = 'boom_jna_invoke_long_report'
REPORT_FILE = 'boom-jna-invoke-long.bin'
DESCRIPTOR = '(Lcom/sun/jna/Function;JI[Ljava/lang/Object;)J'
FUNCTION = 'com/sun/jna/Function'
NATIVE_LIBRARY = 'com/sun/jna/NativeLibrary'
POINTER = 'com/sun/jna/Pointer'
KERNEL32 = 'com/sun/jna/platform/win32/Kernel32'
API = 'VerSetConditionMask'
CALLER = '([Ljava/lang/Object;Ljava/lang/Class;ZI)Ljava/lang/Object;'
LAYOUTS = dict(FUNCTION=FUNCTION, NATIVE_LIBRARY=NATIVE_LIBRARY,
               LONG='java/lang/Long', INTEGER='java/lang/Integer', BYTE='java/lang/Byte')
# Alias, concrete class, declaring class, field name, descriptor, width.
FIELDS = (
    ('LIBRARY', FUNCTION, FUNCTION, 'library', 'Lcom/sun/jna/NativeLibrary;', 8),
    ('NAME', FUNCTION, FUNCTION, 'functionName', 'Ljava/lang/String;', 8),
    ('PEER', FUNCTION, POINTER, 'peer', 'J', 8),
    ('FLAGS', FUNCTION, FUNCTION, 'callFlags', 'I', 4),
    ('LIBNAME', NATIVE_LIBRARY, NATIVE_LIBRARY, 'libraryName', 'Ljava/lang/String;', 8),
    ('HANDLE', NATIVE_LIBRARY, NATIVE_LIBRARY, 'handle', 'J', 8),
    ('I64', 'java/lang/Long', 'java/lang/Long', 'value', 'J', 8),
    ('I32', 'java/lang/Integer', 'java/lang/Integer', 'value', 'I', 4),
    ('I8', 'java/lang/Byte', 'java/lang/Byte', 'value', 'B', 1),
)


def layout_bindings(classes, layouts, array):
    """Resolve inherited fields and verify each width against the original member."""
    ids = {name: classes[name]['id'] for name in (*LAYOUTS.values(), POINTER)}
    require(len(set(ids.values())) == len(ids) and all(type(i) is int and i > 0 for i in ids.values()),
            'Expected distinct concrete classes and Pointer')
    for name in ids:
        origin = classes[name]['origin']
        expected = 'bootstrap' if name.startswith('java/') else 'vanilla-application'
        require(classes[name]['name'] == name and origin['loader'] == expected
                and (expected == 'bootstrap' or origin['source_id'] == J.JAR), 'Different defining loader or class')
    require(array['descriptor'] == '[Ljava/lang/Object;' and array['defining_loader'] == 'bootstrap'
            and array['stack_type'] == {'MetadataReference': array['id']}
            and array['component'] == {'LinkedObject': classes['java/lang/Object']['id']}
            and classes['java/lang/Object']['origin']['loader'] == 'bootstrap', 'Expected bootstrap Object[]')
    aliases = {key: ids[name] for key, name in LAYOUTS.items()}
    offsets = {}
    for alias, name, owner, field, desc, width in FIELDS:
        row = layouts[ids[name]]
        require(not row['diagnostic'] and row['class_id'] == ids[name] == row['candidate']['class']
                and row['name'] == name and row['source_sha256'] == classes[name]['origin']['sha256']
                and row['defining_loader'] == classes[name]['origin']['loader'], 'Layout identity changed')
        layout = row['candidate']
        matches = [r for r in layout['fields'] if r['member']['owner'] == ids[owner]
                   and r['member']['name'] == field and r['member']['descriptor'] == desc]
        require(len(matches) == 1, 'Missing or ambiguous JNA field')
        item = matches[0]
        offset = item['offset']
        ref = desc.startswith('L')
        require(not item['member']['access'] & 8 and item['storage_bytes'] == width
                and item['reference'] is ref and 0 <= offset <= layout['payload_bytes'] - width
                and offset % width == 0 and (offset < layout['reference_prefix'] * 8) == ref,
                'Invalid JNA field width or location')
        if name.startswith('java/'):
            require(offset == 0 and layout['payload_bytes'] == width and not layout['reference_prefix'],
                    'Unexpected primitive wrapper')
        offsets[alias] = offset
    for name in (FUNCTION, NATIVE_LIBRARY):
        slots = [offsets[key] + i for key, cls, _, _, _, width in FIELDS if cls == name for i in range(width)]
        require(len(slots) == len(set(slots)), 'Overlapping invocation fields')
    return dict(classes=aliases, args=array['id'], offsets=offsets)


def check_request(request, method, caller, layout):
    require(request['original_method'] == method and request['caller_UID'] == caller
            and request['caller_return_in_original_frame'] and request['library'] == 'kernel32'
            and request['function_name'] == API and request['passed_flags'] == request['stored_flags'] == 63
            and request['peer_matches'] and request['library_handle_present']
            and request['argument_array'] == layout['args'] and request['argument_count'] == 3
            and request['argument_types'] == [layout['classes'][name] for name in ('LONG', 'INTEGER', 'BYTE')],
            'Observed call does not match Kernel32.VerSetConditionMask(JIB)J')


def qualify(summary, sources, selection, trace, library, platform, dispatch, prior, stop, frontier,
            layouts, array, request):
    """Follow the actual static invocation and verify the Java platform declaration."""
    S.validate(prior)
    require(library['digest']['sha256'] == J.JAR_SHA and platform['digest']['sha256'] == S.L.PLATFORM
            and sha256(dispatch).hexdigest() == J.SOURCES['dispatch.c'], 'Different JNA release')
    states = {r['class_id']: r['source_sha256'] for r in selection['selected_classes']}

    def original(name, jar):
        cls = sources.lookup('vanilla-application', name)
        require(cls and cls['name'] == name and cls['origin']['loader'] == 'vanilla-application',
                'Unexpected original class')
        blob, refs = J.A.original_class(summary, cls)
        require(refs == [jar] and sha256(blob).hexdigest() == cls['origin']['sha256'] == states[cls['id']],
                'Unverified class identity')
        return cls, J.I.Source(blob)

    cls, native = original(J.OWNER, library)
    uid, method = S.L.M._unique(cls, native, 'invokeLong', DESCRIPTOR)
    cid = cls['id']
    require(prior['class_id'] == cid and prior['class_sha256'] == cls['origin']['sha256']
            and method['access'] == 264 and native.code(method) is None
            and str(uid) not in selection['selected_methods']
            and str(uid) not in selection['selected_runtime_provider_natives'], 'Expected unbound static native')
    require(trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                        f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Invalid native trace')
    host, reader = original(FUNCTION, library)
    caller, invoke = S.L.M._unique(host, reader, 'invoke', CALLER)
    code = reader.code(invoke)
    site, member = S.L.M._call(reader, code, 'invokeLong', DESCRIPTOR)
    selected = selection['selected_methods'][str(caller)]
    require(sha256(code['bytes']).hexdigest() == selected['code_sha256'] and host['id'] == selected['class_id'],
            'Wrong selected Function.invoke')
    symbol = 'boom_m' + str(uid)
    cp = site['operand']['Constant']
    diag = stop['diagnostic']
    require(stop['verified'] and not stop['next_is_original_Java_Code_gap']
            and stop['target']['UID'] == uid and stop['target']['origin'] == cls['origin']
            and diag['canonical_symbol'] == symbol and diag['DWORDs'] == [diag['row'], 2, cid, uid, cp, 184]
            and frontier['symbol'] == symbol and frontier['class_id'] == cid and frontier['kind'] == 'method'
            and frontier['source_sha256'] == cls['origin']['sha256']
            and frontier['binding'] == dict(label=symbol, kind='native_declaration', caller_class=host['id'],
                caller_method=caller, constant=cp, opcode=184, resolved_method=uid, descriptor=DESCRIPTOR,
                implemented=False) and symbol in selection['unprovided_diagnostic_symbols'], 'Unrelated native edge')
    kernel, api = original(KERNEL32, platform)
    api_id, declaration = S.L.M._unique(kernel, api, API, '(JIB)J')
    require(declaration['access'] == 1025 and api.code(declaration) is None, 'Expected abstract Kernel32 export')
    classes = {FUNCTION: host, NATIVE_LIBRARY: original(NATIVE_LIBRARY, library)[0],
               POINTER: original(POINTER, library)[0]}
    for name in ('java/lang/Long', 'java/lang/Integer', 'java/lang/Byte', 'java/lang/Object'):
        classes[name] = sources.lookup('bootstrap', name)
        require(classes[name] and classes[name]['origin']['sha256'] == states[classes[name]['id']],
                'Unselected primitive wrapper or Object')
    layout = layout_bindings(classes, layouts, array)
    check_request(request, uid, caller, layout)
    entry = dict(method=uid, class_id=cid, owner=J.OWNER, name='invokeLong', descriptor=DESCRIPTOR, access=264,
                 class_sha256=cls['origin']['sha256'], loader='vanilla-application', source_id=J.JAR,
                 operation=9, diagnostic_row=diag['row'])
    call = dict(UID=caller, Class=FUNCTION, name='invoke', descriptor=CALLER, PC=site['pc'], opcode=184,
                constant=cp, Code_SHA256=selected['code_sha256'], member=member)
    export = dict(UID=api_id, Class=KERNEL32, name=API, descriptor='(JIB)J',
                  class_sha256=kernel['origin']['sha256'])
    return dict(verified=True, original_declaration=True, entries=[entry], callers=[call], platform_method=export,
                request=request, layout=layout, native_executed=False, full_game_ready=False)


def validate(proof):
    require(proof['verified'] and proof['original_declaration']
            and len(proof['entries']) == len(proof['callers']) == 1, 'Expected one declaration')
    row, call, export = proof['entries'][0], proof['callers'][0], proof['platform_method']
    require(row['owner'] == J.OWNER and row['name'] == 'invokeLong' and row['descriptor'] == DESCRIPTOR
            and row['access'] == 264 and row['operation'] == 9 and row['loader'] == 'vanilla-application'
            and row['source_id'] == J.JAR and row['diagnostic_row'] > 0 and row['method'] != call['UID']
            and call['Class'] == FUNCTION and call['name'] == 'invoke' and call['descriptor'] == CALLER
            and call['opcode'] == 184 and call['PC'] >= 0 and call['constant'] > 0
            and call['member'] == dict(owner=J.OWNER, name='invokeLong', descriptor=DESCRIPTOR, interface=False)
            and export['Class'] == KERNEL32 and export['name'] == API and export['descriptor'] == '(JIB)J',
            'Different invocation or platform ABI')
    check_request(proof['request'], row['method'], call['UID'], proof['layout'])
    return row


def install(selection, proof, reference, retired):
    row = validate(proof)
    key = str(row['method'])
    symbol = 'boom_m' + key
    natives = dict(selection['selected_runtime_provider_natives'])
    pending = list(selection['unprovided_diagnostic_symbols'])
    require(key not in natives and key not in selection['selected_methods'] and pending.count(symbol) == 1
            and retired['verified'] and [(r['symbol'], r['row']) for r in retired['retired']]
            == [(symbol, row['diagnostic_row'])], 'Unexpected diagnostic retirement')
    pending.remove(symbol)
    natives[key] = dict(row, family='jna_invoke_long', qualified_Source=reference)
    return dict(selection, selected_runtime_provider_natives=natives, unprovided_diagnostic_symbols=pending)


def project(previous, proof):
    row = validate(proof)
    uid = row['method']
    header = 'option casemap:none\n'
    require(previous.startswith(header) and previous.endswith('\nEND\n') and SERVICE not in previous
            and previous.count(S.KERNEL.read_text('utf8')) == 1 and f'boom_m{uid} PROC' not in previous
            and previous.count(' call jsym_wait\n') == 1, 'Expected reader-aware library owner')
    layout = proof['layout']
    types = {key: f'boom_layout{value}' for key, value in layout['classes'].items()}
    types['ARGS'] = "boom_t" + str(layout['args'])
    imports = {sym: 'BYTE' for sym in (*types.values(), f'boom_trace_method{uid}')}
    imports[API] = 'PROC'
    lines = ''.join(f'EXTERN {n}:{kind}\n' for n, kind in sorted(imports.items())
                    if f'EXTERN {n}:' not in previous)
    aliases = ''.join(f'JIL_{key} TEXTEQU <{sym}>\n' for key, sym in types.items())
    aliases += ''.join(f'JIL_{key} EQU {value}\n' for key, value in layout['offsets'].items())
    aliases += f"JIL_KERNEL_INDEX EQU {S.L.MODULES.index(('Kernel32', 'kernel32')) + 1}\n"
    leaf = J.R.native_adapter(uid, row['class_id'], J.MODULE, SERVICE, row['operation'])
    return (header + lines + previous[len(header):-4] + aliases + KERNEL.read_text('utf8')
            + f'\nPUBLIC boom_m{uid},boom_m{uid}_native\n' + leaf + 'END\n')


def project_entry(previous):
    start = ' lea rcx,jsym_report_name\n'
    end = ' call boom_main_jimage_write_report\n'
    require(previous.count(start) == previous.count(end) == 1 and previous.index(start) < previous.index(end)
            and previous.endswith('\nEND\n') and REPORT not in previous, 'Unexpected report owner')
    template = previous[previous.index(start):previous.index(end)]
    require(template.count(' call WriteFile\n') == 1 and template.count(',64\n') == 2
            and template.count(' lea rdx,' + S.REPORT + '\n') == 1, 'Unknown symbol report ABI')
    write = template.replace('jsym_report_name', 'jil_report_name').replace(S.REPORT, REPORT)
    units = ','.join(str(ord(ch)) for ch in REPORT_FILE)
    return (f'EXTERN {REPORT}:BYTE\n' + previous[:-4].replace(end, write + end)
            + f'.const\njil_report_name WORD {units},0\nEND\n')


def decode(data):
    require(len(data) == 64, 'Expected invocation report')
    values = struct.unpack('<12I2Q', data)
    require(values[:4] == (0x4c494e4a, 1, 64, 1), 'Wrong invocation report ABI')
    names = ('magic abi size signatures requests completed invalid unsupported active peak '
             'type_mask condition previous result').split()
    r = dict(zip(names, values, strict=True))
    require(r['requests'] == r['completed'] + r['invalid'] + r['unsupported'] + r['active']
            and r['active'] <= r['peak'] <= r['requests'] and r['condition'] <= 255
            and (r['completed'] and r['peak'] or not any(values[10:])), 'Inconsistent invocation counters')
    return r
