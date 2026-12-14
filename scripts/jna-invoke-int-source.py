"""Bind the traced JNA integer-return call to the Win64 version check."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('jna_long', Path(__file__).with_name('jna-invoke-long-source.py'))
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
S, J, require = L.S, L.J, L.require
KERNEL = J.PROVIDERS / 'jna_invoke_int.asm.inc'
SERVICE = 'boom_jna_invoke_int_service'
REPORT = 'boom_jna_invoke_int_report'
REPORT_FILE = 'boom-jna-invoke-int.bin'
DESCRIPTOR = '(Lcom/sun/jna/Function;JI[Ljava/lang/Object;)I'
FUNCTION, NATIVE_LIBRARY, POINTER, KERNEL32, CALLER = L.FUNCTION, L.NATIVE_LIBRARY, L.POINTER, L.KERNEL32, L.CALLER
API = 'VerifyVersionInfoW'
SIGNATURE = '(Lcom/sun/jna/platform/win32/WinNT$OSVERSIONINFOEX;IJ)Z'
HELPER = 'com/sun/jna/platform/win32/VersionHelpers'
STRUCTURE = 'com/sun/jna/Structure$AutoAllocated'
MEMORY = 'com/sun/jna/Memory'
LAYOUTS = dict(L.LAYOUTS, STRUCTURE=STRUCTURE)


def layout_bindings(classes, layouts, array):
    layout = L.layout_bindings(classes, layouts, array)
    for name in (MEMORY, STRUCTURE):
        cls = classes[name]
        require(cls['name'] == name and cls['origin']['loader'] == 'vanilla-application'
                and cls['origin']['source_id'] == J.JAR, 'Wrong JNA memory class')
    cid = classes[STRUCTURE]['id']
    row = layouts[cid]
    data = row['candidate']
    require(not row['diagnostic'] and row['class_id'] == data['class'] == cid and row['name'] == STRUCTURE
            and row['source_sha256'] == classes[STRUCTURE]['origin']['sha256']
            and row['defining_loader'] == 'vanilla-application' and data['payload_bytes'] == 24
            and data['reference_prefix'] == 1 and len(data['fields']) == 3, 'Unexpected auto-allocated memory')
    layout['classes']['STRUCTURE'] = cid
    for alias, owner, name, expected in [('ADDRESS', POINTER, 'peer', 8), ('BYTES', MEMORY, 'size', 16)]:
        fields = [f for f in data['fields'] if f['member']['owner'] == classes[owner]['id']
                  and f['member']['name'] == name and f['member']['descriptor'] == 'J']
        require(len(fields) == 1 and not fields[0]['member']['access'] & 8 and fields[0]['reference'] is False
                and fields[0]['storage_bytes'] == 8 and fields[0]['offset'] == expected, 'Wrong memory field')
        layout['offsets'][alias] = fields[0]['offset']
    return layout


def call_sites(reader, code, opcode, member):
    sites = []
    for op in J.I.stream(code['bytes']):
        if op['opcode'] != opcode:
            continue
        operand = op['operand']
        cp = operand['Constant'] if opcode == 184 else operand['Interface']['constant']
        if reader.member(cp) == member:
            sites.append(dict(PC=op['pc'], constant=cp, opcode=opcode, member=member))
    return sites


def check_request(request, method, caller, layout):
    require(request['original_method'] == method and request['caller_UID'] == caller
            and request['caller_return_in_original_frame'] and request['library'] == 'kernel32'
            and request['function_name'] == API and request['passed_flags'] == request['stored_flags'] == 63
            and request['peer_matches'] and request['library_handle_present']
            and request['argument_array'] == layout['args'] and request['argument_count'] == 3
            and request['argument_types'] == [layout['classes'][name] for name in ('STRUCTURE', 'INTEGER', 'LONG')],
            'Unexpected version check arguments')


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
    uid, method = S.L.M._unique(cls, native, 'invokeInt', DESCRIPTOR)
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
    member = dict(owner=J.OWNER, name='invokeInt', descriptor=DESCRIPTOR, interface=False)
    sites = call_sites(reader, code, 184, member)
    site = next((s for s in sites if s['PC'] == request['caller_PC']), None)
    require(site and len(sites) == 5 and len({r['constant'] for r in sites}) == 1,
            'The observed return address must select a real invokeInt site')
    selected = selection['selected_methods'][str(caller)]
    require(sha256(code['bytes']).hexdigest() == selected['code_sha256'] and host['id'] == selected['class_id'],
            'Wrong selected Function.invoke')
    symbol = 'boom_m' + str(uid)
    cp = site['constant']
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
    api_id, declaration = S.L.M._unique(kernel, api, API, SIGNATURE)
    require(declaration['access'] == 1025 and api.code(declaration) is None, 'Expected abstract Kernel32 export')
    helper, java = original(HELPER, platform)
    helper_uid, check = S.L.M._unique(helper, java, 'IsWindowsVersionOrGreater', '(III)Z')
    body = java.code(check)
    selected_helper = selection['selected_methods'][str(helper_uid)]
    require(check['access'] & 8 and selected_helper['class_id'] == helper['id']
            and sha256(body['bytes']).hexdigest() == selected_helper['code_sha256'], 'Wrong version helper')
    calls = call_sites(java, body, 185, dict(owner=KERNEL32, name=API, descriptor=SIGNATURE, interface=True))
    require(len(calls) == 1, 'Unknown Kernel32 invocation')
    classes = {name: original(name, library)[0] for name in (NATIVE_LIBRARY, POINTER, MEMORY, STRUCTURE)}
    classes[FUNCTION] = host
    for name in ('java/lang/Long', 'java/lang/Integer', 'java/lang/Byte', 'java/lang/Object'):
        classes[name] = sources.lookup('bootstrap', name)
        require(classes[name] and classes[name]['origin']['sha256'] == states[classes[name]['id']],
                'Unselected primitive wrapper or Object')
    layout = layout_bindings(classes, layouts, array)
    check_request(request, uid, caller, layout)
    entry = dict(method=uid, class_id=cid, owner=J.OWNER, name='invokeInt', descriptor=DESCRIPTOR, access=264,
                 class_sha256=cls['origin']['sha256'], loader='vanilla-application', source_id=J.JAR,
                 operation=10, diagnostic_row=diag['row'])
    call = dict(UID=caller, Class=FUNCTION, name='invoke', descriptor=CALLER, PC=site['PC'], opcode=184,
                constant=cp, Code_SHA256=selected['code_sha256'], member=member)
    export = dict(UID=api_id, Class=KERNEL32, name=API, descriptor=SIGNATURE,
                  class_sha256=kernel['origin']['sha256'])
    return dict(verified=True, original_declaration=True, entries=[entry], callers=[call], caller_sites=sites,
                platform_method=export, helper_method=helper_uid, helper_call=calls[0], request=request,
                layout=layout, native_executed=False, full_game_ready=False)


def validate(proof):
    require(proof['verified'] and proof['original_declaration']
            and len(proof['entries']) == len(proof['callers']) == 1, 'Expected one declaration')
    row, call, export = proof['entries'][0], proof['callers'][0], proof['platform_method']
    require(row['owner'] == J.OWNER and row['name'] == 'invokeInt' and row['descriptor'] == DESCRIPTOR
            and row['access'] == 264 and row['operation'] == 10 and row['loader'] == 'vanilla-application'
            and row['source_id'] == J.JAR and row['diagnostic_row'] > 0 and row['method'] != call['UID']
            and call['Class'] == FUNCTION and call['name'] == 'invoke' and call['descriptor'] == CALLER
            and call['opcode'] == 184 and call['PC'] >= 0 and call['constant'] > 0
            and call['member'] == dict(owner=J.OWNER, name='invokeInt', descriptor=DESCRIPTOR, interface=False)
            and export['Class'] == KERNEL32 and export['name'] == API and export['descriptor'] == SIGNATURE,
            'Different invocation or platform ABI')
    sites = proof['caller_sites']
    pcs = [r['PC'] for r in sites]
    helper = proof['helper_call']
    require(len(sites) == 5 and sorted(set(pcs)) == pcs and proof['request']['caller_PC'] == call['PC'] in pcs
            and all(r == dict(PC=r['PC'], constant=call['constant'], opcode=184, member=call['member'])
                    for r in sites) and helper['opcode'] == 185 and helper['member'] ==
            dict(owner=KERNEL32, name=API, descriptor=SIGNATURE, interface=True), 'Different call sites')
    layout = proof['layout']
    ids = [*layout['classes'].values(), layout['args']]
    require(set(layout['classes']) == set(LAYOUTS) and len(ids) == len(set(ids))
            and all(type(i) is int and i > 0 for i in ids)
            and layout['offsets'] == dict(LIBRARY=0, NAME=8, PEER=32, FLAGS=40, LIBNAME=8, HANDLE=56,
                                          I64=0, I32=0, I8=0, ADDRESS=8, BYTES=16), 'Invalid JNA offsets')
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
    natives[key] = dict(row, family='jna_invoke_int', qualified_Source=reference)
    return dict(selection, selected_runtime_provider_natives=natives, unprovided_diagnostic_symbols=pending)


def project(previous, proof):
    row = validate(proof)
    uid = row['method']
    header = 'option casemap:none\n'
    require(previous.startswith(header) and previous.endswith('\nEND\n') and SERVICE not in previous
            and previous.count(L.KERNEL.read_text('utf8')) == 1
            and previous.count(S.KERNEL.read_text('utf8')) == 1 and f'boom_m{uid} PROC' not in previous
            and previous.count(' call jsym_wait\n') == 1, 'Expected reader-aware library owner')
    layout = proof['layout']
    types = {key: f'boom_layout{value}' for key, value in layout['classes'].items()}
    types['ARGS'] = "boom_t" + str(layout['args'])
    imports = {sym: 'BYTE' for sym in (*types.values(), f'boom_trace_method{uid}')}
    imports[API] = 'PROC'
    lines = ''.join(f'EXTERN {n}:{kind}\n' for n, kind in sorted(imports.items())
                    if f'EXTERN {n}:' not in previous)
    aliases = ''.join(f'JII_{key} TEXTEQU <{sym}>\n' for key, sym in types.items())
    aliases += ''.join(f'JII_{key} EQU {value}\n' for key, value in layout['offsets'].items())
    aliases += f"JII_KERNEL_INDEX EQU {S.L.MODULES.index(('Kernel32', 'kernel32')) + 1}\n"
    leaf = J.R.native_adapter(uid, row['class_id'], J.MODULE, SERVICE, row['operation'])
    return (header + lines + previous[len(header):-4] + aliases + KERNEL.read_text('utf8')
            + f'\nPUBLIC boom_m{uid},boom_m{uid}_native\n' + leaf + 'END\n')


def project_entry(previous):
    start = ' lea rcx,jat_report_name\n'
    end = ' call boom_main_jimage_write_report\n'
    require(previous.count(start) == previous.count(end) == 1 and previous.index(start) < previous.index(end)
            and previous.endswith('\nEND\n') and REPORT not in previous, 'Unexpected report owner')
    template = previous[previous.index(start):previous.index(end)]
    require(template.count(' call WriteFile\n') == 1 and template.count(',96\n') == 2
            and template.count(' lea rdx,boom_jna_array_transfer_report\n') == 1, 'Unknown transfer report ABI')
    write = template.replace('jat_report_name', 'jii_report_name').replace('boom_jna_array_transfer_report', REPORT)
    units = ','.join(str(ord(ch)) for ch in REPORT_FILE)
    return (f'EXTERN {REPORT}:BYTE\n' + previous[:-4].replace(end, write + end)
            + f'.const\njii_report_name WORD {units},0\nEND\n')


def decode(data):
    require(len(data) == 96, 'Expected version check report')
    values = struct.unpack('<16IQ6I', data)
    require(values[:4] == (0x49494e4a, 1, 96, 1), 'Wrong version check report ABI')
    names = ('magic abi size signatures requests completed invalid unsupported active peak '
             'matches mismatches structure_size major minor service_pack condition_mask type_mask '
             'result error failures failure_code reserved').split()
    r = dict(zip(names, values, strict=True))
    require(r['requests'] == r['completed'] + r['invalid'] + r['unsupported'] + r['active']
            and r['active'] <= r['peak'] <= r['requests'] and r['failures'] <= r['unsupported']
            and (r['failures'] or not r['failure_code']) and not r['reserved']
            and r['completed'] == r['matches'] + r['mismatches'], 'Inconsistent version check counters')
    if r['completed']:
        require(r['peak'] and r['structure_size'] == 284 and r['service_pack'] <= 65535
                and (r['matches'] and not r['error'] if r['result'] else r['mismatches'] and r['error'] == 1150),
                'Unexpected Windows version result')
    else:
        require(not any(values[12:20]), 'Version arguments without an invocation')
    return r
