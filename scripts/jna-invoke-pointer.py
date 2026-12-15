"""Bind JNA's pointer-returning native to the Win64 OleAuto BSTR signature."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('jna_pointer_invocation',
                                              Path(__file__).with_name('jna-invoke-long-source.py'))
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
J, require, M = L.J, L.require, L.S.L.M
KERNEL = J.PROVIDERS / 'jna_invoke_pointer.asm.inc'
SERVICE = 'boom_jna_invoke_pointer_service'
DRAIN = 'boom_jna_bstr_drain'
REPORT = 'boom_jna_invoke_pointer_report'
REPORT_FILE = 'boom-jna-invoke-pointer.bin'
IMPORTS = ('SysAllocString', 'SysStringLen', 'SysFreeString')
MEMORY = 'com/sun/jna/Memory'
STRING_MEMORY = 'com/sun/jna/NativeString$StringMemory'
WIN = 'com/sun/jna/platform/win32/'
OLE = WIN + 'OleAuto'
LOCATOR = WIN + 'COM/Wbemcli$IWbemLocator'
SIGNATURE = '(Ljava/lang/String;)L' + WIN + 'WTypes$BSTR;'
MEMBER = dict(owner=OLE, name=IMPORTS[0], descriptor=SIGNATURE, interface=True)
WRAPPER = '(I[Ljava/lang/Object;)Lcom/sun/jna/Pointer;'
CONNECT = ('(' + 'Ljava/lang/String;' * 4 + 'ILjava/lang/String;L' + WIN
           + 'COM/Wbemcli$IWbemContext;)L' + WIN + 'COM/Wbemcli$IWbemServices;')


def memory_offsets(layout, ids):
    candidate = layout['candidate']
    require(layout['class_id'] == candidate['class'] == ids[STRING_MEMORY]
            and layout['name'] == STRING_MEMORY and layout['defining_loader'] == 'vanilla-application',
            'Unexpected native string storage class')
    offsets = {}
    for key, owner, name in [('ADDRESS', L.POINTER, 'peer'), ('SIZE', MEMORY, 'size')]:
        matches = [r for r in candidate['fields'] if r['member']['owner'] == ids[owner]
                   and r['member']['name'] == name]
        require(len(matches) == 1, 'Missing or ambiguous string field')
        field = matches[0]
        pos = field['offset']
        require(field['member']['descriptor'] == 'J' and field['storage_bytes'] == 8
                and not field['reference'] and type(pos) is int and pos % 8 == 0
                and 0 <= pos <= candidate['payload_bytes'] - 8, 'Invalid native string field')
        offsets[key] = pos
    require(offsets['ADDRESS'] != offsets['SIZE'], 'Overlapping native string fields')
    return offsets


def qualify(classes, selection, prior, trace, frontier, stops):
    """Recover the native edge from its original caller, independently of the outer context PC."""
    base = L.validate(prior)
    states = {r['class_id']: r['source_sha256'] for r in selection['selected_classes']}
    ids = {}

    def original(name):
        cls, blob, layout, archive = classes[name]
        cid = cls['id']
        digest = sha256(blob).hexdigest()
        require(cls['name'] == name and cls['origin']['loader'] == 'vanilla-application'
                and digest == states.get(cid) == cls['origin']['sha256'] == layout['source_sha256']
                and archive == (L.S.L.PLATFORM if name.startswith(WIN) else J.JAR_SHA),
                'Class does not match selected JNA input: ' + name)
        ids[name] = cid
        return cls, J.I.Source(blob)

    native, raw = original(J.OWNER)
    uid, declaration = M._unique(native, raw, 'invokePointer', L.DESCRIPTOR)
    cid = native['id']
    symbol = 'boom_m' + str(uid)
    require(declaration['access'] == 264 and raw.code(declaration) is None and uid != base['method']
            and base['class_id'] == cid and base['class_sha256'] == states[cid]
            and str(uid) not in selection['selected_runtime_provider_natives']
            and str(uid) not in selection['selected_methods']
            and selection['unprovided_diagnostic_symbols'].count(symbol) == 1, 'Expected unbound native')
    require(trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                        f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Native trace identity differs')
    host, reader = original(L.FUNCTION)
    caller, fn = M._unique(host, reader, 'invokePointer', WRAPPER)
    code = reader.code(fn)
    site, member = M._call(reader, code, 'invokePointer', L.DESCRIPTOR)
    cp = site['operand']['Constant']
    selected = selection['selected_methods'][str(caller)]
    require(fn['access'] == 2 and site['pc'] == 7 and selected['class_id'] == host['id']
            and selected['code_sha256'] == sha256(code['bytes']).hexdigest()
            and frontier['kind'] == 'method' and frontier['symbol'] == symbol and frontier['class_id'] == cid
            and frontier['source_sha256'] == states[cid]
            and frontier['binding'] == dict(label=symbol, kind='native_declaration', caller_class=host['id'],
                caller_method=caller, constant=cp, opcode=184, resolved_method=uid, descriptor=L.DESCRIPTOR,
                implemented=False), 'Original Function.invokePointer call differs')
    require(len(stops) >= 2, 'Independent original observations required')
    for stop in stops:
        diag, target = stop['diagnostic'], stop['target']
        require(stop['verified'] and not stop['next_is_original_Java_Code_gap']
                and stop['actual_build'] == stops[0]['actual_build'] and stop['actual_PE'] == stops[0]['actual_PE']
                and target['UID'] == uid and target['origin'] == native['origin']
                and target['Code_length'] is None and diag['canonical_symbol'] == symbol
                and diag['row'] == stops[0]['diagnostic']['row']
                and diag['DWORDs'] == [diag['row'], 2, cid, uid, cp, 184], 'Unrelated pointer stop')
    for name in (L.NATIVE_LIBRARY, L.POINTER, MEMORY, STRING_MEMORY):
        original(name)
    ole, raw = original(OLE)
    export, api = M._unique(ole, raw, IMPORTS[0], SIGNATURE)
    require(api['access'] == 1025 and raw.code(api) is None, 'Expected OleAuto declaration')
    loc, raw = original(LOCATOR)
    connect, fn = M._unique(loc, raw, 'ConnectServer', CONNECT)
    code = raw.code(fn)
    require(sha256(code['bytes']).hexdigest() == selection['selected_methods'][str(connect)]['code_sha256'],
            'ConnectServer body differs')
    sites = [o['pc'] for o in J.I.stream(code['bytes']) if o['opcode'] == 185
             and raw.member(o['operand']['Interface']['constant']) == MEMBER]
    entry = dict(base, method=uid, name='invokePointer', operation=12, diagnostic_row=diag['row'])
    binding = dict(verified=True, original_declaration=True, entries=[entry], ids=ids,
                   caller=dict(UID=caller, PC=site['pc'], constant=cp, member=member),
                   platform_method=export, connect=connect, member=MEMBER.copy(), sites=sites,
                   offsets=memory_offsets(classes[STRING_MEMORY][2], ids), layout=prior['layout'],
                   actual_parent=stop['actual_build'], actual_PE=stop['actual_PE'],
                   native_executed=False, full_game_ready=False)
    validate(binding, prior)
    return binding


def validate(proof, prior):
    base = L.validate(prior)
    row, = proof['entries']
    ids, call = proof['ids'], proof['caller']
    require(proof['verified'] and proof['original_declaration'] and proof['layout'] == prior['layout']
            and set(ids) == {J.OWNER, L.FUNCTION, L.NATIVE_LIBRARY, L.POINTER, MEMORY, STRING_MEMORY, OLE, LOCATOR}
            and len(set(ids.values())) == len(ids) and ids[J.OWNER] == base['class_id']
            and ids[L.FUNCTION] == prior['layout']['classes']['FUNCTION']
            and ids[L.NATIVE_LIBRARY] == prior['layout']['classes']['NATIVE_LIBRARY']
            and row == dict(base, method=row['method'], name='invokePointer', operation=12,
                            diagnostic_row=row['diagnostic_row'])
            and row['diagnostic_row'] > 0 and row['diagnostic_row'] != base['diagnostic_row']
            and len({row['method'], base['method'], call['UID'], proof['platform_method'], proof['connect']}) == 5
            and call['PC'] == 7 and call['constant'] > 0
            and call['member'] == dict(owner=J.OWNER, name='invokePointer', descriptor=L.DESCRIPTOR, interface=False)
            and proof['offsets'] == dict(ADDRESS=16, SIZE=24) and proof['member'] == MEMBER
            and proof['sites'] == [4, 15, 26, 38, 50], 'Different pointer invocation contract')
    return row


def install(selection, proof, prior, reference, retired):
    row = validate(proof, prior)
    key = str(row['method'])
    symbol = 'boom_m' + key
    natives = dict(selection['selected_runtime_provider_natives'])
    pending = list(selection['unprovided_diagnostic_symbols'])
    require(key not in natives and key not in selection['selected_methods'] and pending.count(symbol) == 1
            and retired['verified'] and [(r['symbol'], r['row']) for r in retired['retired']]
            == [(symbol, row['diagnostic_row'])], 'Unexpected pointer retirement')
    pending.remove(symbol)
    natives[key] = dict(row, family='jna_invoke_pointer', qualified_Source=reference)
    return dict(selection, selected_runtime_provider_natives=natives, unprovided_diagnostic_symbols=pending)


def project(previous, proof, prior):
    row = validate(proof, prior)
    uid = row['method']
    header = 'option casemap:none\n'
    require(previous.startswith(header) and previous.endswith('\nEND\n')
            and previous.count(L.KERNEL.read_text('utf8')) == 1 and SERVICE not in previous
            and previous.count(' call jsym_wait\n') == 1 and f'boom_m{uid} PROC' not in previous,
            'Expected reader-aware JNA library and original Function checks')
    layout = proof['layout']
    for key in ('NAME', 'LIBNAME', 'FLAGS', 'LIBRARY', 'PEER', 'HANDLE'):
        require(previous.count(f"JIL_{key} EQU {layout['offsets'][key]}\n") == 1, 'Wrong Function layout')
    for key in ('NATIVE_LIBRARY', 'FUNCTION'):
        require(previous.count(f"JIL_{key} TEXTEQU <boom_layout{layout['classes'][key]}>\n") == 1,
                'Wrong Function type')
    require(previous.count(f"JIL_ARGS TEXTEQU <boom_t{layout['args']}>\n") == 1, 'Wrong argument type')
    storage = 'boom_layout' + str(proof['ids'][STRING_MEMORY])
    imports = {name: 'PROC' for name in IMPORTS}
    imports.update({storage: 'BYTE', f'boom_trace_method{uid}': 'BYTE'})
    require(all(f'EXTERN {sym}:' not in previous for sym in imports), 'Duplicate pointer import')
    lines = ''.join(f'EXTERN {name}:{kind}\n' for name, kind in imports.items())
    aliases = f'JBP_STRING_MEMORY TEXTEQU <{storage}>\n'
    aliases += ''.join(f'JBP_{name} EQU {value}\n' for name, value in proof['offsets'].items())
    aliases += f"JBP_OLEAUT_INDEX EQU {L.S.L.MODULES.index(('OleAuto', 'oleaut32')) + 1}\n"
    leaf = J.R.native_adapter(uid, row['class_id'], J.MODULE, SERVICE, row['operation'])
    return (header + lines + previous[len(header):-4] + aliases + KERNEL.read_text('utf8')
            + f'\nPUBLIC boom_m{uid},boom_m{uid}_native\n' + leaf + 'END\n')


def project_entry(previous):
    begin = ' lea rcx,jws_report_name\n'
    end = ' call boom_main_jimage_write_report\n'
    drain = ' call boom_jna_system_drain\n'
    require(previous.count(begin) == previous.count(end) == previous.count(drain) == 1
            and previous.index(begin) < previous.index(end) and previous.endswith('\nEND\n')
            and REPORT not in previous and DRAIN not in previous, 'Unexpected shutdown owner')
    block = previous[previous.index(begin):previous.index(end)]
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1
            and block.count(',48\n') == 2 and block.count(' lea rdx,boom_jna_wide_store_report\n') == 1,
            'Wrong wide store report ABI')
    write = block.replace('jws_report_name', 'jbp_report_name').replace(',48\n', ',96\n')
    write = write.replace('boom_jna_wide_store_report', REPORT)
    shutdown = f' call {DRAIN}\n test eax,eax\n jnz vpe_native_owner_error\n' + drain
    units = ','.join(str(ord(c)) for c in REPORT_FILE)
    return (f'EXTERN {DRAIN}:PROC\nEXTERN {REPORT}:BYTE\n'
            + previous[:-4].replace(end, write + end).replace(drain, shutdown)
            + f'.const\njbp_report_name WORD {units},0\nEND\n')


def decode(data):
    """A null BSTR is a valid native result. Keep it separate from rejected calls."""
    require(len(data) == 96, 'Expected pointer report')
    words = struct.unpack('<24I', data)
    require(words[:4] == (0x50494e4a, 1, 96, 1), 'Wrong pointer report ABI')
    names = ('magic abi size signatures requests completed invalid unsupported calls nonnull nulls '
             'created freed live borrowed returned span_errors cleanup_errors length_errors active '
             'peak units null_inputs reserved')
    r = dict(zip(names.split(), words, strict=True))
    require(not any(r[k] for k in ('live', 'active', 'cleanup_errors', 'length_errors', 'reserved'))
            and r['requests'] == r['completed'] + r['invalid'] + r['unsupported']
            and r['created'] == r['freed'] == r['nonnull'] and r['borrowed'] == r['returned']
            and r['calls'] == r['completed'] == r['nonnull'] + r['nulls']
            and r['null_inputs'] <= r['nulls'] and r['span_errors'] <= r['invalid']
            and r['calls'] - r['null_inputs'] <= r['borrowed'] <= r['requests'] - r['null_inputs']
            and r['peak'] <= r['requests'] and (not r['calls'] or r['peak'])
            and (not r['units'] or r['nonnull']), 'Inconsistent BSTR ownership')
    return r
