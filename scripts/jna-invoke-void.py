"""Bind the JNA void invocation used for OleAuto BSTR cleanup on Windows x64."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('jna_bstr_owner', Path(__file__).with_name('jna-invoke-pointer.py'))
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)
J, L, M, require = P.J, P.L, P.M, P.require
KERNEL = J.PROVIDERS / 'jna_invoke_void.asm.inc'
SERVICE = 'boom_jna_invoke_void_service'
REPORT = 'boom_jna_invoke_void_report'
REPORT_FILE = 'boom-jna-invoke-void.bin'
DESCRIPTOR = '(Lcom/sun/jna/Function;JI[Ljava/lang/Object;)V'
INVOKE = '([Ljava/lang/Object;Ljava/lang/Class;ZI)Ljava/lang/Object;'
SIGNATURE = '(L' + P.WIN + 'WTypes$BSTR;)V'
MEMBER = dict(owner=P.OLE, name='SysFreeString', descriptor=SIGNATURE, interface=True)


def qualify(classes, selection, prior, long_binding, trace, frontier, stops):
    """Require the direct native call and both cleanup paths in the original JNA classes."""
    base = P.validate(prior, long_binding)
    states = {r['class_id']: r['source_sha256'] for r in selection['selected_classes']}
    ids = {}

    def original(name):
        cls, blob, layout, archive = classes[name]
        cid = cls['id']
        digest = sha256(blob).hexdigest()
        require(cls['name'] == name and cls['origin']['loader'] == 'vanilla-application'
                and digest == states.get(cid) == cls['origin']['sha256'] == layout['source_sha256']
                and archive == (L.S.L.PLATFORM if name.startswith(P.WIN) else J.JAR_SHA),
                'Class does not match selected JNA input: ' + name)
        ids[name] = cid
        return cls, J.I.Source(blob)

    native, raw = original(J.OWNER)
    uid, declaration = M._unique(native, raw, 'invokeVoid', DESCRIPTOR)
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
    caller, fn = M._unique(host, reader, 'invoke', INVOKE)
    code = reader.code(fn)
    site, member = M._call(reader, code, 'invokeVoid', DESCRIPTOR)
    cp = site['operand']['Constant']
    selected = selection['selected_methods'][str(caller)]
    require(fn['access'] == 0 and site['pc'] == 44 and selected['class_id'] == host['id']
            and selected['code_sha256'] == sha256(code['bytes']).hexdigest()
            and frontier['kind'] == 'method' and frontier['symbol'] == symbol and frontier['class_id'] == cid
            and frontier['source_sha256'] == states[cid]
            and frontier['binding'] == dict(label=symbol, kind='native_declaration', caller_class=host['id'],
                caller_method=caller, constant=cp, opcode=184, resolved_method=uid, descriptor=DESCRIPTOR,
                implemented=False), 'Original Function.invoke call differs')
    require(len(stops) >= 2, 'Independent original observations required')
    for stop in stops:
        diag, target = stop['diagnostic'], stop['target']
        require(stop['verified'] and not stop['next_is_original_Java_Code_gap']
                and stop['actual_build'] == stops[0]['actual_build'] and stop['actual_PE'] == stops[0]['actual_PE']
                and target['UID'] == uid and target['origin'] == native['origin']
                and target['Code_length'] is None and diag['canonical_symbol'] == symbol
                and diag['row'] == stops[0]['diagnostic']['row']
                and diag['DWORDs'] == [diag['row'], 2, cid, uid, cp, 184], 'Unrelated void stop')
    original(L.NATIVE_LIBRARY)
    original(L.POINTER)
    ole, raw = original(P.OLE)
    export, api = M._unique(ole, raw, 'SysFreeString', SIGNATURE)
    require(api['access'] == 1025 and raw.code(api) is None, 'Expected OleAuto.SysFreeString')
    loc, raw = original(P.LOCATOR)
    connect, fn = M._unique(loc, raw, 'ConnectServer', P.CONNECT)
    code = raw.code(fn)
    require(connect == prior['connect'] and sha256(code['bytes']).hexdigest() ==
            selection['selected_methods'][str(connect)]['code_sha256'], 'Different ConnectServer cleanup')
    sites = [o['pc'] for o in J.I.stream(code['bytes']) if o['opcode'] == 185
             and raw.member(o['operand']['Interface']['constant']) == MEMBER]
    entry = dict(base, method=uid, name='invokeVoid', descriptor=DESCRIPTOR,
                 operation=13, diagnostic_row=diag['row'])
    binding = dict(verified=True, original_declaration=True, entries=[entry], ids=ids,
                   caller=dict(UID=caller, PC=site['pc'], constant=cp, member=member),
                   platform_method=export, connect=connect, member=MEMBER.copy(), sites=sites,
                   layout=prior['layout'], actual_parent=stop['actual_build'], actual_PE=stop['actual_PE'],
                   native_executed=False, full_game_ready=False)
    validate(binding, prior)
    return binding


def validate(proof, prior):
    base, = prior['entries']
    row, = proof['entries']
    ids, call = proof['ids'], proof['caller']
    require(prior['verified'] and prior['original_declaration'] and base['name'] == 'invokePointer'
            and base['owner'] == J.OWNER and base['operation'] == 12 and base['descriptor'] == L.DESCRIPTOR
            and proof['verified'] and proof['original_declaration'] and proof['layout'] == prior['layout']
            and set(ids) == {J.OWNER, L.FUNCTION, L.NATIVE_LIBRARY, L.POINTER, P.OLE, P.LOCATOR}
            and all(value == prior['ids'][name] for name, value in ids.items())
            and ids[J.OWNER] == base['class_id'] and proof['connect'] == prior['connect']
            and row == dict(base, method=row['method'], name='invokeVoid', descriptor=DESCRIPTOR,
                            operation=13, diagnostic_row=row['diagnostic_row'])
            and row['diagnostic_row'] > 0 and row['diagnostic_row'] != base['diagnostic_row']
            and len({row['method'], base['method'], call['UID'], proof['platform_method'], proof['connect']}) == 5
            and call['PC'] == 44 and call['constant'] > 0 and proof['member'] == MEMBER
            and call['member'] == dict(owner=J.OWNER, name='invokeVoid', descriptor=DESCRIPTOR, interface=False)
            and proof['sites'] == [112, 122, 132, 142, 152, 167, 177, 187, 197, 207],
            'Different void invocation or cleanup contract')
    return row


def install(selection, proof, prior, reference, retired):
    row = validate(proof, prior)
    key = str(row['method'])
    symbol = 'boom_m' + key
    natives = dict(selection['selected_runtime_provider_natives'])
    pending = list(selection['unprovided_diagnostic_symbols'])
    require(key not in natives and key not in selection['selected_methods'] and pending.count(symbol) == 1
            and retired['verified'] and [(r['symbol'], r['row']) for r in retired['retired']]
            == [(symbol, row['diagnostic_row'])], 'Unexpected void retirement')
    pending.remove(symbol)
    natives[key] = dict(row, family='jna_invoke_void', qualified_Source=reference)
    return dict(selection, selected_runtime_provider_natives=natives, unprovided_diagnostic_symbols=pending)


def project(previous, proof, prior):
    row = validate(proof, prior)
    uid = row['method']
    header = 'option casemap:none\n'
    require(previous.startswith(header) and previous.endswith('\nEND\n')
            and previous.count(P.KERNEL.read_text('utf8')) == 1 and SERVICE not in previous
            and previous.count(' call jsym_wait\n') == 1 and f'boom_m{uid} PROC' not in previous
            and f'EXTERN boom_trace_method{uid}:' not in previous, 'Unexpected BSTR module')
    layout = proof['layout']
    for key in ('NAME', 'LIBNAME', 'FLAGS', 'LIBRARY', 'PEER', 'HANDLE'):
        require(previous.count(f"JIL_{key} EQU {layout['offsets'][key]}\n") == 1, 'Wrong Function layout')
    for key in ('NATIVE_LIBRARY', 'FUNCTION'):
        require(previous.count(f"JIL_{key} TEXTEQU <boom_layout{layout['classes'][key]}>\n") == 1,
                'Wrong Function type')
    for line in (f"JIL_ARGS TEXTEQU <boom_t{layout['args']}>", 'EXTERN SysFreeString:PROC',
                 f"JWC_POINTER TEXTEQU <boom_layout{proof['ids'][L.POINTER]}>", 'JWC_PEER EQU 0',
                 f"JBP_OLEAUT_INDEX EQU {L.S.L.MODULES.index(('OleAuto', 'oleaut32')) + 1}"):
        require(previous.count(line + '\n') == 1, 'Wrong pointer or OleAuto owner')
    leaf = J.R.native_adapter(uid, row['class_id'], J.MODULE, SERVICE, row['operation'])
    return (header + f'EXTERN boom_trace_method{uid}:BYTE\n' + previous[len(header):-4]
            + KERNEL.read_text('utf8') + f'\nPUBLIC boom_m{uid},boom_m{uid}_native\n' + leaf + 'END\n')


def project_entry(previous):
    begin = ' lea rcx,jlr_report_name\n'
    end = ' lea rcx,jwc_report_name\n'
    require(previous.count(begin) == previous.count(end) == 1 and REPORT not in previous
            and previous.count(' call ' + P.DRAIN + '\n') == 1 and previous.endswith('\nEND\n'),
            'Expected the existing BSTR drain and COM reports')
    block = previous[previous.index(begin):previous.index(end)]
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1
            and block.count(',48\n') == 2 and block.count(' lea rdx,boom_jna_locator_read_report\n') == 1,
            'Wrong read report ABI')
    write = block.replace('jlr_report_name', 'jbv_report_name').replace(',48\n', ',64\n')
    write = write.replace('boom_jna_locator_read_report', REPORT)
    units = ','.join(str(ord(c)) for c in REPORT_FILE)
    return (f'EXTERN {REPORT}:BYTE\n' + previous[:-4].replace(end, write + end)
            + f'.const\njbv_report_name WORD {units},0\nEND\n')


def decode(data, bstr):
    """Keep explicit releases separate from the original exit drain."""
    require(len(data) == 64, 'Expected a void call report')
    words = struct.unpack('<16I', data)
    require(words[:4] == (0x56494e4a, 1, 64, 1), 'Wrong invokeVoid report ABI')
    names = ('magic abi size signatures requests completed invalid unsupported calls nonnull nulls '
             'unknown_pointer busy heap_errors active peak')
    r = dict(zip(names.split(), words, strict=True))
    require(not r['active'] and not r['heap_errors']
            and r['requests'] == r['completed'] + r['invalid'] + r['unsupported']
            and r['calls'] == r['completed'] == r['nonnull'] + r['nulls']
            and r['unknown_pointer'] <= r['invalid'] and r['busy'] <= r['unsupported']
            and r['peak'] <= r['requests'] and (not r['calls'] or r['peak'])
            and r['nonnull'] <= bstr['freed'] == bstr['created'] and not bstr['live'],
            'Inconsistent void call or explicit BSTR release')
    return dict(r, drained=bstr['freed'] - r['nonnull'])
