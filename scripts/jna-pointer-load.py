"""Bind JNA's original Windows x64 pointer read to the checked native memory owner."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('pointer_load', Path(__file__).with_name('jna-scalar-store.py'))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
M, J, require = F.M, F.J, F.require
KERNEL = J.PROVIDERS / 'jna_pointer_load.asm.inc'
MEMORY = 'com/sun/jna/Memory'
NAME = '_getPointer'
WRAPPER = 'getPointer'
SIGNATURE = '(J)Lcom/sun/jna/Pointer;'
NATIVE = '(J)J'
SERVICE = 'boom_jna_pointer_load_service'
REPORT = 'boom_jna_pointer_load_report'
REPORT_FILE = 'boom-jna-pointer-load.bin'
REPORT_SIZE = 32
ROLE = 'JNA-pointer-load'
OWNER_CALLS = 1


def check_memory(raw, data):
    require(len(data) == 19 and data[:3] == b'\x2a\x1f\xb2' and data[5:7] == b'\x85\xb6'
            and data[9:13] == b'\x2a\x2a\x1f\xb7' and data[15] == 183 and data[18] == 176,
            'Unexpected Memory pointer read')
    refs = [raw.member(int.from_bytes(data[i:i+2], 'big')) for i in (3, 7, 13, 16)]
    require(refs == [dict(owner=J.OWNER, name='POINTER_SIZE', descriptor='I'),
                     dict(owner=MEMORY, name='boundsCheck', descriptor='(JJ)V', interface=False),
                     dict(owner=F.POINTER, name=WRAPPER, descriptor=SIGNATURE, interface=False),
                     dict(owner=MEMORY, name='shareReferenceIfInBounds',
                          descriptor='(Lcom/sun/jna/Pointer;)Lcom/sun/jna/Pointer;', interface=False)],
            'Memory must check the pointer width and retain the original reference policy')


def check_pointer(raw, data):
    require(len(data) == 10 and data[:2] == b'\x2a\xb4' and data[4:7] == b'\x1f\x61\xb8' and data[9] == 176
            and raw.member(int.from_bytes(data[2:4], 'big')) == dict(owner=F.POINTER, name='peer', descriptor='J')
            and raw.member(int.from_bytes(data[7:9], 'big')) ==
            dict(owner=J.OWNER, name=WRAPPER, descriptor=SIGNATURE, interface=False),
            'Expected original peer plus long offset')


def check_native(raw, data):
    """Leave null handling and construction of non-null Pointer objects to the selected Java code."""
    require(len(data) == 24 and data[:2] == b'\x1e\xb8'
            and data[4:16] == b'\x41\x20\x09\x94\x9a\x00\x07\x01\xa7\x00\x0b\xbb'
            and data[18:21] == b'\x59\x20\xb7' and data[23] == 176, 'Unexpected address conversion')
    target, cls, ctor = [int.from_bytes(data[i:i+2], 'big') for i in (2, 16, 21)]
    require(target and raw.member(target) == dict(owner=J.OWNER, name=NAME, descriptor=NATIVE, interface=False)
            and raw.symbol(cls) == {'Class': F.POINTER}
            and raw.member(ctor) == dict(owner=F.POINTER, name='<init>', descriptor='(J)V', interface=False),
            'Expected the original pointer read and constructor')
    return target


def qualify(summary, sources, selection, memory, trace, frontier, stops):
    M.validate(memory)
    for item in memory['entries']:
        present = selection['selected_runtime_provider_natives'][str(item['method'])]
        require(present['family'] == 'jna_memory' and all(present[k] == v for k, v in item.items()),
                'Original allocation provider required')

    def original(owner, name, descriptor, access):
        cls = sources.lookup('vanilla-application', owner)
        require(cls and cls['name'] == owner and cls['origin']['loader'] == 'vanilla-application'
                and cls['origin']['source_id'] == J.JAR and not cls['origin'].get('generated'), 'Wrong JNA class')
        blob, refs = J.A.original_class(summary, cls)
        states = [v for v in selection['selected_classes'] if v['class_id'] == cls['id']]
        require(len(refs) == 1 and refs[0]['digest']['sha256'] == J.JAR_SHA
                and len(states) == 1 and states[0]['name'] == owner
                and sha256(blob).hexdigest() == cls['origin']['sha256'] == states[0]['source_sha256'],
                'Wrong JNA bytes or class state')
        raw = J.I.Source(blob)
        uid, method = M._unique(cls, raw, name, descriptor)
        require(raw.name == owner and method['access'] == access,
                'Unexpected JNA declaration')
        return cls, raw, uid, raw.code(method)

    cls, _, uid, code = original(J.OWNER, NAME, NATIVE, 266)
    cid, digest = cls['id'], cls['origin']['sha256']
    symbol = f'boom_m{uid}'
    require(code is None and cid == memory['class_id'] and digest == memory['class_sha256']
            and str(uid) not in selection['selected_methods']
            and str(uid) not in selection['selected_runtime_provider_natives']
            and symbol in selection['unprovided_diagnostic_symbols'], 'Expected a pending native declaration')
    require(trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                        f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Expected the original native frame')
    wrappers = []
    for owner, access in ((F.POINTER, 1), (MEMORY, 1), (J.OWNER, 8)):
        holder, raw, caller, body = original(owner, WRAPPER, SIGNATURE, access)
        require(body, 'Missing Java wrapper')
        data = body['bytes']
        expected = dict(class_id=holder['id'], name=WRAPPER, descriptor=SIGNATURE,
                        code_sha256=sha256(data).hexdigest(), source_sha256=holder['origin']['sha256'])
        require(selection['selected_methods'][str(caller)] == expected, 'Changed Java wrapper')
        wrappers.append(dict(UID=caller, **expected))
        if owner == J.OWNER:
            constant = check_native(raw, data)
        elif owner == F.POINTER:
            check_pointer(raw, data)
        else:
            check_memory(raw, data)
    pointer, checked, native = wrappers
    require(frontier['symbol'] == symbol and frontier['class_id'] == cid and frontier['source_sha256'] == digest
            and frontier['binding'] == dict(label=symbol, kind='native_declaration', caller_class=cid,
                                             caller_method=native['UID'], constant=constant, opcode=184,
                                             resolved_method=uid, descriptor=NATIVE, implemented=False),
            'Wrong native call binding')
    require(len(stops) >= 2 and len({s['actual_execution']['path'] for s in stops}) == len(stops),
            'Independent executions required')
    first = stops[0]
    row = first['diagnostic']['row']
    for stop in stops:
        target = stop['target']
        require(stop['verified'] and not stop['next_is_original_Java_Code_gap']
                and stop['actual_build'] == first['actual_build'] and stop['actual_PE'] == first['actual_PE']
                and stop['diagnostic']['canonical_symbol'] == symbol
                and stop['diagnostic']['DWORDs'] == [row, 2, cid, uid, constant, 184]
                and stop['diagnostic']['row'] == row
                and (target['UID'], target['ClassID'], target['Class'], target['origin'], target['name'],
                     target['descriptor'], target['access'], target['Code_length']) ==
                (uid, cid, J.OWNER, cls['origin'], NAME, NATIVE, 266, None), 'Different runtime stop')
    entry = dict(method=uid, class_id=cid, owner=J.OWNER, name=NAME, descriptor=NATIVE, access=266,
                 class_sha256=digest, loader='vanilla-application', source_id=J.JAR, operation=1,
                 width=8, diagnostic_row=row)
    proof = dict(verified=True, class_id=cid, class_sha256=digest, entries=[entry], pointer=pointer, memory=checked,
                 native_wrapper=native,
                 calls=[dict(edge=dict(caller=native['UID'], PC=1, constant=constant, target=uid))],
                 actual_parent=first['actual_build'], actual_PE=first['actual_PE'],
                 native_executed=False, full_game_ready=False)
    validate(proof)
    return proof


def validate(proof):
    entry, = proof['entries']
    call, = proof['calls']
    uid, cid, row = entry['method'], proof['class_id'], entry['diagnostic_row']
    wrappers = [proof['pointer'], proof['memory'], proof['native_wrapper']]
    require(proof['verified'] and type(row) is int and row > 0 and type(uid) is int and uid > 0
            and entry == dict(method=uid, class_id=cid, owner=J.OWNER, name=NAME, descriptor=NATIVE,
                              access=266, class_sha256=proof['class_sha256'], loader='vanilla-application',
                              source_id=J.JAR, operation=1, width=8, diagnostic_row=row)
            and proof['native_wrapper']['class_id'] == cid
            and proof['native_wrapper']['source_sha256'] == proof['class_sha256']
            and len({w['class_id'] for w in wrappers}) == 3 and len({uid, *(w['UID'] for w in wrappers)}) == 4
            and all(w['name'] == WRAPPER and w['descriptor'] == SIGNATURE for w in wrappers)
            and 0 < call['edge']['constant'] <= 65535
            and call['edge'] == dict(caller=proof['native_wrapper']['UID'], PC=1,
                                     constant=call['edge']['constant'], target=uid), 'Wrong pointer load')


def install(selection, proof, reference, retirement):
    validate(proof)
    item, = proof['entries']
    key = str(item['method'])
    symbol = 'boom_m' + key
    natives = dict(selection['selected_runtime_provider_natives'])
    pending = set(selection['unprovided_diagnostic_symbols'])
    require(key not in natives and key not in selection['selected_methods'] and symbol in pending
            and [(v['symbol'], v['row']) for v in retirement['retired']] == [(symbol, item['diagnostic_row'])],
            'Only the observed native stop may be retired')
    for wrapper in (proof['memory'], proof['pointer'], proof['native_wrapper']):
        require(selection['selected_methods'][str(wrapper['UID'])] ==
                {k: v for k, v in wrapper.items() if k != 'UID'}, 'Stale wrapper')
    natives[key] = dict(item, family='jna_pointer_load', qualified_Source=reference)
    return dict(selection, selected_runtime_provider_natives=natives,
                unprovided_diagnostic_symbols=sorted(pending - {symbol}))


def project(proof):
    validate(proof)
    return F.render_adapters(proof, KERNEL, SERVICE)


def project_entry(previous):
    return F.append_writer(previous, 'jps_report_name', 'boom_jna_pointer_store_report',
                           'jpl_report_name', REPORT, REPORT_FILE, REPORT_SIZE, old_size=32)


def decode(data):
    require(len(data) == REPORT_SIZE, 'Truncated pointer load report')
    fields = struct.unpack('<8I', data)
    require(fields[:4] == (0x4c504e4a, 1, REPORT_SIZE, 8), 'Wrong pointer load ABI')
    return dict(zip(('null', 'nonzero', 'invalid', 'unavailable'), fields[4:], strict=True))


def empty_report():
    return dict(null=0, nonzero=0, invalid=0, unavailable=0)
