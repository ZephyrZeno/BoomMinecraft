"""Bind JNA's original Windows x64 pointer write to an owned 8-byte store."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('pointer_store', Path(__file__).with_name('jna-scalar-store.py'))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
M, J, require = F.M, F.J, F.require
KERNEL = J.PROVIDERS / 'jna_pointer_store.asm.inc'
MEMORY = 'com/sun/jna/Memory'
NAME = 'setPointer'
SIGNATURE = '(JLcom/sun/jna/Pointer;)V'
NATIVE = '(Lcom/sun/jna/Pointer;JJJ)V'
SERVICE = 'boom_jna_pointer_store_service'
REPORT = 'boom_jna_pointer_store_report'
REPORT_FILE = 'boom-jna-pointer-store.bin'
REPORT_SIZE = 32
ROLE = 'JNA-pointer-store'
OWNER_CALLS = 1


def check_pointer(raw, data):
    """Validate both branches producing the address, including the null constant."""
    require(len(data) == 22 and data[:3] == b'\x2a\x2a\xb4'
            and data[5:12] == b'\x1f\x2d\xc6\x00\x0a\x2d\xb4'
            and data[3:5] == data[12:14] and data[14:19] == b'\xa7\x00\x04\x09\xb8'
            and data[21] == 0xb1, 'Unexpected pointer conversion')
    field = int.from_bytes(data[3:5], 'big')
    target = int.from_bytes(data[19:21], 'big')
    require(field > 0 and target > 0
            and raw.member(field) == dict(owner=F.POINTER, name='peer', descriptor='J')
            and raw.member(target) == dict(owner=J.OWNER, name=NAME, descriptor=NATIVE, interface=False),
            'Expected Pointer.peer and Native.setPointer')
    return target


def check_memory(raw, data):
    require(len(data) == 16 and data[:3] == b'\x2a\x1f\xb2' and data[5:7] == b'\x85\xb6'
            and data[9:13] == b'\x2a\x1f\x2d\xb7' and data[15] == 0xb1, 'Unexpected Memory wrapper')
    refs = [raw.member(int.from_bytes(data[i:i+2], 'big')) for i in (3, 7, 13)]
    require(refs == [dict(owner=J.OWNER, name='POINTER_SIZE', descriptor='I'),
                     dict(owner=MEMORY, name='boundsCheck', descriptor='(JJ)V', interface=False),
                     dict(owner=F.POINTER, name=NAME, descriptor=SIGNATURE, interface=False)],
            'Memory must check the pointer width before calling its superclass')


def qualify(summary, sources, selection, memory, trace, frontier, stops):
    M.validate(memory)
    for item in memory['entries']:
        present = selection['selected_runtime_provider_natives'][str(item['method'])]
        require(present['family'] == 'jna_memory' and all(present[k] == v for k, v in item.items()),
                'Original allocation provider required')

    def original(owner, descriptor):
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
        uid, method = M._unique(cls, raw, NAME, descriptor)
        require(raw.name == owner and method['access'] == (264 if owner == J.OWNER else 1),
                'Unexpected JNA declaration')
        return cls, raw, uid, raw.code(method)

    cls, _, uid, code = original(J.OWNER, NATIVE)
    cid, digest = cls['id'], cls['origin']['sha256']
    symbol = f'boom_m{uid}'
    require(code is None and cid == memory['class_id'] and digest == memory['class_sha256']
            and str(uid) not in selection['selected_methods']
            and str(uid) not in selection['selected_runtime_provider_natives']
            and symbol in selection['unprovided_diagnostic_symbols'], 'Expected a pending native declaration')
    require(trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                        f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Expected the original native frame')
    wrappers = []
    for owner in (F.POINTER, MEMORY):
        holder, raw, caller, body = original(owner, SIGNATURE)
        require(body, 'Missing Java wrapper')
        data = body['bytes']
        expected = dict(class_id=holder['id'], name=NAME, descriptor=SIGNATURE,
                        code_sha256=sha256(data).hexdigest(), source_sha256=holder['origin']['sha256'])
        require(selection['selected_methods'][str(caller)] == expected, 'Changed Java wrapper')
        wrappers.append(dict(UID=caller, **expected))
        if owner == F.POINTER:
            constant = check_pointer(raw, data)
        else:
            check_memory(raw, data)
    pointer, checked = wrappers
    require(frontier['symbol'] == symbol and frontier['class_id'] == cid and frontier['source_sha256'] == digest
            and frontier['binding'] == dict(label=symbol, kind='native_declaration', caller_class=pointer['class_id'],
                                             caller_method=pointer['UID'], constant=constant, opcode=184,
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
                (uid, cid, J.OWNER, cls['origin'], NAME, NATIVE, 264, None), 'Different runtime stop')
    entry = dict(method=uid, class_id=cid, owner=J.OWNER, name=NAME, descriptor=NATIVE, access=264,
                 class_sha256=digest, loader='vanilla-application', source_id=J.JAR, operation=1,
                 width=8, diagnostic_row=row)
    proof = dict(verified=True, class_id=cid, class_sha256=digest, entries=[entry], pointer=pointer, memory=checked,
                 calls=[dict(edge=dict(caller=pointer['UID'], PC=18, constant=constant, target=uid))],
                 actual_parent=first['actual_build'], actual_PE=first['actual_PE'],
                 native_executed=False, full_game_ready=False)
    validate(proof)
    return proof


def validate(proof):
    entry, = proof['entries']
    call, = proof['calls']
    uid, cid, row = entry['method'], proof['class_id'], entry['diagnostic_row']
    wrappers = [proof['pointer'], proof['memory']]
    require(proof['verified'] and type(row) is int and row > 0 and type(uid) is int and uid > 0
            and entry == dict(method=uid, class_id=cid, owner=J.OWNER, name=NAME, descriptor=NATIVE,
                              access=264, class_sha256=proof['class_sha256'], loader='vanilla-application',
                              source_id=J.JAR, operation=1, width=8, diagnostic_row=row)
            and len({cid, *(w['class_id'] for w in wrappers)}) == len({uid, *(w['UID'] for w in wrappers)}) == 3
            and all(w['name'] == NAME and w['descriptor'] == SIGNATURE for w in wrappers)
            and 0 < call['edge']['constant'] <= 65535
            and call['edge'] == dict(caller=proof['pointer']['UID'], PC=18,
                                     constant=call['edge']['constant'], target=uid), 'Wrong pointer store')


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
    for wrapper in (proof['memory'], proof['pointer']):
        require(selection['selected_methods'][str(wrapper['UID'])] ==
                {k: v for k, v in wrapper.items() if k != 'UID'}, 'Stale wrapper')
    natives[key] = dict(item, family='jna_pointer_store', qualified_Source=reference)
    return dict(selection, selected_runtime_provider_natives=natives,
                unprovided_diagnostic_symbols=sorted(pending - {symbol}))


def project(proof):
    validate(proof)
    return F.render_adapters(proof, KERNEL, SERVICE)


def project_entry(previous):
    return F.append_writer(previous, 'jload_report_name', 'boom_jna_scalar_load_report',
                           'jps_report_name', REPORT, REPORT_FILE, REPORT_SIZE)


def decode(data):
    require(len(data) == REPORT_SIZE, 'Truncated pointer store report')
    fields = struct.unpack('<8I', data)
    require(fields[:4] == (0x50534e4a, 1, REPORT_SIZE, 8), 'Wrong pointer store ABI')
    return dict(zip(('null', 'nonzero', 'invalid', 'unavailable'), fields[4:], strict=True))


def empty_report():
    return dict(null=0, nonzero=0, invalid=0, unavailable=0)
