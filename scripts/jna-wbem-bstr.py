"""Bind the original JNA BSTR reads to live WMI VARIANTs on Windows x64."""
import hashlib
from pathlib import Path
import struct


PROVIDERS = Path(__file__).resolve().parents[1] / 'native/providers'
KERNEL = PROVIDERS / 'jna_wbem_bstr.asm.inc'
PROPERTY = PROVIDERS / 'jna_wbem_property.asm.inc'
SCALAR = PROVIDERS / 'jna_scalar_load.asm.inc'
ARRAY = PROVIDERS / 'jna_array_transfer.asm.inc'
SERVICE = 'boom_jna_wbem_bstr'
REPORT = SERVICE + '_report'
REPORT_FILE = 'boom-jna-wbem-bstr.bin'


def require(value, message):
    if not value:
        raise ValueError(message)


def qualify(request, selected, prop):
    require(request['verified'] and not request['string_value_observed'] and not request['execution_inferred']
            and prop['verified'] and prop['contract']['slot'] == 4, 'Missing original property result')
    methods = request['methods']
    pointer = 'com/sun/jna/Pointer'
    native = 'com/sun/jna/Native'

    def check(uid, owner, name, desc, template, calls):
        m = methods[str(uid)]
        digest = hashlib.sha256(bytes.fromhex(m['code'])).hexdigest()
        require((m['uid'], m['owner'], m['name'], m['descriptor']) == (uid, owner, name, desc)
                and digest == template, 'Changed original bytecode')
        symbols = {x['pc']: x['symbol'] for x in m['symbols']}
        for pc, target, method, sig in calls:
            require(symbols[pc] == dict(Method=dict(owner=target, name=method, descriptor=sig, interface=False)),
                    'Unexpected original call')
        require(m['selected'] == (str(uid) in selected), 'Missing selection record')
        if m['selected']:
            r = selected[str(uid)]
            require((r['class_id'], r['name'], r['descriptor'], r['code_sha256']) == (m['cls'], name, desc, digest),
                    'Wrong selected Code')
        return symbols

    bstr = 'com/sun/jna/platform/win32/WTypes$BSTR'
    m = check(228368, bstr, 'getValue', '()Ljava/lang/String;',
              '80a5fcbb5c8b6de4fcd657aac155ffc9541589d33af215f7b6538276a6b39635',
              [(1, bstr, 'getPointer', '()Lcom/sun/jna/Pointer;'), (16, pointer, 'getInt', '(J)I'),
               (27, pointer, 'getByteArray', '(JI)[B'), (32, 'java/lang/String', '<init>', '([BLjava/lang/String;)V')])
    require(m[13] == {'Long': -4} and m[30] == {'StringUtf16': list(b'UTF-16LE')}, 'Wrong BSTR offset or encoding')
    check(224030, pointer, 'getByteArray', '(JI)[B', '523d0cbe8dd71d10bb35c0b78a55775d18916d5fb466e6adc9213b869f86f6a1',
          [(11, pointer, 'read', '(J[BII)V')])
    peer = dict(Field=dict(owner=pointer, name='peer', descriptor='J'))
    for uid, name, sig, code, pc, desc in (
        (224020, 'getInt', '(J)I', 'c5e5849ba32d8286f3cc3611366c7d796d4e35f71d07d6c127ed9b1052590053', 6, '(Lcom/sun/jna/Pointer;JJ)I'),
        (223999, 'read', '(J[BII)V', 'edc4b90beb3d55cd4fc61053fc668f7c8e64baa656d21049733c9e1cbbf57ba3', 11, '(Lcom/sun/jna/Pointer;JJ[BII)V'),
    ):
        require(check(uid, pointer, name, sig, code, [(pc, native, name, desc)])[2] == peer,
                'Expected Pointer.peer')
    require(all(str(uid) in selected for uid in (228368, 224020, 223999)), 'Missing original BSTR caller or readers')
    return dict(verified=True, actual_parent=request['actual_build'], actual_PE=request['actual_PE'],
                byte_length_offset=-4, copy_offset=0, vartype=8, byte_array_selected='224030' in selected,
                executed=False, string_value_observed=False)


def once(text, original, replacement):
    require(text.count(original) == 1, 'Unexpected BSTR projection site')
    return text.replace(original, replacement)


def readers(scalar, array):
    """Only owner status 1 (range not found) may consult a second owner."""
    for text, path in [(scalar, SCALAR), (array, ARRAY)]:
        require(text.count(path.read_text('utf8')) == 1 and SERVICE not in text, 'Unexpected primitive reader')
    extern = f'EXTERN {SERVICE}:PROC\n'
    offset = ' mov r8,QWORD PTR [rdx+16]\n'
    scalar = once(scalar, offset, offset + ' mov [rsp+168],r8\n')
    # The 128-byte job ends at rsp+160. Save the signed displacement outside it.
    ordinary = ' call boom_native_memory_service\n test eax,eax\n jnz jload_unavailable\n'
    scalar = once(scalar, ordinary, ''' call boom_native_memory_service
 cmp eax,1
 jne jbs_ordinary
 cmp DWORD PTR [rsp+160],3
 jne jload_unavailable
 cmp QWORD PTR [rsp+168],-4
 jne jload_unavailable
 mov rcx,[rsp+40]
 add rcx,4
 jc jload_unavailable
 xor edx,edx
 xor r8d,r8d
 call boom_jna_wbem_bstr
 test edx,edx
 jnz jload_unavailable
 lock inc DWORD PTR [jload_success+12]
 jmp jload_return
jbs_ordinary:
 test eax,eax
 jnz jload_unavailable
''')
    # Never bypass a returned token or retry a failed release, write or bounds check.
    lease = ' cmp QWORD PTR [rsp+80],0\n je jat_unavailable\n'
    array = once(array, lease, ''' cmp QWORD PTR [rsp+80],0
 jne jbs_has_lease
 cmp eax,1
 jne jat_unavailable
 test r12d,r12d
 jnz jat_unavailable
 cmp QWORD PTR [rsi+16],0
 jne jat_unavailable
 mov rcx,r13
 mov rdx,r15
 mov r8,r14
 call boom_jna_wbem_bstr
 test edx,edx
 jnz jat_unavailable
 jmp jat_count
jbs_has_lease:
''')
    return extern + scalar, extern + array


def project(shared, entry, scalar, array, proof):
    require(proof['verified'] and not proof['executed'] and proof['byte_length_offset'] == -4
            and proof['copy_offset'] == 0 and proof['vartype'] == 8, 'Wrong BSTR contract')
    require(shared.endswith('\nEND\n') and shared.count(PROPERTY.read_text('utf8')) == 1
            and SERVICE not in shared and REPORT not in entry and entry.endswith('\nEND\n'),
            'Expected the original WMI property owner')
    shared = shared[:-4] + KERNEL.read_text('utf8') + 'END\n'
    start, end = ' lea rcx,jwg_report_name\n', ' lea rcx,jrl_report_name\n'
    require(entry.count(start) == entry.count(end) == 1 and entry.index(start) < entry.index(end),
            'Expected a single WMI report')
    block = entry[entry.index(start):entry.index(end)]
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1, 'Wrong report writer')
    write = once(block, 'jwg_report_name', 'jbs_report_name')
    write = once(write, ' lea rdx,boom_jna_wbem_property_report\n', ' lea rdx,' + REPORT + '\n')
    write = once(write, ' mov r8d,128\n', ' mov r8d,32\n')
    write = once(write, ' cmp DWORD PTR [boom_vm_entry_written],128\n', ' cmp DWORD PTR [boom_vm_entry_written],32\n')
    units = ','.join(str(ord(c)) for c in REPORT_FILE)
    entry = (f'EXTERN {REPORT}:BYTE\n' + once(entry[:-4], end, write + end)
             + f'.const\njbs_report_name WORD {units},0\nEND\n')
    return shared, entry, *readers(scalar, array)


def decode(data, prop):
    require(len(data) == 32, 'Wrong BSTR report length')
    words = struct.unpack('<8I', data)
    require(words[:4] == (0x42574e4a, 1, 32, 8), 'Wrong BSTR report ABI')
    attempts, lengths, copies, rejected = words[4:]
    require(attempts == lengths + copies + rejected, 'Unbalanced BSTR reads')
    if lengths or copies:
        require(prop['published'] and prop['published'] == prop['cleared'] and not prop['live']
                and prop['thread'] != 0 and (prop['thread'] == prop['drain_thread']
                or (not prop['drain_thread'] and prop.get('explicit_clears') == prop['cleared'])),
                'Missing BSTR owner or cleanup')
    return dict(attempts=attempts, lengths=lengths, copies=copies, rejected=rejected)
