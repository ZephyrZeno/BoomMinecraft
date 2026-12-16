"""Bind IUnknown.Release to owned WMI interfaces in the Win64 assembly runtime."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import re
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


L = _load('jna-locator-release')
C = _load('jna-wbem-variant-clear')
once, require = C.once, C.require
KERNEL = C.KERNEL.with_name('jna_wbem_release.asm.inc')
SERVICE = 'boom_jna_wbem_release'
READER = SERVICE + '_read'
REPORT = SERVICE + '_report'
REPORT_FILE = 'boom-jna-wbem-release.bin'
INTERFACES = ('IWbemClassObject', 'IEnumWbemClassObject', 'IWbemServices')
CONTRACT = dict(caller=226222, invoke=225780, slot=2, offset=16, reads=[5, 16])


def check_header(header):
    clean = re.sub(rb'/\*.*?\*/|//[^\r\n]*', b'', header, flags=re.S)
    for name in INTERFACES:
        owner = name.encode('ascii')
        table = owner + b'Vtbl'
        bodies = re.findall(rb'typedef\s+struct\s+' + table + rb'\s*\{(.*?)\}\s*' + table + rb'\s*;', clean, re.S)
        require(len(bodies) == 1, 'Expected a single SDK table for ' + name)
        methods = re.findall(rb'(\w+)\s*\(\s*STDMETHODCALLTYPE\s*\*\s*(\w+)\s*\)', bodies[0])
        require(methods[:3] == [(b'HRESULT', b'QueryInterface'), (b'ULONG', b'AddRef'), (b'ULONG', b'Release')]
                and len(methods) == bodies[0].count(b';') and sum(n == b'Release' for _, n in methods) == 1,
                'Wrong Release slot for ' + name)
        signature = re.search(rb'\*\s*Release\s*\)\s*\((.*?)\)\s*;', bodies[0], re.S)
        require(signature and re.sub(rb'\s+', b'', signature[1]) in
                (owner + b'*This', b'__RPC__in' + owner + b'*This'), 'Wrong Release receiver for ' + name)


def qualify(request, inventory, originals, selection, header, samples):
    require(request['verified'] and inventory['verified'] and originals['verified']
            and not request['release_slot_observed'] and not request['execution_inferred']
            and request['context_PC'] == 16 and request['query_PC'] == 670, 'Unexpected COM stop')
    check_header(header)
    classes = inventory['methods']
    row = 'com/sun/jna/platform/win32/COM/Wbemcli$IWbemClassObject'
    query = classes['com/sun/jna/platform/win32/COM/WbemcliUtil$WmiQuery']['methods']['226305']
    symbols = {s['pc']: s['symbol'] for s in query['symbols']}
    require(query['selected'] and selection['selected_methods']['226305']['code_sha256'] ==
            sha256(bytes.fromhex(query['code'])).hexdigest() and classes[row]['cls']['superclass'] == L.UNKNOWN
            and symbols[656]['Method']['name'] == 'VariantClear'
            and symbols[670]['Method'] == request['query_candidate'] == dict(
                owner=row, name='Release', descriptor='()I', interface=False), 'Unexpected WMI query calls')

    def original(owner, uid):
        cls = originals['classes'][owner]
        method = cls['methods'][str(uid)]
        require(method['selected'] and method['UID'] == uid and method['ClassID'] == cls['cls']['id']
                and cls['cls']['name'] == owner and cls['cls']['origin']['loader'] == 'vanilla-application'
                and selection['selected_methods'][str(uid)] == dict(class_id=method['ClassID'], name=method['name'],
                    descriptor=method['descriptor'], source_sha256=cls['cls']['origin']['sha256'],
                    code_sha256=method['code_SHA256']), 'Changed original Release path')
        return method

    contract = L.check_sites(original(L.UNKNOWN, CONTRACT['caller']), original(L.R.INVOKER, CONTRACT['invoke']))
    require(contract == request['contract'] == CONTRACT and samples and samples.keys() == request['runs'].keys(),
            'Changed IUnknown call contract or samples')
    for tag, sample in samples.items():
        reader = sample['wbem_row_read']
        require(sample['verified'] and sample['main_called'] and sample['process_exit'] == 70
                and sample['actual_build'] == request['actual_build'] and sample['actual_PE'] == request['actual_PE']
                and sample['execution'] == request['runs'][tag]['execution']
                and sample['original_Context'] == dict(kind=20, PC=16, UID=contract['invoke'], depth=0)
                and reader['tables'] == 2 and reader['get_slots'] == reader['unmatched'] == reader['rejected'] ==
                sample['pointer_load']['unavailable'] == sample['wbem_variant_clear']['cleared'] == 1
                and sample['wbem_next']['readbacks'] == sample['wbem_next']['released'] == 1,
                'Expected one unmatched table read after clearing the property')
    return dict(verified=True, contract=contract, interfaces=list(INTERFACES), actual_parent=request['actual_build'],
                actual_PE=request['actual_PE'], samples=len(samples), executed=False, release_slot_observed=False)


def project(shared, entry, proof):
    require(proof['verified'] and not proof['executed'] and proof['contract'] == CONTRACT
            and proof['interfaces'] == list(INTERFACES) and shared.endswith('\nEND\n') and entry.endswith('\nEND\n')
            and shared.count('JRL_RELEASE_SLOT EQU 2\n') == 1 and shared.count('JWC_PEER EQU 0\n') == 1
            and shared.count(L.KERNEL.read_text('utf8')) == 1 and shared.count(' call jrl_release\n') == 1
            and SERVICE not in shared and REPORT not in entry, 'Wrong WMI Release projection')
    # Delegate other keys to the existing Get, Next, ExecQuery and locator readers.
    start = ' mov rbx,rcx\n cmp jwn_live,0\n je jwr_enumerator\n'
    shared = once(shared, start, ' mov rbx,rcx\n call ' + READER + '\n test rax,rax\n jnz jlr_done\n'
                  ' mov rcx,rbx\n cmp jwn_live,0\n je jwr_enumerator\n')
    # Use the same checked Object[1] / Pointer adapter even when no locator
    # survives. A shared function address alone cannot select the receiver.
    start = ' cmp DWORD PTR [rsi-20],5\n jne jwn_query\n'
    shared = once(shared, start, ' cmp DWORD PTR [rsi-20],1\n jne jir_next\n lock dec jwc_requests\n'
                  ' mov rcx,rbx\n mov rdx,rsi\n mov r8,rdi\n call ' + L.SERVICE +
                  '\n jmp jwc_return\njir_next:\n' + start)
    start = ' mov rcx,[rax+JWC_PEER]\n mov rdx,rdi\n call jrl_release\n'
    shared = once(shared, start, ' mov rsi,[rax+JWC_PEER]\n mov rcx,rsi\n mov rdx,rdi\n call ' + SERVICE +
                  '\n cmp edx,1\n je jir_locator\n lock dec jrl_requests\n test edx,edx\n'
                  ' jnz jrl_error\n jmp jrl_return\njir_locator:\n mov rcx,rsi\n mov rdx,rdi\n call jrl_release\n')
    shared = shared[:-4] + KERNEL.read_text('utf8') + 'END\n'
    start, end = ' lea rcx,jvc_report_name\n', ' lea rcx,jrl_report_name\n'
    require(entry.count(start) == entry.count(end) == 1 and entry.index(start) < entry.index(end),
            'Expected a single VariantClear report')
    block = entry[entry.index(start):entry.index(end)]
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1, 'Wrong report writer')
    write = once(block, 'jvc_report_name', 'jir_report_name')
    write = once(write, ' lea rdx,' + C.REPORT + '\n', ' lea rdx,' + REPORT + '\n')
    write = once(write, ' mov r8d,96\n', ' mov r8d,64\n')
    write = once(write, ' cmp DWORD PTR [boom_vm_entry_written],96\n', ' cmp DWORD PTR [boom_vm_entry_written],64\n')
    units = ','.join(str(ord(c)) for c in REPORT_FILE)
    entry = (f'EXTERN {REPORT}:BYTE\n' + once(entry[:-4], end, write + end)
             + f'.const\njir_report_name WORD {units},0\nEND\n')
    return shared, entry



def decode(data, com):
    require(len(data) == 64, 'Wrong WMI Release report size')
    words = struct.unpack('<16I', data)
    require(words[:4] == (0x52494e4a, 1, 64, 2), 'Wrong WMI Release ABI')
    names = ('reads requests completed refused rows enumerators services thread result '
             'heap_errors wrong_peer busy')
    r = dict(zip(names.split(), words[4:], strict=True))
    require(r['requests'] == r['completed'] + r['refused']
            and r['completed'] == r['rows'] + r['enumerators'] + r['services']
            and r['refused'] == r['wrong_peer'] + r['busy'] and not r['heap_errors']
            and (r['completed'] or not r['result']), 'Inconsistent WMI Release counters')
    if r['reads'] or r['requests']:
        require(com['initialized'] and com['closed'] and r['thread'] == com['owner'] == com['drain_thread'] != 0,
                'Wrong thread for WMI Release')
    else:
        require(not r['thread'], 'Unexpected Release thread')
    return r
