"""Bind Java Ole32.CoUninitialize to the owning Win64 COM apartment."""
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


V = _load('jna-invoke-void')
R = _load('jna-wbem-release')
once, require = R.once, R.require
KERNEL = V.KERNEL.with_name('jna_com_uninitialize.asm.inc')
SERVICE = 'boom_jna_com_uninitialize'
REPORT = SERVICE + '_report'
REPORT_FILE = 'boom-jna-com-uninitialize.bin'
MEMBER = dict(owner='com/sun/jna/platform/win32/Ole32', name='CoUninitialize', descriptor='()V', interface=True)


def qualify(request, methods, inventory, native, selection, header, modules, samples):
    require(request['verified'] and methods['verified'] and inventory['verified'] and native['verified']
            and not request['requested_symbol_observed'] and not request['execution_inferred']
            and request['candidate'] == MEMBER and methods['actual_build'] == request['actual_build']
            and methods['actual_PE'] == request['actual_PE'], 'Missing void-call evidence')
    require(re.sub(rb'\s+', b'', header).count(b'WINOLEAPI_(void)CoUninitialize(void);') == 1,
            'Changed CoUninitialize ABI')
    handler = 'oshi/util/platform/windows/WmiQueryHandler'
    wmi = methods['owners'][handler]['methods']
    query, close = wmi[str(request['query_UID'])], wmi[str(request['uninit_UID'])]
    decl = methods['owners'][MEMBER['owner']]['methods']['227763']
    require(query['symbols']['56']['Method']['name'] == 'execute'
            and query['symbols'][str(request['query_PC'])]['Method'] ==
            dict(owner=handler, name='unInitCOM', descriptor='()V', interface=False)
            and close['symbols']['0']['Field']['owner'] == MEMBER['owner']
            and close['symbols'][str(request['uninit_PC'])]['Method'] == MEMBER
            and decl['name'] == MEMBER['name'] and decl['descriptor'] == '()V'
            and decl['access'] == 1025 and not decl['code'], 'Changed original uninitialization path')
    functions = inventory['methods']['com/sun/jna/Function']['methods']
    outer, inner = functions[str(request['outer_UID'])], functions[str(request['inner_UID'])]
    for m in (query, close, outer, inner):
        require(m['selected'] and selection['selected_methods'][str(m['uid'])]['code_sha256'] ==
                sha256(bytes.fromhex(m['code'])).hexdigest(), 'Changed selected method')
    def target(m, pc):
        return {row['pc']: row['symbol'] for row in m['symbols']}[pc]['Method']
    entry, = native['entries']
    require(target(outer, request['outer_PC']) == dict(owner='com/sun/jna/Function', name='invoke',
                descriptor=V.INVOKE, interface=False) and inner['descriptor'] == V.INVOKE
            and target(inner, request['inner_PC']) == dict(owner='com/sun/jna/Native', name='invokeVoid',
                descriptor=V.DESCRIPTOR, interface=False)
            and entry['method'] == request['native_UID'] == 223808 and entry['operation'] == 13
            and entry['descriptor'] == V.DESCRIPTOR, 'Unexpected invokeVoid path')
    require(samples and samples.keys() == request['runs'].keys(), 'Missing entry samples')
    for tag, sample in samples.items():
        release = sample['wbem_release']
        require(sample['verified'] and sample['main_called'] and sample['actual_build'] == request['actual_build']
                and sample['actual_PE'] == request['actual_PE'] and sample['execution'] == request['runs'][tag]['execution']
                and sample['original_Context'] == dict(kind=20, UID=request['outer_UID'], PC=request['outer_PC'], depth=0)
                and sample['invoke_void']['unsupported'] == 1 and sample['com']['initialized'] == 1
                and release['rows'] == release['enumerators'] == release['services'] == 1 and not release['refused'],
                'Missing interface releases before the void call')
    index = modules.index(('Ole32', 'ole32')) + 1
    return dict(verified=True, module_index=index, original_call=MEMBER, native=entry, samples=len(samples),
                actual_parent=request['actual_build'], actual_PE=request['actual_PE'], executed=False)


def project(shared, entry, proof):
    index = proof['module_index']
    require(proof['verified'] and not proof['executed'] and proof['original_call'] == MEMBER
            and proof['native']['method'] == 223808 and proof['native']['operation'] == 13
            and type(index) is int and index > 0 and shared.count(f'JCO_OLE_INDEX EQU {index}\n') == 1
            and shared.count('JIL_ARGS TEXTEQU <boom_t58257>\n') == 1
            and shared.count(' call CoUninitialize\n') == 1 and shared.count(V.KERNEL.read_text('utf8')) == 1
            and shared.endswith('\nEND\n') and entry.endswith('\nEND\n')
            and SERVICE not in shared and REPORT not in entry, 'Unexpected void gate or COM owner')
    macros, code = KERNEL.read_text('utf8').split('\n.data\n')
    gate = V.KERNEL.read_text('utf8')
    patched = once(gate, ' call jsl_match\n', ' call jsl_match\n JCU_SELECT\n')
    patched = once(patched, ' call GetModuleHandleW\n', 'jcu_check_module:\n call GetModuleHandleW\n')
    patched = once(patched, ' inc jsl_busy\n', ' inc jsl_busy\n JCU_DISPATCH\n')
    shared = once(shared, gate, macros + '\n' + patched)
    shared = shared[:-4] + '.data\n' + code + 'END\n'
    start, end = ' lea rcx,jir_report_name\n', ' lea rcx,jrl_report_name\n'
    require(entry.count(start) == entry.count(end) == 1 and entry.index(start) < entry.index(end),
            'Expected a WMI release report')
    block = entry[entry.index(start):entry.index(end)]
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1
            and block.count(' mov r8d,64\n') == block.count(' cmp DWORD PTR [boom_vm_entry_written],64\n') == 1,
            'Wrong report writer')
    write = once(block, 'jir_report_name', 'jcu_report_name')
    write = once(write, ' lea rdx,' + R.REPORT + '\n', ' lea rdx,' + REPORT + '\n')
    units = ','.join(str(ord(c)) for c in REPORT_FILE)
    entry = (f'EXTERN {REPORT}:BYTE\n' + once(entry[:-4], end, write + end)
             + f'.const\njcu_report_name WORD {units},0\nEND\n')
    return shared, entry



def decode(data):
    require(len(data) == 64, 'Wrong COM uninitialization report size')
    words = struct.unpack('<16I', data)
    require(words[:4] == (0x55434e4a, 1, 64, 1), 'Unexpected CoUninitialize ABI')
    fields = ('requests completed invalid unsupported resolved noargs calls thread '
              'wrong_thread inactive busy live')
    r = dict(zip(fields.split(), words[4:], strict=True))
    require(r['requests'] == r['completed'] + r['invalid'] + r['unsupported']
            and r['calls'] == r['completed'] <= r['noargs'] <= r['resolved'] <= r['requests']
            and r['unsupported'] == r['wrong_thread'] + r['inactive'] + r['busy'] + r['live']
            and r['calls'] + r['inactive'] + r['live'] <= r['noargs']
            and r['noargs'] - r['calls'] <= r['unsupported']
            and bool(r['calls']) == bool(r['thread']), 'Inconsistent CoUninitialize report')
    return r
