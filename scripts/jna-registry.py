"""Bind the original JNA Windows CPU registry reader to its assembly owner."""
import importlib.util
from pathlib import Path
import re
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


U = _load('jna-com-uninitialize')
LIBRARY = _load('jna-system-library-source')
once, require = U.once, U.require
KERNEL = U.KERNEL.with_name('jna_registry.asm.inc')
SERVICE = 'boom_jna_registry'
REPORT, DRAIN = SERVICE + '_report', SERVICE + '_drain'
REPORT_FILE = 'boom-jna-registry.bin'
PATH = r'HARDWARE\DESCRIPTION\System\CentralProcessor'
NATIVE = 'com/sun/jna/Native'
ADVAPI = 'com/sun/jna/platform/win32/Advapi32'
KEY = 'Lcom/sun/jna/platform/win32/WinReg$HKEY;'
REF = 'Lcom/sun/jna/ptr/IntByReference;'
FILETIME = 'Lcom/sun/jna/platform/win32/WinBase$FILETIME;'
METHODS = (
    (225493, 'RegOpenKeyEx', 'W', 'Ljava/lang/String;II' + KEY[:-1] + 'ByReference;', 5),
    (225501, 'RegCloseKey', '', '', 1),
    (225511, 'RegQueryInfoKey', 'W', '[C' + REF * 9 + FILETIME, 12),
    (225508, 'RegEnumKeyEx', 'W', 'I[C' + REF * 2 + '[C' + REF + FILETIME, 8),
)
LAYOUTS = {
    'Pointer': dict(id=26965, offsets=dict(peer=0)),
    'NativeString$StringMemory': dict(id=26963, offsets=dict(peer=16, size=24)),
    'Memory': dict(id=26938, offsets=dict(peer=8, size=16)),
}
WINDOWS_TYPES = {
    'RegOpenKeyExW': ('HKEY', 'LPCWSTR', 'DWORD', 'REGSAM', 'PHKEY'),
    'RegCloseKey': ('HKEY',),
    'RegQueryInfoKeyW': ('HKEY', 'LPWSTR') + ('LPDWORD',) * 9 + ('PFILETIME',),
    'RegEnumKeyExW': ('HKEY', 'DWORD', 'LPWSTR', 'LPDWORD', 'LPDWORD', 'LPWSTR', 'LPDWORD', 'PFILETIME'),
}
ORIGINAL_CALL = dict(module='Advapi32', export='RegOpenKeyExW', flags=63, argument_count=5,
                     types=[dict(type_id=i, array_tag=None) for i in (26965, 26963, 4556, 4556, 26938)])


def qualify(request, source, layout, header, samples):
    """Match the observed conversion, original descriptors, layouts and SDK declarations."""
    require(request['verified'] and source['verified'] and layout['verified']
            and request['actual_build'] == source['actual_parent']
            and request['actual_PE'] == source['actual_PE']
            and request['namespace'] == source['namespace']
            and request['call'] == ORIGINAL_CALL and not request['call_implemented']
            and request['additional_diagnostics'] >= 2 and request['main_observations'] == len(samples)
            and request['distinct_processes'] == len(samples) + request['additional_diagnostics']
            and len(samples) >= 3, 'Expected independent original RegOpenKeyExW observations')
    for sample in samples:
        require(sample['verified'] and sample['actual_build'] == request['actual_build']
                and sample['actual_PE'] == request['actual_PE'] and sample['main_called']
                and sample['latest_proxy_committed'] and sample['latest_proxy_initialized']
                and sample['original_Context'] == dict(kind=20, PC=167, UID=223573, depth=0)
                and sample['version']['unsupported'] == 1 and sample['version']['invalid'] == 0
                and sample['library']['last_module'] == 'advapi32', 'Inconsistent JNA startup boundary')
    classes = source['classes']
    require(source['processor_paths'] == [PATH] and classes[ADVAPI] == 27287
            and classes[NATIVE] == 26943 and classes['java/lang/Integer'] == 4556
            and classes['com/sun/jna/Function'] == 26923, 'Wrong Windows CPU reader')
    for name, binding in LAYOUTS.items():
        require(layout['layouts'][name] == binding and classes['com/sun/jna/' + name] == binding['id'],
                'Unexpected native pointer layout')
    methods = {m['UID']: m for m in source['methods']}
    require(len(methods) == len(source['methods']) and methods[223806]['holder'] == NATIVE
            and methods[223806]['name'] == 'invokeInt'
            and methods[223806]['descriptor'] == '(Lcom/sun/jna/Function;JI[Ljava/lang/Object;)I'
            and methods[223806]['source'] == '527878811901063e116e0e9ac5ae41c4fccd73405931a821ec913f9c2cb4f922'
            and methods[522809]['selected'] and methods[522809]['name'] == 'queryProcessorId'
            and methods[225642]['selected'] and methods[225642]['name'] == 'registryGetKeys',
            'Original Native.invokeInt or CPU call chain differs')
    exports = []
    for uid, name, suffix, args, count in METHODS:
        method = methods[uid]
        require(method['holder'] == ADVAPI and method['name'] == name
                and method['descriptor'] == '(' + KEY + args + ')I'
                and method['source'] == '8c34c77a165ba8add6361454b99fca929a5137a751ab3bab91defe5ed2add26a',
                'Wrong Advapi32 interface method')
        symbol = name + suffix
        signatures = re.findall(rb'(?m)^' + symbol.encode() + rb'\(\s*\n([^;]+?)\);', header)
        require(len(signatures) == 1, 'Missing or duplicate Windows registry SDK declaration')
        # SAL annotations may contain commas. Extract the type and argument
        # from the end of each declaration line in the pinned SDK.
        lines = [line.split() for line in signatures[0].splitlines() if line.strip()]
        require(len(lines) == count and all(len(row) >= 2 for row in lines)
                and tuple(row[-2].decode('ascii') for row in lines) == WINDOWS_TYPES[symbol],
                'Windows registry SDK signature differs')
        exports.append(symbol)
    index = LIBRARY.MODULES.index(('Advapi32', 'advapi32')) + 1
    return dict(verified=True, actual_parent=request['actual_build'], actual_PE=request['actual_PE'],
                exports=exports, module_index=index, original_call=request['call'], samples=len(samples),
                declarations=[methods[i[0]] for i in METHODS], executed=False)


def project(shared, entry, proof):
    names = [name + suffix for _, name, suffix, _, _ in METHODS]
    require(proof['verified'] and not proof['executed'] and proof['original_call'] == ORIGINAL_CALL
            and proof['module_index'] == 3 and proof['exports'] == names
            and shared.endswith('\nEND\n') and entry.endswith('\nEND\n')
            and SERVICE not in shared and SERVICE not in entry, 'Unexpected registry binding')
    for line in ('JII_FUNCTION TEXTEQU <boom_layout26923>', 'JII_INTEGER TEXTEQU <boom_layout4556>',
                 'JII_ARGS TEXTEQU <boom_t58257>', 'JII_I32 EQU 0', 'JII_NAME EQU 8',
                 'JII_PEER EQU 32', 'JII_FLAGS EQU 40', 'JII_HANDLE EQU 56',
                 'JII_NATIVE_LIBRARY TEXTEQU <boom_layout26954>', 'JII_LIBRARY EQU 0',
                 'JII_LIBNAME EQU 8', 'jsl_slots QWORD 64 DUP(0)',
                 *(f"EXTERN boom_layout{v['id']}:BYTE" for v in LAYOUTS.values())):
        require(shared.count(line + '\n') == 1, 'Wrong integer-call or memory layout')
    kernel = KERNEL.read_text('utf8')
    require(f'jrg_path BYTE "{PATH.lower()}"' in kernel
            and re.findall(r'(?m)^jrg_\w+_name BYTE "(\w+)",0$', kernel) == names
            and all(kernel.count(' call ' + name + '\n') == 1 for name in names), 'Wrong registry imports')
    macros, body = kernel.split('\n.const\n')
    before = 'JII_OS_SIZE EQU 284\n'
    shared = once(shared, before, 'JRG_ADVAPI_INDEX EQU 3\n' + macros + '\n' + before)
    gate = ' call jsl_match\n JVC_SELECT\n JCO_SELECT\n cmp eax,JII_KERNEL_INDEX\n'
    shared = once(shared, gate, gate.replace(' cmp eax', ' JRG_SELECT\n cmp eax'))
    # Drain while entry is closed to new readers. Preserve the first OS
    # failure even when subsequent library and buffer cleanup succeeds.
    start = ' mov jsl_stopping,2\n lea rcx,jsl_lock\n call ReleaseSRWLockExclusive\n'
    loop = ' lea rsi,jsl_slots\n mov edi,64\n xor ebx,ebx\njsl_drain_loop:\n'
    shared = once(shared, start + loop, start + ' call ' + DRAIN + '\n'
                  + loop.replace(' xor ebx,ebx', ' mov ebx,eax'))
    shared = once(shared, 'jsl_have_error:\n mov ebx,eax\n',
                  'jsl_have_error:\n test ebx,ebx\n cmovz ebx,eax\n')
    shared = shared[:-4] + '.const\n' + body + 'END\n'
    start, end = ' lea rcx,jcu_report_name\n', ' lea rcx,jrl_report_name\n'
    require(entry.count(start) == entry.count(end) == 1 and entry.index(start) < entry.index(end),
            'Missing native report writer')
    block = entry[entry.index(start):entry.index(end)]
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1,
            'Unexpected native report writer')
    block = once(block, 'jcu_report_name', 'jrg_report_name')
    block = once(block, ' lea rdx,' + U.REPORT + '\n', ' lea rdx,' + REPORT + '\n')
    block = once(block, ' mov r8d,64\n', ' mov r8d,128\n')
    written = ' cmp DWORD PTR [boom_vm_entry_written],'
    block = once(block, written + '64\n', written + '128\n')
    units = ','.join(str(ord(c)) for c in REPORT_FILE)
    entry = (f'EXTERN {REPORT}:BYTE\n' + once(entry[:-4], end, block + end)
             + f'.const\njrg_report_name WORD {units},0\nEND\n')
    return shared, entry


FIELDS = ('requests completed invalid unsupported resolved acquired retired borrowed returned '
          'open_calls opened open_errors close_calls closed close_errors drained live peak '
          'drain_errors last_status bad_spans rejected_keys queries enums enum_success '
          'cleanup_errors last_op stage').split()


def decode(data):
    require(len(data) == 128, 'Registry report size differs')
    words = struct.unpack('<32I', data)
    require(words[:4] == (0x4745524a, 1, 128, 64), 'Registry ABI differs')
    r = dict(zip(FIELDS, words[4:], strict=True))
    require(r['requests'] == r['completed'] + r['invalid'] + r['unsupported']
            and r['completed'] <= r['resolved'] <= r['acquired'] == r['retired'] <= r['requests']
            and r['borrowed'] == r['returned'] + r['cleanup_errors'] <= 2 * r['resolved']
            and r['last_op'] <= 4 and bool(r['resolved']) == bool(r['last_op'])
            and r['stage'] <= 12, 'Registry request or lease totals differ')
    require(r['opened'] + r['open_errors'] == r['open_calls']
            and r['closed'] + r['close_errors'] == r['close_calls']
            and r['opened'] == r['closed'] + r['live']
            and r['live'] <= r['peak'] <= min(64, r['opened'])
            and bool(r['opened']) == bool(r['peak'])
            and r['drained'] <= r['closed'] and r['drain_errors'] <= r['close_errors']
            and r['enum_success'] <= r['enums'], 'Registry key totals differ')
    calls = (r['open_calls'] + r['close_calls'] - r['drained'] - r['drain_errors']
             + r['queries'] + r['enums'])
    require(r['completed'] <= calls <= r['resolved']
            and r['rejected_keys'] + r['bad_spans'] <= r['unsupported']
            and 2 * (r['open_calls'] + r['queries']) + r['enums'] <= r['borrowed'],
            'Registry dispatch totals differ')
    return r
