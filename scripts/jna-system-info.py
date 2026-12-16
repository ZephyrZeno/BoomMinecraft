"""Bind the JNA Kernel32.GetNativeSystemInfo route in the Win64 void-call service."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import re
import struct


spec = importlib.util.spec_from_file_location('system_info_store', Path(__file__).with_name('jna-scalar-store.py'))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
require = F.require
KERNEL = F.J.PROVIDERS / 'jna_system_info.asm.inc'
SERVICE = 'boom_jna_system_info'
REPORT = SERVICE + '_report'
REPORT_FILE = 'boom-jna-system-info.bin'
WIN = 'com/sun/jna/platform/win32/'
INFO = WIN + 'WinBase$SYSTEM_INFO'
PROCESSOR = 'oshi/hardware/platform/windows/WindowsCentralProcessor'
FUNCTION = 'com/sun/jna/Function'
NATIVE = 'com/sun/jna/Native'
ARGUMENT = 'com/sun/jna/Structure$AutoAllocated'
SIGNATURE = '(L' + INFO + ';)V'
VOID = '(Lcom/sun/jna/Function;JI[Ljava/lang/Object;)V'
INVOKE = '([Ljava/lang/Object;Ljava/lang/Class;ZI)Ljava/lang/Object;'
CALL = dict(module='kernel32', export='GetNativeSystemInfo', flags=63, argument_count=1,
            types=[dict(type_id=26974, array_tag=None)])
FIELDS = ('requests completed invalid unsupported resolved acquired retired borrowed released '
          'calls span_errors release_errors').split()
# Fields of the flattened Win64 structure. The leading union also has a DWORD alias.
LAYOUT = (
    ('WORD', 'wProcessorArchitecture'), ('WORD', 'wReserved'), ('DWORD', 'dwPageSize'),
    ('LPVOID', 'lpMinimumApplicationAddress'), ('LPVOID', 'lpMaximumApplicationAddress'),
    ('DWORD_PTR', 'dwActiveProcessorMask'), ('DWORD', 'dwNumberOfProcessors'),
    ('DWORD', 'dwProcessorType'), ('DWORD', 'dwAllocationGranularity'),
    ('WORD', 'wProcessorLevel'), ('WORD', 'wProcessorRevision'))
WIDTHS = {'WORD': 2, 'DWORD': 4, 'LPVOID': 8, 'DWORD_PTR': 8}


def check_header(header):
    """Reject an incompatible declaration or packing assumption before emitting MASM."""
    clean = re.sub(r'//[^\n]*|/\*.*?\*/', '', header.decode('latin1'), flags=re.S)
    compact = re.sub(r'\s+', '', clean)
    require(compact.count('WINBASEAPIVOIDWINAPIGetNativeSystemInfo(_Out_LPSYSTEM_INFOlpSystemInfo);') == 1,
            'Unknown GetNativeSystemInfo declaration')
    members = [kind + field + ';' for kind, field in LAYOUT]
    definition = ('typedefstruct_SYSTEM_INFO{union{DWORDdwOemId;struct{' + ''.join(members[:2])
                  + '}DUMMYSTRUCTNAME;}DUMMYUNIONNAME;' + ''.join(members[2:]) + '}SYSTEM_INFO,*LPSYSTEM_INFO;')
    require(compact.count(definition) == 1, 'Unknown SYSTEM_INFO definition')
    size = 0
    for kind, _ in LAYOUT:
        width = WIDTHS[kind]
        require(size % width == 0, 'Unexpected field padding')
        size += width
    require(size == 48, 'Incompatible Win64 structure size')
    return size


def check_argument(row):
    obj = row['candidate']
    require(row['class_id'] == obj['class'] == 26974 and row['name'] == ARGUMENT
            and row['defining_loader'] == 'vanilla-application'
            and obj['payload_bytes'] == 24 and obj['reference_prefix'] == 1, 'Unexpected buffer type')
    actual = [(f['member']['owner'], f['member']['name'], f['member']['descriptor'],
               f['offset'], f['storage_bytes'], f['reference']) for f in obj['fields']]
    require(actual == [(26938, 'cleanable', 'Lcom/sun/jna/internal/Cleaner$Cleanable;', 0, 8, True),
                       (26965, 'peer', 'J', 8, 8, False), (26938, 'size', 'J', 16, 8, False)],
            'Unexpected Structure allocation layout')


def qualify(request, inventory, header, samples):
    require(request['verified'] and inventory['verified'] and request['actual_build'] == inventory['actual_parent']
            and request['actual_PE'] == inventory['actual_PE'] and request['selection'] == inventory['selection']
            and request['call'] == CALL and not request['API_executed']
            and request['additional_diagnostics'] >= 2, 'Missing observed system-info request')
    require(len(samples) >= 2 and len({s['execution']['path'] for s in samples}) == len(samples),
            'Distinct executions required')
    for sample in samples:
        counts = sample['invoke_void']
        require(sample['verified'] and sample['actual_build'] == request['actual_build']
                and sample['actual_PE'] == request['actual_PE'] and sample['main_called']
                and sample['original_Context'] == request['original_Context']
                and counts['unsupported'] == 1 and counts['requests'] == counts['completed'] + 1
                and not counts['invalid'] and not counts['active'], 'Unexpected void-call stop')
    require(request['original_Context'] == dict(kind=20, PC=271, UID=223571, depth=0),
            'Different Function.invoke stop')
    classes = inventory['classes']
    arg = inventory['layouts']['26974']
    check_argument(arg)
    require(classes['26974']['name'] == ARGUMENT and classes['26974']['origin']['sha256'] == arg['source_sha256']
            and classes['26974']['origin']['source_id'] == F.J.JAR
            and classes['27887']['name'] == INFO and classes['27570']['name'] == WIN + 'Kernel32'
            and classes['27887']['origin']['source_id'] == classes['27570']['origin']['source_id']
            and classes['27570']['origin']['source_id'].endswith('/jna-platform/5.14.0/jna-platform-5.14.0.jar'),
            'Different JNA classes or source archive')
    methods = {m['uid']: m for m in inventory['methods']}
    native = inventory['native']
    require(native['method'] == 223808 and native['class_id'] == 26943 and native['operation'] == 13
            and native['family'] == 'jna_invoke_void' and native['owner'] == NATIVE
            and native['descriptor'] == VOID and native['name'] == 'invokeVoid'
            and native['class_sha256'] == methods[223808]['source_sha256'], 'Different native adapter')
    for uid, owner, name, desc, access in ((227226, WIN + 'Kernel32', CALL['export'], SIGNATURE, 1025),
                                           (223808, NATIVE, 'invokeVoid', VOID, 264)):
        m = methods[uid]
        require((m['owner'], m['name'], m['descriptor'], m['access'], m['code']) ==
                (owner, name, desc, access, None), 'Unexpected JNA declaration')
    expected = [(522809, PROCESSOR, 171, 185, WIN + 'Kernel32', CALL['export'], SIGNATURE),
                (223571, FUNCTION, 271, 182, FUNCTION, 'invoke', INVOKE),
                (223573, FUNCTION, 44, 184, NATIVE, 'invokeVoid', VOID)]
    edges = []
    for uid, holder, pc, opcode, owner, name, descriptor in expected:
        member = dict(owner=owner, name=name, descriptor=descriptor, interface=opcode == 185)
        matches = [edge for edge in inventory['calls'] if edge['caller'] == uid and edge['pc'] == pc]
        require(len(matches) == 1 and matches[0]['member'] == member and matches[0]['holder'] == holder
                and matches[0]['opcode'] == opcode and methods[uid]['owner'] == holder
                and methods[uid]['selected'] and methods[uid]['code'], 'Missing original caller')
        edges.append(matches[0])
    return dict(verified=True, call=request['call'], module_index=1, argument=arg, calls=edges,
                actual_parent=request['actual_build'], actual_PE=request['actual_PE'], samples=len(samples),
                header_sha256=sha256(header).hexdigest(), size=check_header(header),
                native_entry=native, API_executed=False, full_game_ready=False)


def insert(text, before, after):
    require(text.count(before) == 1, 'Ambiguous or missing void-call binding')
    return text.replace(before, after, 1)


def project(shared, entry, proof):
    """Keep the existing Ole32 and OleAut32 selection and slot lifetime intact."""
    require(proof['verified'] and proof['call'] == CALL and proof['module_index'] == 1 and proof['size'] == 48
            and proof['samples'] >= 2 and not proof['API_executed'], 'Unqualified Win64 system-info request')
    check_argument(proof['argument'])
    require(shared.endswith('\nEND\n') and SERVICE not in shared and 'EXTERN GetNativeSystemInfo:PROC' not in shared,
            'Expected unextended JNA provider')
    for line in ('JII_KERNEL_INDEX EQU 1', 'JII_ADDRESS EQU 8', 'JII_BYTES EQU 16',
                 'JII_STRUCTURE TEXTEQU <boom_layout26974>', 'JIL_ARGS TEXTEQU <boom_t58257>',
                 'JIL_FUNCTION TEXTEQU <boom_layout26923>', 'JIL_NATIVE_LIBRARY TEXTEQU <boom_layout26954>',
                 'JIL_LIBRARY EQU 0', 'JIL_NAME EQU 8', 'JIL_PEER EQU 32', 'JIL_FLAGS EQU 40',
                 'JIL_LIBNAME EQU 8', 'JIL_HANDLE EQU 56', 'EXTERN boom_native_memory_service:PROC',
                 'EXTERN boom_main_native_memory_owner:BYTE', 'EXTERN boom_layout26974:BYTE',
                 'jsl_slots QWORD 64 DUP(0)', 'PUBLIC boom_m223808,boom_m223808_native'):
        require(shared.count(line + '\n') == 1, 'Different void invocation layout')
    kernel_name = ','.join(map(str, map(ord, 'kernel32.dll'))) + ',0' * 8
    require(shared.count('jsl_names LABEL BYTE\n DWORD 8,12\n WORD ' + kernel_name + '\n') == 1,
            'Unexpected Kernel32 module slot')
    code = KERNEL.read_text('utf8')
    require(code.count(' call GetNativeSystemInfo\n') == 1 and 'JSI_BYTES EQU 48\n' in code
            and 'jsi_name BYTE "GetNativeSystemInfo",0\n' in code, 'Different native kernel')
    shared = insert(shared, 'option casemap:none\n', 'option casemap:none\nEXTERN GetNativeSystemInfo:PROC\n')
    start = 'PUBLIC boom_jna_invoke_void_service\n'
    shared = insert(shared, start, code + '\n' + start)
    select = ' call jsl_match\n JCU_SELECT\n cmp eax,JBP_OLEAUT_INDEX\n'
    shared = insert(shared, select, select.replace(' cmp eax', ' JSI_SELECT\n cmp eax'))
    pin = ' inc QWORD PTR [r15]\n inc jsl_busy\n JCU_DISPATCH\n inc jbv_active\n'
    shared = insert(shared, pin, pin.replace(' JCU_DISPATCH', ' JSI_DISPATCH\n JCU_DISPATCH'))
    entry = F.append_writer(entry, 'jna_wide_read_report_name', 'boom_jna_wide_read_report',
                            'jna_system_info_report_name', REPORT, REPORT_FILE, 64)
    return shared, entry


def decode(data):
    require(len(data) == 64, 'Wrong system-info report size')
    words = struct.unpack('<16I', data)
    require(words[:4] == (0x49534a42, 1, 64, 48), 'Unexpected system-info ABI')
    r = dict(zip(FIELDS, words[4:], strict=True))
    require(r['requests'] == r['completed'] + r['invalid'] + r['unsupported']
            and r['requests'] == r['acquired'] == r['retired']
            and r['completed'] == r['calls'] <= r['borrowed'] == r['released'] <= r['resolved'] <= r['requests']
            and not r['release_errors'] and r['span_errors'] <= r['unsupported']
            and r['calls'] + r['span_errors'] <= r['resolved'], 'Invalid system-info accounting')
    return r
