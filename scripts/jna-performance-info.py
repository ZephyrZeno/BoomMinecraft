"""Bind the captured JNA integer call to Win64 Psapi.GetPerformanceInfo."""
import importlib.util
from hashlib import sha256
from pathlib import Path
import re
import struct


spec = importlib.util.spec_from_file_location('perf_writer', Path(__file__).with_name('jna-scalar-store.py'))
WRITER = importlib.util.module_from_spec(spec)
spec.loader.exec_module(WRITER)
require = WRITER.require
KERNEL = WRITER.J.PROVIDERS / 'jna_performance_info.asm.inc'
SERVICE = 'boom_jna_performance_info'
REPORT = SERVICE + '_report'
REPORT_FILE = 'boom-jna-performance-info.bin'
SIGNATURE = '(Lcom/sun/jna/platform/win32/Psapi$PERFORMANCE_INFORMATION;I)Z'
CALL = dict(module='psapi', export='GetPerformanceInfo', flags=63, argument_count=2,
            types=[dict(type_id=i, array_tag=None) for i in (26974, 4556)])
COUNTERS = ('requests completed invalid unsupported resolved acquired retired borrowed released calls '
            'span_errors release_errors successes failures tls_errors confirmed').split()


def layout(header):
    """Validate the Windows SDK declaration and derive the x64 structure offsets."""
    code = re.sub(r'//[^\n]*|/\*.*?\*/', '', header.decode('latin1'), flags=re.S)
    declaration = 'BOOLWINAPIGetPerformanceInfo(PPERFORMANCE_INFORMATIONpPerformanceInformation,DWORDcb);'
    require(re.sub(r'\s+', '', code).count(declaration) == 1, 'Unexpected Win64 function signature')
    structs = re.findall(r'typedef\s+struct\s+_PERFORMANCE_INFORMATION\s*\{([^{}]+)\}'
                         r'\s*PERFORMANCE_INFORMATION\s*,\s*\*PPERFORMANCE_INFORMATION\b', code)
    require(len(structs) == 1, 'Expected one Psapi layout')
    expected = [('DWORD', 'cb')]
    expected.extend(('SIZE_T', name) for name in (
        'CommitTotal CommitLimit CommitPeak PhysicalTotal PhysicalAvailable SystemCache '
        'KernelTotal KernelPaged KernelNonpaged PageSize').split())
    expected.extend(('DWORD', name) for name in ('HandleCount', 'ProcessCount', 'ThreadCount'))
    parts = structs[0].split(';')
    require(not parts[-1].strip() and [tuple(x.split()) for x in parts[:-1]] == expected,
            'Unexpected Psapi field order, width or count')
    offsets, end = {}, 0
    for kind, name in expected:
        size = 8 if kind == 'SIZE_T' else 4
        offsets[name] = (end + size - 1) & -size
        end = offsets[name] + size
    size = (end + 7) & -8
    require(size == 104 and offsets['PageSize'] == 80, 'Wrong Win64 packing')
    return dict(size=size, offsets=offsets, header_sha256=sha256(header).hexdigest())


def qualify(header, link, observations):
    """Require a linked proxy method and separate observations of the marshalled call."""
    require(link['verified'] and link['request'] == CALL and not link['OS_call_completed']
            and link['route']['verified'] and len(link['route']['entries']) == 1,
            'Missing unsupported Psapi request')
    entry = link['route']['entries'][0]
    require(entry['name'] == CALL['export'] and entry['descriptor'] == SIGNATURE,
            'Unexpected generated proxy signature')
    require(len(observations) >= 2 and link['observed_calls']
            and len(observations) == len(link['observed_calls'])
            and len({o['execution']['path'] for o in observations}) == len(observations),
            'Independent captures required')
    for sample in observations:
        require(sample['verified'] and sample['actual_build'] == link['actual_build']
                and sample['actual_PE'] == link['actual_PE'] and sample['namespace'] == link['namespace']
                and sample['only_observed_request_metadata'] and not sample['code_or_Context_or_Java_fields_written']
                and sample['exit_code'] == 70 and sample['call'] == CALL,
                'Different build or argument vector')
    return dict(verified=True, request=CALL, layout=layout(header), actual_parent=link['actual_build'],
                actual_PE=link['actual_PE'], namespace=link['namespace'], method=entry['uid'],
                captures=len(observations), API_executed=False)


def project(shared, entry, fact):
    """Extend the fixed module selector, leaving unrelated integer calls intact."""
    require(fact['verified'] and fact['request'] == CALL and fact['layout']['size'] == 104
            and fact['layout']['offsets']['PageSize'] == 80 and fact['captures'] >= 2
            and not fact['API_executed'], 'Unqualified performance query')
    require(shared.endswith('\nEND\n') and SERVICE not in shared and 'GetPerformanceInfo' not in shared,
            'Expected the unextended shared library')
    for text in ('JII_FUNCTION TEXTEQU <boom_layout26923>', 'JII_NATIVE_LIBRARY TEXTEQU <boom_layout26954>',
                 'JII_STRUCTURE TEXTEQU <boom_layout26974>', 'JII_INTEGER TEXTEQU <boom_layout4556>',
                 'JII_ARGS TEXTEQU <boom_t58257>', 'JII_LIBNAME EQU 8', 'JII_HANDLE EQU 56',
                 'JII_LIBRARY EQU 0', 'JII_NAME EQU 8', 'JII_PEER EQU 32', 'JII_FLAGS EQU 40',
                 'JII_ADDRESS EQU 8', 'JII_BYTES EQU 16', 'JII_I32 EQU 0', 'jpq_index DWORD -1',
                 'jsl_slots QWORD 64 DUP(0)', 'EXTERN boom_native_memory_service:PROC',
                 ' cmp eax,63\n jne jii_unknown'):
        require(shared.count(text + '\n') == 1, 'Unexpected JNA binding ' + text)
    table = shared.split('jsl_names LABEL BYTE\n')
    name = ','.join(map(str, map(ord, 'psapi.dll'))) + ',0' * 11
    require(len(table) == 2 and table[1].splitlines()[26:28] == [' DWORD 5,9', ' WORD ' + name],
            'Unexpected Psapi module index')
    place = 'PUBLIC boom_jna_invoke_int_service\n'
    branch = ' call jsl_match\n JVC_SELECT\n JCO_SELECT\n JRG_SELECT\n cmp eax,JII_KERNEL_INDEX\n'
    require(shared.count(place) == shared.count(branch) == 1, 'Unknown integer selector')
    source = KERNEL.read_text('utf8')
    require(source.count(' call GetPerformanceInfo\n') == 1 and 'JPI_SIZE EQU 104\n' in source
            and 'JPI_INDEX EQU 14\n' in source and 'jpi_name BYTE "GetPerformanceInfo",0\n' in source,
            'Unexpected Psapi provider')
    shared = shared.replace(place, source + '\n' + place)
    shared = shared.replace(branch, branch.replace(' cmp eax', ' JPI_SELECT\n cmp eax'))
    entry = WRITER.append_writer(entry, 'jna_system_info_report_name', 'boom_jna_system_info_report',
                                 'jna_performance_info_report_name', REPORT, REPORT_FILE, 80)
    return shared, entry


def decode(data):
    require(len(data) == 80, 'Unexpected Psapi report size')
    words = struct.unpack('<20I', data)
    require(words[:4] == (0x49504a42, 1, 80, 104), 'Unexpected Psapi report header')
    row = dict(zip(COUNTERS, words[4:], strict=True))
    require(row['requests'] == row['completed'] + row['invalid'] + row['unsupported']
            and row['requests'] >= row['acquired'] == row['retired'] >= row['resolved']
            and row['resolved'] >= row['borrowed'] == row['released'] >= row['calls']
            and row['confirmed'] <= row['successes']
            and row['calls'] == row['successes'] + row['failures'] == row['completed']
            and row['span_errors'] <= row['unsupported'] and row['span_errors'] + row['calls'] <= row['resolved']
            and not row['release_errors'] and not row['tls_errors'], 'Inconsistent Psapi call lifetime')
    return row
