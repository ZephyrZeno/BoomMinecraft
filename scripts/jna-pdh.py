"""Bind local PDH counters to checked Win64 JNA imports."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import re
import struct


spec = importlib.util.spec_from_file_location('pdh_writer', Path(__file__).with_name('jna-scalar-store.py'))
WRITER = importlib.util.module_from_spec(spec)
spec.loader.exec_module(WRITER)
require = WRITER.require
KERNEL = WRITER.J.PROVIDERS / 'jna_pdh.asm.inc'
SERVICE = 'boom_jna_pdh'
REPORT = SERVICE + '_report'
DRAIN = SERVICE + '_drain'
REPORT_FILE = 'boom-jna-pdh.bin'
SIZE = 144
COUNTERS = ('requests completed invalid unsupported resolved acquired retired borrowed returned '
            'open_calls opened close_calls closed drained query_live add_calls added remove_calls removed '
            'cascade counter_live collects timed_collects reads errors span_errors release_errors drain_errors '
            'rejected_handles last_stage last_status last_op').split()
CALL = dict(module='Pdh', export='PdhOpenQueryW', flags=63, argument_count=3,
            types=[None, dict(type_id=4568, array_tag=None), dict(type_id=26938, array_tag=None)])
PREFIX = 'Lcom/sun/jna/platform/win32/'
HANDLE = PREFIX + 'WinNT$HANDLE;'
DEST = PREFIX + 'WinNT$HANDLEByReference;'
USER = PREFIX + 'BaseTSD$DWORD_PTR;'
TEXT = 'Ljava/lang/String;'
FUNCTIONS = {
    'PdhOpenQueryW': ('LPCWSTR,DWORD_PTR,PDH_HQUERY*', TEXT + USER + DEST),
    'PdhCloseQuery': ('PDH_HQUERY', HANDLE),
    'PdhAddEnglishCounterW': ('PDH_HQUERY,LPCWSTR,DWORD_PTR,PDH_HCOUNTER*', HANDLE + TEXT + USER + DEST),
    'PdhAddCounterW': ('PDH_HQUERY,LPCWSTR,DWORD_PTR,PDH_HCOUNTER*', HANDLE + TEXT + USER + DEST),
    'PdhRemoveCounter': ('PDH_HCOUNTER', HANDLE),
    'PdhCollectQueryData': ('PDH_HQUERY', HANDLE),
    'PdhCollectQueryDataWithTime': ('PDH_HQUERY,LONGLONG*', HANDLE + PREFIX + 'WinDef$LONGLONGByReference;'),
    'PdhGetRawCounterValue': ('PDH_HCOUNTER,LPDWORD,PPDH_RAW_COUNTER',
                              HANDLE + PREFIX + 'WinDef$DWORDByReference;' + PREFIX + 'Pdh$PDH_RAW_COUNTER;'),
}


def sdk(header):
    """Check the declarations and the x64 ABI used by the fixed imports."""
    code = re.sub(r'//[^\n]*|/\*.*?\*/', '', header.decode('latin1'), flags=re.S)
    compact = re.sub(r'\s+', '', code)
    for part in ('typedefLONGPDH_STATUS;', '#definePDH_FUNCTIONPDH_STATUS__stdcall',
                 'typedefHANDLEPDH_HQUERY;', 'typedefHANDLEPDH_HCOUNTER;',
                 'typedefstruct_PDH_RAW_COUNTER{volatileDWORDCStatus;FILETIMETimeStamp;'
                 'LONGLONGFirstValue;LONGLONGSecondValue;DWORDMultiCount;}PDH_RAW_COUNTER,*PPDH_RAW_COUNTER;'):
        require(compact.count(part) == 1, 'Unexpected PDH type or packing')
    for name, (signature, _) in FUNCTIONS.items():
        calls = re.findall(r'\bPDH_FUNCTION\s+' + name + r'\s*\(([^()]*)\)\s*;', code)
        require(len(calls) == 1, 'Expected one Windows declaration of ' + name)
        types = []
        for arg in calls[0].split(','):
            match = re.fullmatch(r'\s*_(?:In|Out|Inout)(?:_opt)?_\s+(\w+)\s*(\*?)\s*\w+\s*', arg)
            require(match, 'Unexpected parameter declaration for ' + name)
            types.append(''.join(match.groups()))
        require(','.join(types) == signature, 'Unexpected signature for ' + name)
    return dict(header_sha256=sha256(header).hexdigest(), raw_bytes=40, handle_bytes=8)


def qualify(header, link, observations):
    require(link['verified'] and link['route']['verified'] and not link['OS_call_completed']
            and not link['route']['execution_inferred'], 'Expected linked proxy evidence')
    entries = link['route']['entries']
    declared = link['route']['declarations']
    bindings = {}
    for export, (_, args) in FUNCTIONS.items():
        name = export.removesuffix('W')
        matches = [e for e in entries if e['name'] == name and e['descriptor'] == '(' + args + ')I']
        require(len(matches) == 1, 'Expected one proxy method for ' + export)
        uid = matches[0]['uid']
        require(sum(d['target'] == uid and d['name'] == name and d['descriptor'] == '(' + args + ')I'
                    for d in declared.values()) == 1, 'Unconfirmed interface method')
        bindings[export] = uid
    require(len(set(bindings.values())) == len(FUNCTIONS), 'Aliased PDH methods')
    require(len(observations) >= 2 and len({r['execution']['path'] for r in observations}) == len(observations),
            'Independent requests required')
    for r in observations:
        require(r['verified'] and r['call'] == CALL and r['only_observed_request_metadata']
                and not r['code_or_Context_or_Java_fields_written']
                and all(r[k] == link[k] for k in ('actual_build', 'actual_PE', 'namespace')),
                'Unexpected PDH request or program')
    return dict(verified=True, request=CALL, layout=sdk(header), actual_parent=link['actual_build'],
                actual_PE=link['actual_PE'], namespace=link['namespace'], methods=bindings,
                method=bindings[CALL['export']], captures=len(observations), API_executed=False)


def project(shared, entry, fact):
    require(fact['verified'] and fact['request'] == CALL and fact['captures'] >= 2
            and not fact['API_executed'] and fact['layout']['raw_bytes'] == 40
            and fact['layout']['handle_bytes'] == 8 and fact['methods'].keys() == FUNCTIONS.keys()
            and fact['method'] == fact['methods'][CALL['export']], 'Unexpected PDH qualification')
    require(shared.endswith('\nEND\n') and SERVICE not in shared, 'Expected the original JNA library')
    for symbol in ('JII_LONG TEXTEQU <boom_layout4568>', 'JII_I64 EQU 0', 'JII_ARGS TEXTEQU <boom_t58257>',
                   'JII_STRUCTURE TEXTEQU <boom_layout26974>', 'JII_BYTES EQU 16', 'JII_ADDRESS EQU 8',
                   'JII_NAME EQU 8', 'JII_FUNCTION TEXTEQU <boom_layout26923>', 'JII_PEER EQU 32',
                   'JII_HANDLE EQU 56', 'JII_FLAGS EQU 40', 'JII_LIBNAME EQU 8', 'JII_LIBRARY EQU 0',
                   'JWC_POINTER TEXTEQU <boom_layout26965>', 'JPQ_MEMORY TEXTEQU <boom_layout26938>',
                   'JBP_STRING_MEMORY TEXTEQU <boom_layout26963>', 'JBP_ADDRESS EQU 16', 'JBP_SIZE EQU 24',
                   'jsl_slots QWORD 64 DUP(0)', 'EXTERN boom_native_memory_service:PROC',
                   ' cmp eax,63\n jne jii_unknown'):
        require(shared.count(symbol + '\n') == 1, 'Unexpected binding ' + symbol)
    table = shared.split('jsl_names LABEL BYTE\n')
    name = ','.join(map(str, map(ord, 'pdh.dll'))) + ',0' * 13
    require(len(table) == 2 and table[1].splitlines()[22:24] == [' DWORD 3,7', ' WORD ' + name],
            'Unexpected PDH module slot')
    selector = ' JRG_SELECT\n JPI_SELECT\n cmp eax,JII_KERNEL_INDEX\n'
    place = 'PUBLIC boom_jna_invoke_int_service\n'
    drain = ' call boom_jna_registry_drain\n lea rsi,jsl_slots\n mov edi,64\n mov ebx,eax\n'
    stop = ' mov jsl_stopping,2\n lea rcx,jsl_lock\n call ReleaseSRWLockExclusive\n'
    require(shared.count(stop + drain) == shared.count(place) == shared.count(selector) == 1,
            'Unexpected JNA reader or shutdown sequence')
    src = KERNEL.read_text('utf8')
    for i, export in enumerate(FUNCTIONS, 1):
        require(src.count(f'jpd_name{i} BYTE "{export}",0\n') == 1
                and src.count(f'EXTERN {export}:PROC\n') == src.count(f' call {export}\n') == 1,
                'Missing fixed import for ' + export)
    require('JPD_INDEX EQU 12\n' in src and 'JPD_RAW_SIZE EQU 40\n' in src, 'PDH ABI changed')
    shared = shared.replace(place, src + '\n' + place)
    shared = shared.replace(selector, selector.replace(' JPI_SELECT\n', ' JPI_SELECT\n JPD_SELECT\n'))
    shared = shared.replace(drain, ' call boom_jna_pdh_drain\n mov ebx,eax\n call boom_jna_registry_drain\n'
                            ' test ebx,ebx\n cmovz ebx,eax\n lea rsi,jsl_slots\n mov edi,64\n')
    entry = WRITER.append_writer(entry, 'jna_performance_info_report_name', 'boom_jna_performance_info_report',
                                 'jna_pdh_report_name', REPORT, REPORT_FILE, SIZE, old_size=80)
    return shared, entry


def decode(data):
    require(len(data) == SIZE, 'Unexpected PDH report size')
    words = struct.unpack('<36I', data)
    require(words[:4] == (0x48445042, 1, SIZE, 40), 'Unexpected PDH report header')
    r = dict(zip(COUNTERS, words[4:], strict=True))
    calls = sum(r[k] for k in ('open_calls', 'close_calls', 'add_calls', 'remove_calls',
                               'collects', 'timed_collects', 'reads'))
    require(r['requests'] == r['completed'] + r['invalid'] + r['unsupported']
            and r['requests'] >= r['acquired'] == r['retired'] >= r['resolved'] >= r['completed']
            and r['borrowed'] == r['returned'] and not r['release_errors'] and not r['drain_errors']
            and r['open_calls'] >= r['opened'] == r['closed'] + r['query_live']
            and r['close_calls'] >= r['closed'] >= r['drained']
            and r['add_calls'] >= r['added'] == r['removed'] + r['cascade'] + r['counter_live']
            and r['remove_calls'] >= r['removed'] and (not r['counter_live'] or r['query_live'])
            and calls == r['completed'] + r['drained'] and r['errors'] <= r['completed']
            and r['rejected_handles'] + r['span_errors'] <= r['unsupported']
            and r['last_op'] <= len(FUNCTIONS) and r['last_stage'] <= 7,
            'Inconsistent PDH handle, call or lease accounting')
    return r
