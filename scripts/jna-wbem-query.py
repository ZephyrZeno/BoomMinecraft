"""Verify the original OSHI request, JNA query overloads and local WMI ABI."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import re
import struct


spec = importlib.util.spec_from_file_location('query_read', Path(__file__).with_name('jna-services-read.py'))
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
require = R.require
KERNEL = R.KERNEL.with_name('jna_wbem_query.asm.inc')
SERVICE = 'boom_jna_wbem_query'
REPORT = SERVICE + '_report'
REPORT_FILE = 'boom-jna-wbem-query.bin'
DRAIN = 'boom_jna_enumerators_drain'
DRIVER = 'oshi/driver/windows/wmi/Win32Processor'
QUERY = R.R.L.WIN + 'COM/WbemcliUtil$WmiQuery'
ENUMERATOR = R.R.L.WIN + 'COM/Wbemcli$IEnumWbemClassObject'
LANGUAGE = 'WQL'
STATEMENT = 'SELECT PROCESSORID FROM Win32_Processor'


def sdk(header):
    slot = R.sdk_slot(header)
    clean = re.sub(rb'/\*.*?\*/|//[^\r\n]*', b'', header, flags=re.S)
    body = re.search(rb'typedef\s+struct\s+IWbemServicesVtbl\s*\{(.*?)\}\s*IWbemServicesVtbl\s*;', clean, re.S)
    method = re.search(rb'\*\s*ExecQuery\s*\)\s*\((.*?)\)\s*;', body[1], re.S)
    signature = (b'__RPC__in IWbemServices *This, __RPC__in const BSTR strQueryLanguage, '
                 b'__RPC__in const BSTR strQuery, long lFlags, __RPC__in_opt IWbemContext *pCtx, '
                 b'__RPC__deref_out_opt IEnumWbemClassObject **ppEnum')
    require(method and re.sub(rb'\s+', b'', method[1]) == re.sub(rb'\s+', b'', signature),
            'Unexpected ExecQuery ABI')
    return slot


def policy(driver, prop, query):
    """Derive the only supported statement from original class constants."""
    def literal(method, pc):
        sym = method[pc]
        require(set(sym) == {'StringUtf16'} and all(0 < x < 128 for x in sym['StringUtf16']),
                'Expected an ASCII WMI literal')
        return ''.join(map(chr, sym['StringUtf16']))

    require(driver[0] == dict(Class=QUERY) and driver[6] == prop[0] ==
            dict(Class=DRIVER + '$ProcessorIdProperty') and driver[22]['Method']['name'] == 'queryWMI',
            'Different OSHI source')
    statement = literal(query, 15) + literal(prop, 4) + literal(query, 66) + literal(driver, 4)
    language = literal(query, 80)
    require(language == LANGUAGE and statement == STATEMENT, 'Different query or language')
    return language, statement


def qualify(inputs, links, inventory, reader, selection, header, samples):
    require(inputs['verified'] and links['verified'] and inventory['verified'] and reader['verified']
            and not inputs['executed'] and not links['execution_inferred'] and not inventory['executed']
            and inputs['actual_build'] == links['actual_build'] and inputs['actual_PE'] == links['actual_PE']
            and sha256(header).hexdigest() == inventory['SDK']['digest']['sha256'], 'Unverified query inputs')

    def method(owner, name, descriptor=None):
        source = inputs['classes'][owner]
        rows = [m for m in source['rows'] if m['name'] == name and m['selected']
                and (descriptor is None or descriptor == m['descriptor'])]
        require(len(rows) == 1, 'Expected one selected ' + name)
        row, cls = rows[0], source['cls']
        selected = selection['selected_methods'][str(row['uid'])]
        require(owner == cls['name'] and cls['origin']['loader'] == 'vanilla-application'
                and selected['name'] == name and selected['descriptor'] == row['descriptor']
                and selected['class_id'] == cls['id'] and selected['source_sha256'] == cls['origin']['sha256'],
                'Wrong original method')
        if owner in (R.SERVICES, QUERY):
            prior = inventory['methods'][str(row['uid'])]
            require(prior['method'] == selected and prior['ops'] == row['ops'], 'Changed query bytecode')
        return row, {e['pc']: e['symbol'] for e in row['symbols']}

    driver, first = method(DRIVER, 'queryProcessorId')
    prop, property_symbols = method(DRIVER + '$ProcessorIdProperty', '<clinit>')
    select, builder = method(QUERY, 'selectProperties')
    language, statement = policy(first, property_symbols, builder)
    overload = builder[96]['Method']
    require(overload['owner'] == R.SERVICES and overload['name'] == 'ExecQuery'
            and [op['opcode'] for op in select['ops'][-4:]] == [16, 1, 182, 176]
            and select['ops'][-4]['operand'] == dict(Immediate=48), 'Different query flags or context')
    string_call, conv = method(R.SERVICES, 'ExecQuery', overload['descriptor'])
    require([conv[p]['Method']['name'] for p in (4, 15, 41, 48, 57, 60)] ==
            ['SysAllocString', 'SysAllocString', 'ExecQuery', 'checkRC', 'getValue', '<init>']
            and conv[41]['Method']['descriptor'] == R.EXECUTE and conv[51] == dict(Class=ENUMERATOR)
            and conv[60]['Method']['owner'] == ENUMERATOR
            and [op['operand']['Local'] for op in string_call['ops'] if 31 <= op['pc'] < 41] == [0, 5, 6, 3, 4, 7],
            'Changed BSTR or enumerator conversion')
    direct, args = method(R.SERVICES, 'ExecQuery', R.EXECUTE)
    contract = R.check_query(inventory['methods'][str(direct['uid'])], sdk(header))
    require(args[5] == dict(Class='java/lang/Object') and args[40] == args[45] ==
            dict(Class=R.R.L.WIN + 'WinNT$HRESULT') and all(reader['contract'][k] == v for k, v in contract.items())
            and all(any(edge['caller'] == row['uid'] and edge['PC'] == pc for edge in links['edges'])
                    for row, pc in [(select, 96), (string_call, 41), (direct, 42)]), 'Changed linked query path')

    pids = set()
    for stop, obs, run in samples:
        require(stop['verified'] and obs['verified'] and run['verified'] and obs['main_called']
                and inputs['actual_build'] == stop['actual_build'] == obs['actual_build'] == run['actual_build']
                and inputs['actual_PE'] == stop['actual_PE'] == obs['actual_PE'] == run['actual_PE']
                and stop['original_Context'] == obs['original_Context'] and stop['caller']['operation']['opcode'] == 18
                and run['owned_PID'] > 0 and run['owned_PID'] not in pids and run['natural_termination']
                and not run['timed_out'] and run['process_exit'] == obs['process_exit'] == 70
                and not stop['diagnostic'] and not stop['target'] and not obs['proxy_blanket']['hresult']
                and obs['services_read']['queries'] == obs['connection']['unsupported'] ==
                obs['proxy_blanket']['completed'] == obs['connection']['created'] == 1,
                'Unexpected prior WMI dispatch')
        pids.add(run['owned_PID'])
    require(len(pids) >= 2, 'Independent original calls required')
    return dict(verified=True, actual_parent=inputs['actual_build'], actual_PE=inputs['actual_PE'],
                contract=contract, language=language, statement=statement, flags=48,
                original=[r['uid'] for r in (driver, prop, select, string_call, direct)],
                samples=len(pids), executed=False, full_game_ready=False)


def project(shared, entry, proof):
    require(proof['verified'] and proof['samples'] >= 2 and proof['contract']['slot'] == R.SLOT
            and proof['contract']['count'] == 6 and proof['language'] == LANGUAGE
            and proof['statement'] == STATEMENT and proof['flags'] == 48, 'Missing query contract')
    dispatch = ' cmp DWORD PTR [rsi-20],9\n jne jwc_other\n'
    drain = ' call boom_jna_services_drain\n call jwl_release_all\n'
    checks = [dispatch, drain, R.KERNEL.read_text('utf8'), 'JWC_PEER EQU 0\n', 'JII_I32 EQU 0\n',
              'JWC_POINTER TEXTEQU <boom_layout26965>\n', 'JII_INTEGER TEXTEQU <boom_layout4556>\n',
              'JWL_MEMORY TEXTEQU <boom_layout26938>\n', 'JII_ADDRESS EQU 8\n', 'JII_BYTES EQU 16\n',
              'JII_ARGS TEXTEQU <boom_t58257>\n', ' call jwc_connect\n']
    require(all(shared.count(c) == 1 for c in checks) and shared.endswith('\nEND\n')
            and SERVICE not in shared and DRAIN not in shared, 'Changed WMI owner or Java layout')
    kernel = KERNEL.read_text('utf8')
    for name, text in [('language', LANGUAGE), ('query', STATEMENT)]:
        units = ','.join(repr(c) for c in text)
        require(f'jqx_{name} WORD {units},0\n' in kernel, 'Assembly literal differs')
    select = f""" cmp DWORD PTR [rsi-20],6
 jne jqx_connect
 lock dec jwc_requests
 mov rcx,rbx
 mov rdx,rsi
 mov r8,rdi
 call {SERVICE}
 jmp jwc_return
jqx_connect:
"""
    shared = (shared[:-4].replace(dispatch, select + dispatch).replace(drain, f' call {DRAIN}\n' + drain)
              + kernel + 'END\n')
    begin, end = ' lea rcx,jqr_report_name\n', ' lea rcx,jrl_report_name\n'
    require(entry.count(begin) == entry.count(end) == 1 and REPORT not in entry
            and entry.endswith('\nEND\n'), 'Unexpected exit reporting')
    block = entry[entry.index(begin):entry.index(end)]
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1
            and block.count(',64\n') == 2 and block.count(' lea rdx,' + R.REPORT + '\n') == 1, 'Wrong reader ABI')
    write = block.replace('jqr_report_name', 'jqx_report_name').replace(R.REPORT, REPORT).replace(',64\n', ',112\n')
    units = ','.join(str(ord(c)) for c in REPORT_FILE)
    entry = (f'EXTERN {REPORT}:BYTE\n' + entry[:-4].replace(end, write + end)
             + f'.const\njqx_report_name WORD {units},0\nEND\n')
    return shared, entry


def decode(data, apartment, connection, *, explicit=None):
    require(len(data) == 112, 'Expected a WMI query report')
    words = struct.unpack('<28I', data)
    require(words[:4] == (0x58514e4a, 1, 112, R.SLOT), 'Wrong ExecQuery ABI')
    fields = ('magic abi size slot requests completed invalid unsupported calls created failed released live '
              'peak thread drain_thread hresult published borrowed returned span_errors cleanup_errors acquired '
              'retired targets policies flags stage')
    r = dict(zip(fields.split(), words, strict=True))
    require(r['requests'] == r['completed'] + r['invalid'] + r['unsupported']
            and r['created'] <= r['completed'] <= r['calls'] == r['created'] + r['failed']
            and r['created'] == r['published'] == r['released'] and r['peak'] <= r['created']
            and bool(r['peak']) == bool(r['created']) and not (r['live'] or r['cleanup_errors'])
            and r['calls'] <= r['borrowed'] == r['returned'] <= r['policies'] <= r['acquired'] ==
            r['retired'] <= r['targets'] <= r['requests'] and r['span_errors'] <= r['unsupported']
            and r['stage'] <= 12 and (not r['stage'] or r['invalid'] or r['unsupported']),
            'Unbalanced query ownership')
    if r['acquired']:
        require(apartment['initialized'] and apartment['closed'] and connection['created'] and r['thread']
                and r['thread'] == apartment['owner'] == apartment['drain_thread'] == connection['thread'],
                'Wrong service thread')
    else:
        require(not r['thread'], 'Unexpected query thread')
    released = explicit['enumerators'] if explicit else 0
    require(0 <= released <= r['released'] and (not released or explicit['thread'] == r['thread'] != 0),
            'Wrong explicit release count or thread')
    if released:
        r['explicit_releases'] = released
    require(r['drain_thread'] == (r['thread'] if r['released'] > released else 0), 'Wrong enumerator release thread')
    if r['calls']:
        require(r['flags'] == 48 and (r['failed'] if r['hresult'] & 0x80000000
                else r['created'] or r['calls'] > r['completed']), 'Inconsistent ExecQuery result')
    else:
        require(not (r['flags'] or r['hresult']), 'Result without a query')
    return r
