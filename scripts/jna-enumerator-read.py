"""Match the original JNA Next call and bind reads of owned WMI enumerators."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import re
import struct


spec = importlib.util.spec_from_file_location('wbem_query', Path(__file__).with_name('jna-wbem-query.py'))
Q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(Q)
require = Q.require
KERNEL = Q.KERNEL.with_name('jna_enumerator_read.asm.inc')
SERVICE = 'boom_jna_enumerator_read'
REPORT = SERVICE + '_report'
REPORT_FILE = 'boom-jna-enumerator-read.bin'
SLOT = 4
RESULT = Q.R.R.L.WIN + 'WinNT$HRESULT'
NEXT = '(II[Lcom/sun/jna/Pointer;Lcom/sun/jna/ptr/IntByReference;)L' + RESULT + ';'


def sdk_slot(header):
    clean = re.sub(rb'/\*.*?\*/|//[^\r\n]*', b'', header, flags=re.S)
    bodies = re.findall(rb'typedef\s+struct\s+IEnumWbemClassObjectVtbl\s*\{(.*?)\}'
                        rb'\s*IEnumWbemClassObjectVtbl\s*;', clean, re.S)
    require(len(bodies) == 1, 'Expected one SDK enumerator table')
    body = bodies[0]
    methods = re.findall(rb'(\w+)\s*\(\s*STDMETHODCALLTYPE\s*\*\s*(\w+)\s*\)', body)
    require(len(methods) == body.count(b';') and methods[:5] == [
        (b'HRESULT', b'QueryInterface'), (b'ULONG', b'AddRef'), (b'ULONG', b'Release'),
        (b'HRESULT', b'Reset'), (b'HRESULT', b'Next')] and sum(m[1] == b'Next' for m in methods) == 1,
        'Unexpected enumerator slots')
    method = re.search(rb'\*\s*Next\s*\)\s*\((.*?)\)\s*;', body, re.S)
    signature = (b'__RPC__in IEnumWbemClassObject *This, long lTimeout, ULONG uCount, '
                 b'__RPC__out_ecount_part(uCount, *puReturned) IWbemClassObject **apObjects, '
                 b'__RPC__out ULONG *puReturned')
    require(method and re.sub(rb'\s+', b'', method[1]) == re.sub(rb'\s+', b'', signature),
            'Unexpected Next ABI')
    return SLOT


def check_next(method, slot):
    ops = method['ops']
    require(method['name'] == 'Next' and method['descriptor'] == NEXT and slot == SLOT
            and [x['opcode'] for x in ops] == [42, 3 + slot, 8, 189, 89, 3, 42, 182, 83, 89, 4, 27,
                184, 83, 89, 5, 28, 184, 83, 89, 6, 45, 83, 89, 7, 25, 83, 18, 182, 192, 176]
            and ops[25]['operand'] == dict(Local=4), 'Changed enumerator, slot or argument order')
    boxer = dict(Method=dict(owner='java/lang/Integer', name='valueOf',
                             descriptor='(I)Ljava/lang/Integer;', interface=False))
    pointer = dict(Method=dict(owner=Q.ENUMERATOR, name='getPointer',
                               descriptor='()Lcom/sun/jna/Pointer;', interface=False))
    invoke = dict(Method=dict(owner=Q.ENUMERATOR, name='_invokeNativeObject',
                              descriptor=Q.R.R.INVOKE, interface=False))
    expected = {3: dict(Class='java/lang/Object'), 9: pointer, 16: boxer, 23: boxer,
                36: dict(Class=RESULT), 38: invoke, 41: dict(Class=RESULT)}
    symbols = method['symbols']
    require(len(symbols) == len(expected) and {s['pc']: s['symbol'] for s in symbols} == expected
            and [(x['pc'], x['operand']) for x in ops if x['opcode'] in (189, 182, 184, 18, 192)] ==
            [(s['pc'], dict(Constant=s['cp'])) for s in symbols], 'Different Next targets')
    return dict(slot=slot, offset=slot * 8, count=5, caller=method['uid'], pc=38)


def qualify(index, links, selection, reader, query, header, samples):
    require(index['verified'] and links['verified'] and reader['verified'] and query['verified']
            and not index['executed'] and not links['execution_inferred'] and links['slot'] == SLOT
            and links['inventory'] == query['query_original']
            and sha256(header).hexdigest() == links['header']['digest']['sha256']
            and query['contract']['slot'] == Q.sdk(header) == reader['contract']['slot']
            and query['statement'] == Q.STATEMENT and query['language'] == Q.LANGUAGE,
            'Mismatched query sources')

    def method(owner, name, descriptor=None):
        source = index['classes'][owner]
        rows = [m for m in source['rows'] if m['selected'] and m['name'] == name
                and (descriptor is None or m['descriptor'] == descriptor)]
        require(len(rows) == 1, 'Expected one selected ' + name)
        row, cls = rows[0], source['cls']
        selected = selection['selected_methods'][str(row['uid'])]
        require(cls['name'] == owner and cls['origin']['loader'] == 'vanilla-application'
                and selected['class_id'] == cls['id'] and selected['source_sha256'] == cls['origin']['sha256']
                and selected['name'] == name and selected['descriptor'] == row['descriptor'],
                'Different selected enumerator method')
        return row, cls['id']

    enumerate_row, owner = method(Q.QUERY, 'enumerateProperties')
    fetch, receiver = method(Q.ENUMERATOR, 'Next', NEXT)
    contract = check_next(fetch, sdk_slot(header))
    prior = reader['contract']
    require(prior['reads'] == [5, 18], 'Changed COMInvoker reads')
    contract.update(invoke=prior['invoke'], reads=prior['reads'])
    steps = [x for x in enumerate_row['ops'] if 114 <= x['pc'] <= 123]
    require([x['opcode'] for x in steps] == [42, 28, 25, 190, 25, 25, 182]
            and [steps[i]['operand'] for i in (2, 4, 5)] == [dict(Local=i) for i in (4, 4, 5)],
            'Changed count or output parameters')
    labels = []
    for row, cls, pc, name in [(enumerate_row, owner, 105, 'getPointer'), (enumerate_row, owner, 123, 'Next'),
                               (fetch, receiver, 38, '_invokeNativeObject')]:
        calls = [s for s in row['symbols'] if s['pc'] == pc]
        require(len(calls) == 1, 'Expected one symbolic call')
        call = calls[0]
        target = call['symbol']['Method']
        label = f"boom_batch_call_{cls}_{call['cp']}_182"
        require(target['owner'] == Q.ENUMERATOR and target['name'] == name
                and (name != 'Next' or target['descriptor'] == NEXT)
                and sum(x['pc'] == pc and x['opcode'] == 182 and x['operand'] == dict(Constant=call['cp'])
                        for x in row['ops']) == 1
                and sum(e['caller'] == row['uid'] and e['PC'] == pc and e['end_PC'] == pc + 3
                        and e['label'] == label and e['adapter_RVA'] > 0 and e['call_RVA'] > 0
                        for e in links['edges']) == 1, 'Missing original enumerator call')
        labels.append(label)
    pids = set()
    for stop, obs, run in samples:
        q = obs['wbem_query']
        require(stop['verified'] and obs['verified'] and run['verified'] and obs['main_called']
                and links['actual_build'] == stop['actual_build'] == obs['actual_build'] == run['actual_build']
                and links['actual_PE'] == stop['actual_PE'] == obs['actual_PE'] == run['actual_PE']
                and stop['original_Context'] == obs['original_Context'] ==
                dict(kind=20, UID=contract['invoke'], PC=contract['reads'][0], depth=0)
                and stop['caller']['member'] == Q.R.R.READ and not stop['diagnostic'] and not stop['target']
                and run['owned_PID'] > 0 and run['owned_PID'] not in pids and run['natural_termination']
                and not run['timed_out'] and run['process_exit'] == obs['process_exit'] == 70
                and q['created'] == q['published'] == q['released'] == obs['pointer_load']['unavailable'] == 1
                and not q['live'] and not q['hresult'], 'Unexpected enumeration frontier')
        pids.add(run['owned_PID'])
    require(len(pids) >= 2, 'Independent samples required')
    return dict(verified=True, actual_parent=links['actual_build'], actual_PE=links['actual_PE'],
                contract=contract, labels=labels, samples=len(pids), executed=False, full_game_ready=False)


def project(shared, entry, proof):
    require(proof['verified'] and proof['samples'] >= 2 and proof['contract']['slot'] == SLOT
            and proof['contract']['offset'] == 32 and proof['contract']['reads'] == [5, 18],
            'Missing Next contract')
    start = ' mov rbx,rcx\n cmp jwc_live,0\n je jqr_locator\n'
    require(shared.count(start) == 1 and shared.count(' call ' + Q.R.SERVICE + '\n') == 1
            and shared.count('jqx_head QWORD 0\n') == shared.count('jqx_live DWORD 0\n') == 1
            and shared.count(' call ' + Q.DRAIN + '\n') == 1
            and SERVICE not in shared and shared.endswith('\nEND\n'), 'Wrong enumerator owner')
    # The memory owner has already declined the address. Preserve its original
    # key for the service and locator readers on an enumerator miss.
    lookup = f""" mov rbx,rcx
 cmp jqx_live,0
 je jer_service
 call {SERVICE}
 test rax,rax
 jnz jlr_done
 mov rcx,rbx
jer_service:
 cmp jwc_live,0
 je jqr_locator
"""
    shared = shared[:-4].replace(start, lookup) + KERNEL.read_text('utf8') + 'END\n'
    begin, end = ' lea rcx,jqr_report_name\n', ' lea rcx,jqx_report_name\n'
    require(entry.count(begin) == entry.count(end) == 1 and REPORT not in entry
            and entry.endswith('\nEND\n'), 'Unexpected exit reporting')
    block = entry[entry.index(begin):entry.index(end)]
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1
            and block.count(',64\n') == 2 and block.count(' lea rdx,' + Q.R.REPORT + '\n') == 1,
            'Unexpected read report ABI')
    write = block.replace('jqr_report_name', 'jer_report_name').replace(Q.R.REPORT, REPORT)
    units = ','.join(str(ord(c)) for c in REPORT_FILE)
    entry = (f'EXTERN {REPORT}:BYTE\n' + entry[:-4].replace(end, write + end)
             + f'.const\njer_report_name WORD {units},0\nEND\n')
    return shared, entry


def decode(data, apartment, query):
    require(len(data) == 64, 'Wrong enumerator reader report size')
    words = struct.unpack('<16I', data)
    require(words[:4] == (0x52454e4a, 1, 64, SLOT), 'Wrong enumerator reader ABI')
    fields = ('magic abi size slot requests tables next_slots rejected thread wrong_thread inactive '
              'unmatched broken bad_key reserved0 reserved1')
    r = dict(zip(fields.split(), words, strict=True))
    require(r['requests'] == r['tables'] + r['next_slots'] + r['rejected']
            and r['rejected'] == sum(words[9:14]) and not any(words[14:]), 'Unbalanced enumerator reads')
    if r['tables'] or r['next_slots']:
        require(r['thread'] and r['thread'] == apartment['owner'] == apartment['drain_thread'] ==
                query['thread'] != 0 and (query['thread'] == query['drain_thread']
                or (not query['drain_thread'] and query.get('explicit_releases') == query['released'])) and apartment['initialized'] and apartment['closed']
                and query['published'] and query['created'] == query['released'] >= query['published']
                and not query['live'], 'Unexpected enumerator lifetime')
    else:
        require(not r['thread'], 'No successful enumerator read')
    return r
