"""Validate the original COM reads against the SDK before projecting the service lookup."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import re
import struct


spec = importlib.util.spec_from_file_location('service_locator', Path(__file__).with_name('jna-locator-read.py'))
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
require = R.require
KERNEL = R.KERNEL.with_name('jna_services_read.asm.inc')
SERVICE = 'boom_jna_services_read'
REPORT = SERVICE + '_report'
REPORT_FILE = 'boom-jna-services-read.bin'
SERVICES = R.L.WIN + 'COM/Wbemcli$IWbemServices'
EXECUTE = ('(' + R.BSTR * 2 + 'IL' + R.L.WIN + 'COM/Wbemcli$IWbemContext;'
           'Lcom/sun/jna/ptr/PointerByReference;)L' + R.L.WIN + 'WinNT$HRESULT;')
SLOT = 20


def sdk_slot(header):
    bodies = re.findall(rb'typedef\s+struct\s+IWbemServicesVtbl\s*\{(.*?)\}\s*IWbemServicesVtbl\s*;', header, re.S)
    require(len(bodies) == 1, 'Expected the SDK service vtable')
    body = re.sub(rb'/\*.*?\*/|//[^\r\n]*', b'', bodies[0], flags=re.S)
    methods = re.findall(rb'(\w+)\s*\(\s*STDMETHODCALLTYPE\s*\*\s*(\w+)\s*\)', body)
    require(body.count(b';') == len(methods) and len(methods) > SLOT
            and methods[:3] == [(b'HRESULT', b'QueryInterface'), (b'ULONG', b'AddRef'), (b'ULONG', b'Release')]
            and methods[SLOT] == (b'HRESULT', b'ExecQuery')
            and sum(m[1] == b'ExecQuery' for m in methods) == 1, 'Wrong IWbemServices slot order')
    return SLOT


def check_query(query, slot):
    ops = query['ops']
    require(query['owner'] == SERVICES and query['method']['name'] == 'ExecQuery'
            and query['method']['descriptor'] == EXECUTE and slot == SLOT
            and [op['opcode'] for op in ops] == [42, 16, 16, 189, 89, 3, 42, 182, 83, 89, 4, 43, 83,
                89, 5, 44, 83, 89, 6, 29, 184, 83, 89, 7, 25, 83, 89, 8, 25, 83, 18, 182, 192, 176]
            and ops[1]['operand'] == dict(Immediate=slot) and ops[2]['operand'] == dict(Immediate=6)
            and ops[24]['operand'] == dict(Local=4) and ops[28]['operand'] == dict(Local=5),
            'Changed ExecQuery signature, slot or argument array')
    members = [(c['pc'], c['member']) for c in query['calls']]
    require(members == [
        (11, dict(owner=SERVICES, name='getPointer', descriptor='()Lcom/sun/jna/Pointer;', interface=False)),
        (26, dict(owner='java/lang/Integer', name='valueOf', descriptor='(I)Ljava/lang/Integer;', interface=False)),
        (42, dict(owner=SERVICES, name='_invokeNativeObject', descriptor=R.INVOKE, interface=False))],
        'Wrong COMInvoker target')
    return dict(slot=slot, offset=8 * slot, count=6, caller=query['uid'], pc=42)


def qualify(index, links, selection, reader, locator, header, samples):
    require(index['verified'] and not index['executed'] and links['verified'] and not links['execution_inferred']
            and index['actual_build'] == links['actual_build'] and index['actual_PE'] == links['actual_PE']
            and index['SDK'] == reader['header'] and sha256(header).hexdigest() == reader['sdk_sha256']
            and reader['verified'] and locator['verified'], 'Mismatched inputs')
    methods = index['methods']
    for uid, row in methods.items():
        require(str(row['uid']) == uid and selection['selected_methods'][uid] == row['method'],
                'Unselected query path')
    queries = [q for q in methods.values() if q['method']['descriptor'] == EXECUTE]
    require(len(queries) == 1, 'Expected one original BSTR overload')
    query = queries[0]
    contract = check_query(query, sdk_slot(header))
    prior = reader['contract']
    invoke = locator['classes'][R.INVOKER]['methods'][str(prior['invoke'])]
    connect = locator['classes'][R.L.LOCATOR]['methods'][str(prior['caller'])]
    require(R.check_sites(invoke, connect, R.sdk_slot(header)) == prior, 'Changed COM pointer reads')
    contract.update(invoke=invoke['UID'], reads=prior['reads'])
    label = f"boom_batch_call_{query['method']['class_id']}_{query['calls'][-1]['cp']}_182"
    require(sum(e['caller'] == query['uid'] and e['PC'] == contract['pc'] and e['end_PC'] == 45
                and e['label'] == label and e['adapter_RVA'] and e['call_RVA'] > 0
                for e in links['edges']) == 1, 'Missing linked object invocation')
    pids = set()
    for stop, obs, run in samples:
        require(stop['verified'] and obs['verified'] and run['verified'] and obs['main_called']
                and index['actual_build'] == stop['actual_build'] == obs['actual_build'] == run['actual_build']
                and index['actual_PE'] == stop['actual_PE'] == obs['actual_PE'] == run['actual_PE']
                and stop['original_Context'] == obs['original_Context'] ==
                dict(kind=20, UID=invoke['UID'], PC=contract['reads'][0], depth=0)
                and stop['caller']['member'] == R.READ and not stop['diagnostic'] and not stop['target']
                and run['owned_PID'] > 0 and run['owned_PID'] not in pids and run['natural_termination']
                and not run['timed_out'] and run['process_exit'] == obs['process_exit'] == 70
                and obs['connection']['created'] == obs['proxy_blanket']['completed'] ==
                obs['locator_release']['released'] == obs['pointer_load']['unavailable'] ==
                obs['locator_reads']['inactive'] == 1 and not obs['proxy_blanket']['hresult'],
                'Unexpected service pointer frontier')
        pids.add(run['owned_PID'])
    require(len(pids) >= 2, 'Independent samples required')
    return dict(verified=True, actual_parent=index['actual_build'], actual_PE=index['actual_PE'],
                contract=contract, label=label, samples=len(pids), executed=False, full_game_ready=False)


def project(shared, entry, proof):
    require(proof['verified'] and proof['samples'] >= 2 and proof['contract']['slot'] == SLOT
            and proof['contract']['offset'] == 160 and proof['contract']['reads'] == [5, 18],
            'Missing ExecQuery contract')
    original = ' mov rbx,rcx\n lock inc jlr_requests\n'
    require(shared.count(original) == 1 and shared.count(R.SERVICE + ' PROC FRAME\n') == 1
            and shared.count('jwc_head QWORD 0\n') == shared.count('jwc_live DWORD 0\n') == 1
            and shared.count(' call boom_jna_services_drain\n') == 1
            and SERVICE not in shared and shared.endswith('\nEND\n'), 'Different native service owner')
    # Only consider service keys after an ordinary memory lookup has failed.
    lookup = f""" mov rbx,rcx
 cmp jwc_live,0
 je jqr_locator
 call {SERVICE}
 test rax,rax
 jnz jlr_done
jqr_locator:
 lock inc jlr_requests
"""
    shared = shared[:-4].replace(original, lookup) + KERNEL.read_text('utf8') + 'END\n'
    begin, end = ' lea rcx,jlr_report_name\n', ' lea rcx,jrl_report_name\n'
    require(entry.count(begin) == entry.count(end) == 1 and REPORT not in entry
            and entry.endswith('\nEND\n'), 'Unexpected exit reporting')
    block = entry[entry.index(begin):entry.index(end)]
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1
            and block.count(',48\n') == 2 and block.count(' lea rdx,' + R.REPORT + '\n') == 1, 'Wrong reader ABI')
    write = block.replace('jlr_report_name', 'jqr_report_name').replace(R.REPORT, REPORT).replace(',48\n', ',64\n')
    units = ','.join(str(ord(c)) for c in REPORT_FILE)
    entry = (f'EXTERN {REPORT}:BYTE\n' + entry[:-4].replace(end, write + end)
             + f'.const\njqr_report_name WORD {units},0\nEND\n')
    return shared, entry


def decode(data, apartment, connection):
    require(len(data) == 64, 'Wrong service reader report size')
    words = struct.unpack('<16I', data)
    require(words[:4] == (0x52534e4a, 1, 64, SLOT), 'Wrong service reader ABI')
    fields = ('magic abi size slot requests tables queries rejected thread wrong_thread inactive '
              'unmatched broken bad_key reserved0 reserved1')
    r = dict(zip(fields.split(), words, strict=True))
    require(r['requests'] == r['tables'] + r['queries'] + r['rejected']
            and r['rejected'] == sum(words[9:14]) and not any(words[14:]), 'Unbalanced service reads')
    if r['tables'] or r['queries']:
        require(r['thread'] and r['thread'] == apartment['owner'] == apartment['drain_thread'] == connection['thread']
                and apartment['initialized'] and apartment['closed'] and connection['created'],
                'Unexpected service reader thread')
    else:
        require(not r['thread'], 'No successful service read')
    return r
