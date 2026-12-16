"""Bind the owned WMI result reader to the original Java property call and SDK layout."""
from hashlib import sha256
from pathlib import Path
import re
import struct


KERNEL = Path(__file__).resolve().parents[1] / 'native/providers/jna_wbem_row_read.asm.inc'
SERVICE = 'boom_jna_wbem_row_read'
REPORT = SERVICE + '_report'
REPORT_FILE = 'boom-jna-wbem-row-read.bin'
SLOT = 4
WIN = 'com/sun/jna/platform/win32/'
ROW = WIN + 'COM/Wbemcli$IWbemClassObject'
QUERY = WIN + 'COM/WbemcliUtil$WmiQuery'
INVOKER = WIN + 'COM/COMInvoker'
RESULT = WIN + 'WinNT$HRESULT'
POINTER = 'com/sun/jna/Pointer'
GET = ('(Lcom/sun/jna/WString;IL' + WIN + 'Variant$VARIANT$ByReference;'
       'Lcom/sun/jna/ptr/IntByReference;Lcom/sun/jna/ptr/IntByReference;)L' + RESULT + ';')
INVOKE = '(I[Ljava/lang/Object;Ljava/lang/Class;)Ljava/lang/Object;'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sdk_slot(header):
    clean = re.sub(rb'/\*.*?\*/|//[^\r\n]*', b'', header, flags=re.S)
    bodies = re.findall(rb'typedef\s+struct\s+IWbemClassObjectVtbl\s*\{(.*?)\}'
                        rb'\s*IWbemClassObjectVtbl\s*;', clean, re.S)
    require(len(bodies) == 1, 'Expected a single IWbemClassObject table')
    body = bodies[0]
    methods = re.findall(rb'(\w+)\s*\(\s*STDMETHODCALLTYPE\s*\*\s*(\w+)\s*\)', body)
    require(len(methods) == body.count(b';') and methods[:SLOT+1] == [
        (b'HRESULT', b'QueryInterface'), (b'ULONG', b'AddRef'), (b'ULONG', b'Release'),
        (b'HRESULT', b'GetQualifierSet'), (b'HRESULT', b'Get')]
        and sum(name == b'Get' for _, name in methods) == 1, 'Changed property slot')
    method = re.search(rb'\*\s*Get\s*\)\s*\((.*?)\)\s*;', body, re.S)
    require(method and re.sub(rb'\s+', b'', method[1]) ==
            b'IWbemClassObject*This,LPCWSTRwszName,longlFlags,VARIANT*pVal,CIMTYPE*pType,long*plFlavor',
            'Changed IWbemClassObject.Get parameters')
    return SLOT


def _call(owner, name, desc):
    return dict(Method=dict(owner=owner, name=name, descriptor=desc, interface=False))


def check_get(method, slot):
    ops = method['ops']
    require(method['name'] == 'Get' and method['descriptor'] == GET and slot == SLOT
            and [x['opcode'] for x in ops] == [42, 3 + slot, 16, 189, 89, 3, 42, 182, 83, 89, 4, 43,
                83, 89, 5, 28, 184, 83, 89, 6, 45, 83, 89, 7, 25, 83, 89, 8, 25, 83, 18, 182, 192, 176]
            and ops[2]['operand'] == dict(Immediate=6)
            and [ops[i]['operand'] for i in (24, 28)] == [dict(Local=4), dict(Local=5)],
            'Changed Get arguments')
    expected = {4: dict(Class='java/lang/Object'), 10: _call(ROW, 'getPointer', '()L' + POINTER + ';'),
                21: _call('java/lang/Integer', 'valueOf', '(I)Ljava/lang/Integer;'),
                39: dict(Class=RESULT), 41: _call(ROW, '_invokeNativeObject', INVOKE), 44: dict(Class=RESULT)}
    symbols = method['symbols']
    require(len(symbols) == len(expected) and {s['pc']: s['symbol'] for s in symbols} == expected
            and [(x['pc'], x['operand']) for x in ops if x['opcode'] in (189, 182, 184, 18, 192)] ==
            [(s['pc'], dict(Constant=s['cp'])) for s in symbols], 'Changed Get targets')
    return dict(slot=slot, offset=slot * 8, count=6, caller=method['uid'], pc=41)


def qualify(path, selection, header, rows, samples):
    require(path['verified'] and not path['execution_inferred'] and not path['object_identity_observed']
            and not path['property_value_observed'] and path['slot'] == SLOT and path['offset'] == SLOT * 8
            and path['header']['digest']['sha256'] == sha256(header).hexdigest()
            and not selection['dispatch_rows_pruned'] and rows['verified'], 'Unverified property sources')
    methods = path['methods']
    require(len(methods) == 3, 'Incomplete original chain')
    by_class = {}
    for key, m in methods.items():
        orig = m['original']
        selected = selection['selected_methods'][key]
        require(orig['already_selected_Code'] and orig['origin']['loader'] == 'vanilla-application'
                and str(orig['UID']) == key == str(m['uid']) and orig['ClassID'] == selected['class_id']
                and orig['origin']['sha256'] == selected['source_sha256']
                and orig['name'] == m['name'] == selected['name']
                and orig['descriptor'] == m['descriptor'] == selected['descriptor']
                and sha256(bytes.fromhex(m['Code_hex'])).hexdigest() == orig['Code_SHA256'],
                'Changed original method')
        by_class[orig['Class']] = m
    require(set(by_class) == {QUERY, ROW, INVOKER}, 'Wrong property owners')
    query, get, invoke = (by_class[k] for k in (QUERY, ROW, INVOKER))
    contract = check_get(get, sdk_slot(header))
    require(query['name'] == 'enumerateProperties' and invoke['name'] == '_invokeNativeObject'
            and invoke['descriptor'] == INVOKE
            and [x['opcode'] for x in invoke['ops']] ==
            [42, 182, 9, 182, 58, 25, 27, 178, 104, 133, 182, 184, 58, 25, 45, 44, 182, 176]
            and [x['operand'] for x in invoke['ops'] if x['opcode'] in (25, 58)] ==
            [dict(Local=i) for i in (4, 4, 5, 5)]
            and [s['symbol'] for s in invoke['symbols'] if s['pc'] == 13] ==
            [dict(Field=dict(owner='com/sun/jna/Native', name='POINTER_SIZE', descriptor='I'))],
            'Changed COMInvoker offset calculation')
    contract.update(invoke=invoke['uid'], reads=[5, 18])
    read = _call(POINTER, 'getPointer', '(J)L' + POINTER + ';')
    expected = [(query, 294, _call(ROW, 'Get', GET)), (get, 10, _call(ROW, 'getPointer', '()L' + POINTER + ';')),
                (get, 41, _call(ROW, '_invokeNativeObject', INVOKE)),
                (invoke, 1, _call(INVOKER, 'getPointer', '()L' + POINTER + ';')), (invoke, 5, read), (invoke, 18, read)]
    require(len(path['edges']) == len(expected), 'Incomplete linked property chain')
    for m, pc, symbol in expected:
        refs = [s for s in m['symbols'] if s['pc'] == pc]
        require(len(refs) == 1 and refs[0]['symbol'] == symbol, 'Changed original call')
        cp = refs[0]['cp']
        label = f"boom_batch_call_{m['original']['ClassID']}_{cp}_182"
        site = selection['selected_dispatch_sites'][label]
        require(m['uid'] in site['caller_methods'] and not site['diagnostic']
                and sum(op['pc'] == pc and op['opcode'] == 182 and op['operand'] == dict(Constant=cp)
                        for op in m['ops']) == 1
                and sum(e['caller'] == m['uid'] and e['PC'] == pc and e['end_PC'] == pc + 3
                        and e['label'] == label and e['target'] == site['resolved_method']
                        and e['call_RVA'] > 0 and e['adapter_RVA'] > 0 for e in path['edges']) == 1,
                'Unlinked original call')
    pids = set()
    for obs, run in samples:
        nxt = obs['wbem_next']
        require(obs['verified'] and obs['actual_build'] == path['actual_build'] == run['actual_build']
                and obs['actual_PE'] == path['actual_PE'] == run['actual_PE']
                and run['natural_termination'] and not run['timed_out'] and obs['main_called']
                and obs['original_Context'] == dict(kind=20, PC=5, UID=contract['invoke'], depth=0)
                and obs['pointer_load']['unavailable'] == 1 and obs['enumerator_read']['unmatched'] == 1
                and nxt['published'] == nxt['readbacks'] == nxt['released'] == 1 and not nxt['live']
                and nxt['thread'] == nxt['drain_thread'] == obs['com']['owner'] != 0,
                'Expected a failed pointer read after an owned row readback')
        pids.add(run['owned_PID'])
    require(len(pids) == len(samples) >= 2, 'Independent runs required')
    return dict(verified=True, contract=contract, actual_parent=path['actual_build'], actual_PE=path['actual_PE'],
                samples=len(samples), execution_inferred=False, object_identity_observed=False)


def project(shared, entry, proof):
    require(proof['verified'] and proof['contract']['slot'] == SLOT and proof['contract']['offset'] == 32
            and proof['contract']['reads'] == [5, 18] and not proof['execution_inferred'],
            'Missing original Get contract')
    start = ' mov rbx,rcx\n cmp jqx_live,0\n je jer_service\n call boom_jna_enumerator_read\n'
    require(shared.count(start) == 1 and shared.count('jwn_head QWORD 0\n') == 1
            and shared.count('boom_jna_wbem_readback ENDP\n') == 1 and shared.endswith('\nEND\n')
            and SERVICE not in shared, 'Wrong WMI owner')
    # Existing owned-memory lookup has already declined this key. Restore
    # the key for the enumerator, services and locator paths on a miss.
    check = (' mov rbx,rcx\n cmp jwn_live,0\n je jwr_enumerator\n call ' + SERVICE +
             '\n test rax,rax\n jnz jlr_done\n mov rcx,rbx\njwr_enumerator:\n')
    shared = shared[:-4].replace(start, check + start.split('\n', 1)[1]) + KERNEL.read_text('utf8') + 'END\n'
    begin, end = ' lea rcx,jer_report_name\n', ' lea rcx,jqx_report_name\n'
    require(entry.count(begin) == entry.count(end) == 1 and entry.index(begin) < entry.index(end)
            and REPORT not in entry and entry.endswith('\nEND\n'), 'Unexpected exit reporting')
    block = entry[entry.index(begin):entry.index(end)]
    old = 'boom_jna_enumerator_read_report'
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1
            and block.count(',64\n') == 2 and block.count(' lea rdx,' + old + '\n') == 1,
            'Unexpected reader report ABI')
    write = block.replace('jer_report_name', 'jwr_report_name').replace(old, REPORT)
    units = ','.join(str(ord(c)) for c in REPORT_FILE)
    entry = (f'EXTERN {REPORT}:BYTE\n' + entry[:-4].replace(end, write + end)
             + f'.const\njwr_report_name WORD {units},0\nEND\n')
    return shared, entry


def decode(data, apartment, rows):
    require(len(data) == 64, 'Wrong WMI result reader size')
    words = struct.unpack('<16I', data)
    require(words[:4] == (0x52574e4a, 1, 64, SLOT), 'Wrong WMI result reader ABI')
    fields = ('magic abi size slot requests tables get_slots rejected thread wrong_thread inactive '
              'unmatched broken bad_key pending reserved')
    r = dict(zip(fields.split(), words, strict=True))
    require(r['requests'] == r['tables'] + r['get_slots'] + r['rejected']
            and r['rejected'] == sum(words[9:15]) and not r['reserved'], 'Unbalanced WMI result reads')
    if r['tables'] or r['get_slots']:
        require(r['thread'] and r['thread'] == apartment['owner'] == apartment['drain_thread'] ==
                rows['thread'] != 0 and (rows['thread'] == rows['drain_thread']
                or (not rows['drain_thread'] and rows.get('explicit_releases') == rows['released'])) and apartment['initialized'] and apartment['closed']
                and 0 < rows['readbacks'] <= rows['published'] == rows['created'] == rows['released']
                and not rows['live'] and not rows['cleanup_errors'], 'Unexpected WMI result lifetime')
    else:
        require(not r['thread'], 'No successful WMI result read')
    return r
