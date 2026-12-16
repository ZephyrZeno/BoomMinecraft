"""Bind JNA's indirect, local IWbemLocator.ConnectServer call on Win64."""
import importlib.util
from hashlib import sha256
from pathlib import Path
import re
import struct


spec = importlib.util.spec_from_file_location('connect_read', Path(__file__).with_name('jna-locator-read.py'))
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
L, require = R.L, R.require
KERNEL = R.KERNEL.with_name('jna_wbem_connect.asm.inc')
INVOKE = R.KERNEL.with_name('jna_wbem_connect_invoke.asm.inc')
SERVICE = 'boom_jna_wbem_invoke'
DRAIN = 'boom_jna_services_drain'
REPORT = 'boom_jna_wbem_connect_report'
REPORT_FILE = 'boom-jna-wbem-connect.bin'
SHAPE_FILE = 'boom-jna-wbem-shape.bin'
I32_CALL = '(Lcom/sun/jna/Function;JI[Ljava/lang/Object;)I'


def sdk(header):
    slot = R.sdk_slot(header)
    clean = re.sub(rb'/\*.*?\*/|//[^\r\n]*', b'', header, flags=re.S)
    body = re.search(rb'typedef\s+struct\s+IWbemLocatorVtbl\s*\{(.*?)\}\s*IWbemLocatorVtbl\s*;', clean, re.S)
    method = re.search(rb'\*\s*ConnectServer\s*\)\s*\((.*?)\)\s*;', body[1], re.S)
    signature = (b'IWbemLocator *This, const BSTR strNetworkResource, const BSTR strUser, '
                 b'const BSTR strPassword, const BSTR strLocale, long lSecurityFlags, '
                 b'const BSTR strAuthority, IWbemContext *pCtx, IWbemServices **ppNamespace')
    require(method and re.sub(rb'\s+', b'', method[1]) == re.sub(rb'\s+', b'', signature),
            'Unexpected IWbemLocator ABI')
    return slot


def arguments(ops):
    """Check all nine stores, boxing, HRESULT class and cast against the original method."""
    pos = 4
    for i in range(9):
        dup, key, value = ops[pos:pos + 3]
        require(dup['opcode'] == 89 and (key['opcode'], key['operand']) ==
                ((3 + i, 'None') if i < 6 else (16, dict(Immediate=i)))
                and value['opcode'] == (42 + i if i < 4 else 21 if i == 5 else 25)
                and value['operand'] == dict(Local=i), 'Unexpected ConnectServer argument')
        pos += 3
        if i in (0, 5):
            method = dict(owner=L.LOCATOR, name='getPointer', descriptor='()Lcom/sun/jna/Pointer;', interface=False)
            if i == 5:
                method = dict(owner=L.INTEGER, name='valueOf', descriptor='(I)Ljava/lang/Integer;', interface=False)
            require(ops[pos]['opcode'] == (184 if i else 182) and ops[pos]['operand'] == dict(Method=method),
                    'Unexpected locator or security flags conversion')
            pos += 1
        require(ops[pos]['opcode'] == 83, 'Expected aastore')
        pos += 1
    tail = ops[pos:]
    require([op['opcode'] for op in tail] == [18, 182, 192, 176]
            and tail[0]['operand'] == tail[2]['operand'] == dict(Class=L.WIN + 'WinNT$HRESULT'),
            'Unexpected ConnectServer return conversion')


def match_shape(data, edges, body, method):
    """The temporary observer records return offsets relative to Function.invoke, never addresses."""
    require(len(data) == 96, 'Expected an indirect call report')
    values = struct.unpack('<24I', data)
    require(values[:5] == (0x53574e4a, 1, 96, 3, 1)
            and values[6:10] == (0, 0, 1, 9)  # flags, has library, peer matches slot, argc
            and values[10:19] == (1, 1, 0, 0, 0, 3, 0, 0, 2)  # Pointer, nulls, Integer, Memory
            and values[19:] == (1, 1, 0, 8, 1),  # owner matches, flags, output bytes, local namespace
            'Unsupported indirect call arguments')
    matches = [e for e in edges if e['call_RVA'] + 5 - body == values[5]]
    require(len(matches) == 1 and matches[0]['label'] == 'boom_m' + str(method),
            'Return offset must identify exactly one invokeInt call')
    return matches[0]['PC']


def qualify(previous, index, selection, locator, pointer, header, sites, measurements):
    slot = sdk(header)
    contract = previous['contract']
    require(previous['verified'] and index['verified'] and locator['verified']
            and pointer['defining_loader'] == 'vanilla-application' and not pointer['requires_vm_layout_contract']
            and sites['verified'] and previous['sdk_sha256'] == sha256(header).hexdigest(),
            'Missing locator, original method or platform verification')
    rows = []
    for key, name in [('invoke', R.INVOKER), ('caller', L.LOCATOR)]:
        cls = index['classes'][name]
        row = cls['methods'][str(contract[key])]
        require(row['UID'] == contract[key] and row['ClassID'] == cls['cls']['id']
                and selection['selected_methods'][str(row['UID'])] ==
                dict(class_id=row['ClassID'], name=row['name'], descriptor=row['descriptor'],
                     source_sha256=cls['cls']['origin']['sha256'], code_sha256=row['code_SHA256']),
                'Unselected COM method')
        rows.append(row)
    require(contract == R.check_sites(*rows, slot), 'Locator slot differs')
    arguments(rows[1]['original_ops'])
    ids = locator['ids']
    L.check_layouts(ids, locator['layouts'])
    layout = pointer['candidate']
    require(pointer['class_id'] == ids[L.POINTER] == layout['class']
            and pointer['source_sha256'] == index['classes'][L.POINTER]['cls']['origin']['sha256']
            and pointer['name'] == L.POINTER and not pointer['diagnostic']
            and layout['reference_prefix'] == 0 and layout['payload_bytes'] == 8 and len(layout['fields']) == 1,
            'Unverified pointer layout')
    field = layout['fields'][0]
    member = field['member']
    require(not field['reference'] and field['storage_bytes'] == 8 and field['offset'] == 0
            and member['owner'] == ids[L.POINTER] and member['name'] == 'peer' and member['descriptor'] == 'J',
            'Wrong peer field')
    native = sites['native']
    method = native['method']
    require(native == selection['selected_runtime_provider_natives'][str(method)]
            and native['name'] == 'invokeInt' and native['descriptor'] == I32_CALL
            and sites['caller'] == selection['selected_methods'][str(sites['uid'])],
            'Expected current Function.invoke and Native.invokeInt')
    pids = set()
    for run, pe, shape, body, integers in measurements:
        progress = run['entry_progress']
        edges = pe['locator_reads']['integer_sites']
        require(run['verified'] and run['natural_termination'] and not run['timed_out']
                and run['process_exit'] == 70 and run['actual_build'] == pe['actual_build']
                and run['EXE'] == pe['EXE'] and pe['verified'] and pe['complete_named_relocation_closure']
                and pe['parent_PE'] == sites['actual_PE'] and progress['main_called']
                and progress['main_context'] == dict(kind=20, UID=sites['uid'], PC=200, depth=0)
                and integers['unsupported'] == 1 and integers['invalid'] == 0
                and integers['requests'] == integers['completed'] + 1
                and run['owned_PID'] > 0 and run['owned_PID'] not in pids, 'Missing independent native stop')
        pids.add(run['owned_PID'])
        require([e['PC'] for e in edges] == sites['PCs'] and all(e['caller'] == sites['uid'] for e in edges)
                and [e['call_RVA'] - body for e in edges] == sites['linked_call_offsets']
                and match_shape(shape, edges, body, method) == 213, 'Indirect call site differs')
    require(len(pids) >= 2, 'Repeat the indirect request observation')
    return dict(verified=True, method=method, caller=sites['uid'], PC=213, contract=contract,
                pointer=ids[L.POINTER], memory=ids[L.MEMORY], integer=ids[L.INTEGER], peer=field['offset'],
                samples=len(pids), actual_parent=sites['actual_build'], actual_PE=sites['actual_PE'],
                executed=False, full_game_ready=False)


def project(shared, entry, proof):
    """Add a typed path after Function identity checks, keeping the DLL path intact."""
    require(proof['verified'] and proof['contract']['slot'] == 3 and proof['samples'] >= 2
            and proof['PC'] == 213 and proof['peer'] == 0, 'Unverified direct call')
    for line in (f"EXTERN boom_layout{proof['pointer']}:BYTE", f"JWL_MEMORY TEXTEQU <boom_layout{proof['memory']}>",
                 f"JII_INTEGER TEXTEQU <boom_layout{proof['integer']}>", 'JII_BYTES EQU 16', 'JII_ADDRESS EQU 8',
                 'JII_I32 EQU 0', 'JII_LIBRARY EQU 0', 'JLR_CONNECT_SLOT EQU 3',
                 f"boom_m{proof['method']}_native PROC", ' jmp boom_jna_invoke_int_service'):
        require(shared.count(line + '\n') == 1, 'Different shared owner: ' + line)
    check = (' cmp r14,[rdi+JII_PEER]\n jne jii_bad\n mov eax,[rsi+16]\n'
             ' cmp eax,[rdi+JII_FLAGS]\n jne jii_bad\n')
    dll = ' cmp eax,63\n jne jii_unknown\n mov rcx,[rdi+JII_LIBRARY]\n'
    drain = ' mov jco_drain_thread,eax\n call jwl_release_all\njco_balance:\n'
    require(shared.count(check + dll) == shared.count(drain) == 1 and shared.endswith('\nEND\n')
            and shared.count(R.KERNEL.read_text('utf8')) == 1 and SERVICE not in shared,
            'Unexpected invokeInt owner or COM exit path')
    direct = f""" test eax,eax
 jnz jwc_dll
 cmp QWORD PTR [rdi+JII_LIBRARY],0
 jne jii_unknown
 lock dec jii_requests
 mov rcx,rbx
 mov rdx,[rsi+24]
 mov r8,r14
 call {SERVICE}
 jmp jii_done
jwc_dll:
"""
    shared = (shared[:-4].replace(check + dll, check + direct + dll)
              .replace(drain, drain.replace(' call jwl_release_all', f' call {DRAIN}\n call jwl_release_all'))
              + f"JWC_POINTER TEXTEQU <boom_layout{proof['pointer']}>\nJWC_PEER EQU {proof['peer']}\n"
              + KERNEL.read_text('utf8') + INVOKE.read_text('utf8') + 'END\n')
    start, end = ' lea rcx,jlr_report_name\n', ' lea rcx,jbp_report_name\n'
    require(entry.count(start) == entry.count(end) == 1 and REPORT not in entry and entry.endswith('\nEND\n'),
            'Unexpected entry point')
    block = entry[entry.index(start):entry.index(end)]
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1
            and block.count(',48\n') == 2 and block.count(' lea rdx,' + R.REPORT + '\n') == 1,
            'Unexpected entry report')
    write = block.replace('jlr_report_name', 'jwc_report_name').replace(R.REPORT, REPORT).replace(',48\n', ',96\n')
    name = ','.join(str(ord(ch)) for ch in REPORT_FILE)
    entry = (f'EXTERN {REPORT}:BYTE\n' + entry[:-4].replace(end, write + end)
             + f'.const\njwc_report_name WORD {name},0\nEND\n')
    return shared, entry


def decode(data, apartment, *, explicit=None):
    """Verify the post-drain counts independently of the HRESULT sign."""
    require(len(data) == 96, 'Expected an IWbemServices report')
    words = struct.unpack('<24I', data)
    require(words[:4] == (0x43574e4a, 1, 96, 3), 'Wrong IWbemServices ABI')
    names = ('magic abi size slot requests completed invalid unsupported calls created failed released '
             'live peak thread drain_thread hresult published borrowed returned span_errors '
             'cleanup_errors acquired retired')
    r = dict(zip(names.split(), words, strict=True))
    require(r['requests'] == r['completed'] + r['invalid'] + r['unsupported']
            and r['completed'] <= r['calls'] == r['created'] + r['failed']
            and r['created'] == r['published'] == r['released']
            and 0 <= r['peak'] <= r['created'] and bool(r['peak']) == bool(r['created'])
            and r['created'] <= r['completed'] and not (r['live'] or r['cleanup_errors'])
            and r['calls'] <= r['borrowed'] == r['returned'] <= r['acquired'] == r['retired'] <= r['requests']
            and r['span_errors'] <= r['unsupported'], 'Inconsistent connection or lifetime counts')
    if r['acquired']:
        require(apartment['initialized'] and apartment['closed'] and r['thread']
                and r['thread'] == apartment['owner'] == apartment['drain_thread'], 'Wrong COM owner')
    else:
        require(not r['thread'], 'Unexpected owner')
    released = explicit['services'] if explicit else 0
    require(0 <= released <= r['released'] and (not released or explicit['thread'] == r['thread'] != 0),
            'Wrong explicit release count or thread')
    require(r['peak'] >= r['created'] - released, 'Too few live services before cleanup')
    if released:
        r['explicit_releases'] = released
    require(r['drain_thread'] == (r['thread'] if r['released'] > released else 0), 'Wrong release thread')
    if r['calls']:
        require(r['failed'] if r['hresult'] & 0x80000000 else r['created'] or r['calls'] > r['completed'],
                'Inconsistent ConnectServer result')
    else:
        require(not r['hresult'], 'HRESULT without a call')
    return r
