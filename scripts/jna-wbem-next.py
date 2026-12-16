"""Bind JNA's original single-row WMI enumeration to its x64 assembly owner."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import re
import struct


spec = importlib.util.spec_from_file_location('enumerator_read', Path(__file__).with_name('jna-enumerator-read.py'))
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
require = R.require
KERNEL = R.KERNEL.with_name('jna_wbem_next.asm.inc')
SERVICE = 'boom_jna_wbem_next'
REPORT = SERVICE + '_report'
REPORT_FILE = 'boom-jna-wbem-next.bin'
DRAIN = 'boom_jna_wbem_rows_drain'
READBACK = 'boom_jna_wbem_readback'
FUNCTION = 'com/sun/jna/Function'
ARRAY = FUNCTION + '$PointerArray'
MEMORY = 'com/sun/jna/Memory'
POINTER = 'com/sun/jna/Pointer'
INT_REF = 'com/sun/jna/ptr/IntByReference'
TIMEOUT = 0x40004
INVOKE = '(Lcom/sun/jna/Function;JI[Ljava/lang/Object;)I'


def check_layout(model, linked):
    require(model['verified'] and linked['verified'] and model['actual_build'] == linked['actual_build']
            and model['actual_PE'] == linked['actual_PE'], 'Unrelated layout inputs')

    def layout(name):
        hits = [e for e in model['layouts'].values() if e['name'] == name]
        require(len(hits) == 1, 'Ambiguous layout for ' + name)
        row = hits[0]
        item = row['candidate']
        key = str(item['class'])
        cls = model['classes'][key]
        entry = linked['checked'][key]
        require(not row['diagnostic'] and not row['requires_vm_layout_contract']
                and row['defining_loader'] == cls['origin']['loader'] == 'vanilla-application'
                and item['class'] == row['class_id'] == cls['id'] and cls['name'] == name
                and row['source_sha256'] == cls['origin']['sha256']
                and entry['symbol'] == 'boom_layout' + key and entry['rva'] > 0
                and entry['header'] == [0x4f424a43, 2, item['payload_bytes'], item['reference_prefix'],
                                        len(item['fields'])], 'Inconsistent linked layout')
        return cls, item

    (arr, info), (mem, base), (ptr, _) = map(layout, [ARRAY, MEMORY, POINTER])
    require(arr['superclass'] == MEMORY and mem['superclass'] == POINTER
            and info['payload_bytes'] == 32 and info['reference_prefix'] == 2
            and base['payload_bytes'] == 24 and base['reference_prefix'] == 1, 'Different PointerArray hierarchy')
    fields = info['fields']
    require(len(fields) == 4 and len(base['fields']) == 3 and fields[0] == base['fields'][0]
            and fields[0]['reference'] and fields[0]['offset'] == 0 and fields[0]['storage_bytes'] == 8,
            'Different inherited reference prefix')
    for i, owner, name, desc in [(1, arr, 'original', '[Lcom/sun/jna/Pointer;'),
                                 (2, ptr, 'peer', 'J'), (3, mem, 'size', 'J')]:
        field = fields[i]
        member = field['member']
        require(member['owner'] == owner['id'] and member['name'] == name and member['descriptor'] == desc
                and not member['access'] & 8 and field['offset'] == i * 8 and field['storage_bytes'] == 8
                and field['reference'] == (i == 1), 'Wrong PointerArray field')
        if i > 1:
            require(base['fields'][i - 1] == dict(field, offset=(i - 1) * 8), 'Different inherited payload')
    return dict(array=arr['id'], memory=mem['id'], pointer=ptr['id'], peer=fields[2]['offset'],
                size=fields[3]['offset'], payload=info['payload_bytes'])


def check_conversion(convert, constructor, readback):
    def member(row, pc):
        hits = [s['symbol'] for s in row['symbols'] if s['pc'] == pc]
        require(len(hits) == 1, 'Missing argument conversion')
        return hits[0]

    require(member(convert, 407) == dict(Class='[Lcom/sun/jna/Pointer;')
            and member(convert, 414) == dict(Class=ARRAY)
            and member(convert, 426) == dict(Method=dict(owner=ARRAY, name='<init>',
                                                        descriptor=constructor['descriptor'], interface=False))
            and constructor['descriptor'] == '([Lcom/sun/jna/Pointer;)V', 'Changed Pointer[] conversion')
    require([o['opcode'] for o in constructor['ops']] == [
        42, 178, 43, 190, 4, 96, 104, 133, 183, 42, 43, 181, 3, 61, 28, 43, 190, 162, 42, 28,
        178, 104, 133, 43, 28, 50, 182, 132, 167, 42, 178, 43, 190, 104, 133, 1, 182, 177]
        and all(member(constructor, pc) == dict(Field=dict(owner='com/sun/jna/Native', name='POINTER_SIZE',
                                                           descriptor='I')) for pc in (1, 28, 46))
        and member(constructor, 10) == dict(Method=dict(owner=MEMORY, name='<init>',
                                                       descriptor='(J)V', interface=False))
        and member(constructor, 54) == dict(Method=dict(owner=ARRAY, name='setPointer',
                                                       descriptor='(JLcom/sun/jna/Pointer;)V', interface=False)),
        'Changed PointerArray allocation or terminator')
    original = dict(Field=dict(owner=ARRAY, name='original', descriptor='[Lcom/sun/jna/Pointer;'))
    require(member(constructor, 15) == member(readback, 3) == member(readback, 8) == original
            and [o['opcode'] for o in readback['ops']] == [42, 9, 42, 180, 3, 42, 180, 190, 182, 177]
            and member(readback, 12) == dict(Method=dict(owner=ARRAY, name='read',
                                                        descriptor='(J[Lcom/sun/jna/Pointer;II)V', interface=False)),
            'Changed output readback')


def qualify(index, query, reader, model, linked, selection, header, samples):
    require(index['verified'] and query['verified'] and reader['verified'] and not index['executed']
            and not index['execution_inferred'] and index['query_original'] == reader['query_original']
            and index['actual_build'] == linked['actual_build'] and index['actual_PE'] == linked['actual_PE']
            and sha256(header).hexdigest() == index['header']['digest']['sha256'], 'Unrelated Next inputs')
    slot = R.sdk_slot(header)
    require(re.search(rb'\bWBEM_S_TIMEDOUT\s*=\s*0x40004\b', header)
            and re.search(rb'\bWBEM_S_FALSE\s*=\s*1\b', header), 'Unexpected SDK enumeration statuses')
    layout = check_layout(model, linked)

    def method(source, owner, name, descriptor=None):
        group = source['classes'][owner]
        cls = group['cls']
        matches = [m for m in group['rows'] if m['selected'] and m['name'] == name
                   and (descriptor is None or m['descriptor'] == descriptor)]
        require(len(matches) == 1, 'Unexpected original overload for ' + name)
        m = matches[0]
        selected = selection['selected_methods'][str(m['uid'])]
        require(owner == cls['name'] and cls['origin']['loader'] == 'vanilla-application'
                and selected['class_id'] == cls['id'] and selected['source_sha256'] == cls['origin']['sha256']
                and selected['name'] == name and selected['descriptor'] == m['descriptor'],
                'Method does not match original selection')
        if owner in (ARRAY, FUNCTION, MEMORY):
            require(model['classes'][str(cls['id'])] == cls, 'Different method and layout sources')
        return m, {s['pc']: s['symbol'] for s in m['symbols']}

    enum, calls = method(query, R.Q.QUERY, 'enumerateProperties')
    fetch, _ = method(query, R.Q.ENUMERATOR, 'Next', R.NEXT)
    contract = R.check_next(fetch, slot)
    require(all(reader['contract'][k] == value for k, value in contract.items())
            and [(s['caller'], s['PC']) for s in index['edges']] ==
            [(enum['uid'], 105), (enum['uid'], 123), (fetch['uid'], 38)]
            and [s['label'] for s in index['edges']] == reader['labels']
            and [o['opcode'] for o in enum['ops'] if 17 <= o['pc'] <= 31] == [4, 189, 58, 187, 89, 3, 183, 58]
            and [o['operand'] for o in enum['ops'] if o['pc'] in (21, 31)] == [dict(Local=4), dict(Local=5)]
            and calls[18] == dict(Class=POINTER) and calls[23] == dict(Class=INT_REF)
            and calls[28]['Method'] == dict(owner=INT_REF, name='<init>', descriptor='(I)V', interface=False)
            and calls[123]['Method']['descriptor'] == R.NEXT, 'Unexpected WMI output arrays')
    convert, _ = method(index, FUNCTION, 'convertArgument')
    constructor, _ = method(index, ARRAY, '<init>')
    read, _ = method(index, ARRAY, 'read')
    check_conversion(convert, constructor, read)
    _, ref = method(index, 'com/sun/jna/ptr/ByReference', '<init>', '(I)V')
    _, to_native = method(index, 'com/sun/jna/PointerType', 'toNative')
    require(ref[5] == dict(Class=MEMORY) and ref[11]['Method']['owner'] == MEMORY
            and ref[14]['Method']['name'] == 'setPointer' and to_native[1]['Method']['name'] == 'getPointer',
            'Changed ByReference conversion')
    invoke, body = method(index, FUNCTION, 'invoke', '([Ljava/lang/Object;Ljava/lang/Class;ZI)Ljava/lang/Object;')
    _, wrapper = method(index, FUNCTION, 'invoke', '(Ljava/lang/reflect/Method;[Ljava/lang/Class;'
                        'Ljava/lang/Class;[Ljava/lang/Object;Ljava/util/Map;)Ljava/lang/Object;')
    require(wrapper[188]['Method']['descriptor'] == convert['descriptor']
            and wrapper[271]['Method']['descriptor'] == invoke['descriptor']
            and wrapper[405]['Method'] == dict(owner=FUNCTION + '$PostCallRead', name='read',
                                               descriptor='()V', interface=True)
            and body[200] == dict(Class='java/lang/Integer')
            and body[207] == dict(Field=dict(owner=FUNCTION, name='peer', descriptor='J'))
            and body[213] == dict(Method=dict(owner='com/sun/jna/Native', name='invokeInt',
                                             descriptor=INVOKE, interface=False))
            and [o['opcode'] for o in invoke['ops'] if 200 <= o['pc'] <= 216] ==
            [18, 166, 42, 42, 180, 21, 43, 184, 184]
            and sum(e['caller'] == invoke['uid'] and e['PC'] == 213 and e['end_PC'] == 216
                    and e['call_RVA'] > 0 and e['adapter_RVA'] > 0 for e in index['integer_calls']) == 1,
            'Different JNA call or post-call read')
    pids = set()
    for stop, obs, run in samples:
        require(stop['verified'] and obs['verified'] and run['verified'] and obs['main_called']
                and index['actual_build'] == stop['actual_build'] == obs['actual_build'] == run['actual_build']
                and index['actual_PE'] == stop['actual_PE'] == obs['actual_PE'] == run['actual_PE']
                and stop['original_Context'] == obs['original_Context'] ==
                dict(kind=20, UID=invoke['uid'], PC=200, depth=0)
                and not stop['diagnostic'] and not stop['target'] and run['natural_termination']
                and not run['timed_out'] and run['process_exit'] == obs['process_exit'] == 70
                and run['owned_PID'] > 0 and run['owned_PID'] not in pids
                and obs['wbem_query']['published'] == obs['enumerator_read']['tables'] ==
                obs['enumerator_read']['next_slots'] == obs['connection']['unsupported'] == 1
                and not obs['wbem_query']['hresult'], 'Unexpected JNA stop')
        pids.add(run['owned_PID'])
    require(len(pids) >= 2, 'Independent Next samples required')
    return dict(verified=True, actual_parent=index['actual_build'], actual_PE=index['actual_PE'],
                contract=contract, layout=layout, samples=len(pids), integer_caller=invoke['uid'],
                original=[row['uid'] for row in (enum, fetch, convert, constructor, read)],
                executed=False, full_game_ready=False)


def project(shared, entry, pointer, proof):
    layout = proof['layout']
    require(proof['verified'] and proof['samples'] >= 2 and proof['contract']['slot'] == R.SLOT
            and proof['contract']['count'] == 5 and proof['contract']['offset'] == 32
            and layout['peer'] == 16 and layout['size'] == 24 and layout['payload'] == 32,
            'Missing Next contract')
    dispatch = ' cmp DWORD PTR [rsi-20],6\n jne jqx_connect\n'
    drain = f' call {R.Q.DRAIN}\n call boom_jna_services_drain\n'
    checks = [dispatch, drain, R.KERNEL.read_text('utf8'), 'JWC_PEER EQU 0\n', 'JII_I32 EQU 0\n',
              f"JWC_POINTER TEXTEQU <boom_layout{layout['pointer']}>\n", 'JII_INTEGER TEXTEQU <boom_layout4556>\n',
              f"JWL_MEMORY TEXTEQU <boom_layout{layout['memory']}>\n", 'JII_ADDRESS EQU 8\n', 'JII_BYTES EQU 16\n',
              'JII_ARGS TEXTEQU <boom_t58257>\n', ' call ' + R.Q.SERVICE + '\n']
    symbol = 'boom_layout' + str(layout['array'])
    require(all(shared.count(c) == 1 for c in checks) and shared.endswith('\nEND\n')
            and SERVICE not in shared and DRAIN not in shared and symbol not in shared,
            'Changed enumerator owner or original layout')
    select = f""" cmp DWORD PTR [rsi-20],5
 jne jwn_query
 lock dec jwc_requests
 mov rcx,rbx
 mov rdx,rsi
 mov r8,rdi
 call {SERVICE}
 jmp jwc_return
jwn_query:
"""
    declarations = (f'EXTERN {symbol}:BYTE\nJWN_POINTER_ARRAY TEXTEQU <{symbol}>\n'
                    f"JWN_ARRAY_PEER EQU {layout['peer']}\nJWN_ARRAY_SIZE EQU {layout['size']}\n")
    shared = (shared[:-4].replace(dispatch, select + dispatch).replace(drain, f' call {DRAIN}\n' + drain)
              + declarations + KERNEL.read_text('utf8') + 'END\n')

    # The observer receives only the value the ordinary owner has already
    # loaded. It cannot change the ownership decision or handle a failed load.
    at = ' mov rax,[rsp+72]\n test rax,rax\n jnz jpl_value\n'
    require(pointer.count(at) == pointer.count('jpl_owned:\n') == 1 and READBACK not in pointer
            and pointer.index('jpl_owned:\n') < pointer.index(at), 'Unexpected pointer load')
    observe = f""" cmp DWORD PTR [{REPORT}+48],0
 je jpl_unobserved
 mov rcx,[rsp+40]
 mov rdx,[rsp+72]
 call {READBACK}
jpl_unobserved:
"""
    pointer = f'EXTERN {REPORT}:BYTE\nEXTERN {READBACK}:PROC\n' + pointer.replace(at, observe + at)

    begin, end = ' lea rcx,jqx_report_name\n', ' lea rcx,jrl_report_name\n'
    require(entry.count(begin) == entry.count(end) == 1 and REPORT not in entry
            and entry.endswith('\nEND\n'), 'Unexpected exit reporting')
    block = entry[entry.index(begin):entry.index(end)]
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1
            and block.count(',112\n') == 2 and block.count(' lea rdx,' + R.Q.REPORT + '\n') == 1,
            'Unexpected query report ABI')
    write = block.replace('jqx_report_name', 'jwn_report_name').replace(R.Q.REPORT, REPORT).replace(',112\n', ',128\n')
    units = ','.join(str(ord(c)) for c in REPORT_FILE)
    entry = (f'EXTERN {REPORT}:BYTE\n' + entry[:-4].replace(end, write + end)
             + f'.const\njwn_report_name WORD {units},0\nEND\n')
    return shared, entry, pointer


def decode(data, apartment, query, *, explicit=None):
    require(len(data) == 128, 'Wrong Next report size')
    words = struct.unpack('<32I', data)
    require(words[:4] == (0x4e574e4a, 1, 128, R.SLOT), 'Unexpected Next ABI')
    fields = ('magic abi size slot requests completed invalid unsupported calls created failed released live '
              'peak thread drain_thread hresult published borrowed returned span_errors cleanup_errors acquired '
              'retired targets arguments empty readbacks stage last_count timeouts inconsistent')
    r = dict(zip(fields.split(), words, strict=True))
    require(r['requests'] == r['completed'] + r['invalid'] + r['unsupported']
            and r['calls'] == r['completed'] + r['inconsistent'] and r['inconsistent'] <= r['unsupported']
            and r['completed'] == r['created'] + r['empty'] + r['failed']
            and r['readbacks'] <= r['published'] == r['created'] == r['released']
            and r['peak'] <= r['created'] and bool(r['peak']) == bool(r['created'])
            and not (r['live'] or r['cleanup_errors'])
            and r['calls'] <= r['acquired'] == r['retired'] == r['targets'] <= r['arguments'] <= r['requests']
            and 2 * r['calls'] <= r['borrowed'] == r['returned'] <= 2 * r['acquired']
            and r['span_errors'] <= min(r['acquired'], r['unsupported'])
            and r['stage'] <= 11 and (not r['stage'] or r['unsupported'] or r['invalid']),
            'Unbalanced Next ownership')
    if r['acquired']:
        require(apartment['initialized'] and apartment['closed'] and query['published'] and r['thread']
                and r['thread'] == apartment['owner'] == apartment['drain_thread'] ==
                query['thread'] != 0 and (query['thread'] == query['drain_thread']
                or (not query['drain_thread'] and query.get('explicit_releases') == query['released'])), 'Wrong enumerator thread')
    else:
        require(not r['thread'], 'Unexpected enumerator thread')
    released = explicit['rows'] if explicit else 0
    require(0 <= released <= r['readbacks'] and (not released or explicit['thread'] == r['thread'] != 0),
            'Wrong explicit release count or thread')
    if released:
        r['explicit_releases'] = released
    require(r['drain_thread'] == (r['thread'] if r['released'] > released else 0), 'Wrong result release thread')
    require(r['last_count'] <= min(1, r['created']) and r['timeouts'] <= r['calls'] - r['failed'],
            'Invalid Next count')
    if not r['calls']:
        require(not r['hresult'], 'HRESULT without a call')
    elif r['hresult'] & 0x80000000:
        require(r['failed'] and not r['last_count'], 'Failed call published a result')
    elif not r['inconsistent']:
        require((r['last_count'] or (r['hresult'] and r['empty']))
                and (r['hresult'] != TIMEOUT or r['timeouts']), 'Invalid Next return status')
    return r
