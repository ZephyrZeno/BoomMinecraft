"""Compile the JNA WMI Get adapter only for a verified original request."""
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('row_reader', Path(__file__).with_name('jna-wbem-row-read.py'))
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
require = R.require
KERNEL = R.KERNEL.with_name('jna_wbem_property.asm.inc')
SERVICE = 'boom_jna_wbem_property'
DRAIN = 'boom_jna_wbem_properties_drain'
REPORT = SERVICE + '_report'
REPORT_FILE = 'boom-jna-wbem-property.bin'
LAYOUTS = {
    'Pointer': (26965, {'peer': 0}),
    'Memory': (26938, {'peer': 8, 'size': 16}),
    'Structure$AutoAllocated': (26974, {'peer': 8, 'size': 16}),
    'NativeString$StringMemory': (26963, {'peer': 16, 'size': 24}),
}


def check_layouts(classes):
    for name, (cid, offsets) in LAYOUTS.items():
        key = 'com/sun/jna/' + name
        record = classes[key]
        layout, cls = record['layout'], record['cls']
        require(layout['class_id'] == cls['id'] == cid and cls['name'] == key
                and layout['source_sha256'] == cls['origin']['sha256']
                and cls['origin']['loader'] == 'vanilla-application', 'Wrong layout provenance')
        for field, position in offsets.items():
            matches = [f for f in layout['candidate']['fields'] if f['member']['name'] == field]
            owner = 26965 if field == 'peer' else 26938
            require(len(matches) == 1 and matches[0]['member']['owner'] == owner and
                    matches[0]['member']['descriptor'] == 'J' and not matches[0]['reference']
                    and matches[0]['storage_bytes'] == 8 and matches[0]['offset'] == position,
                    'Changed pointer or length field')
    return {key: dict(id=cid, offsets=fields) for key, (cid, fields) in LAYOUTS.items()}


def qualify(request, inventory, contract, source, header, samples):
    require(request['verified'] and request['object_identity_observed'] and not request['property_call_executed']
            and not request['property_value_observed'] and request['linked']['verified']
            and inventory['verified'] and inventory['actual_build'] == request['actual_build']
            and inventory['actual_PE'] == request['actual_PE'] and inventory['stop'] == request['stop']
            and inventory['corroboration'] == request['corroboration'] and contract['verified']
            and source['verified'] and source['actual_parent'] == contract['actual_build']
            and source['actual_PE'] == contract['actual_PE'] and source['prior_edges'] == request['original'],
            'Missing linked WMI read')
    records = inventory['methods']
    layouts = check_layouts(records)
    row = records[R.ROW]['methods'][str(source['contract']['caller'])]
    check = R.check_get(row, R.sdk_slot(header))
    require(all(source['contract'][k] == v for k, v in check.items()) and row['selected']
            and row['code'] == contract['methods'][str(row['uid'])]['Code_hex'], 'Changed Get contract')
    query = records[R.QUERY]['methods']
    methods = [m for m in query.values() if m['name'] == 'enumerateProperties' and m['selected']]
    require(len(methods) == 1, 'Missing property caller')
    tail = [x for x in methods[0]['ops'] if 285 <= x['pc'] <= 294]
    require([x['opcode'] for x in tail] == [192, 3, 25, 25, 1, 182]
            and [x['operand'] for x in tail[2:4]] == [dict(Local=8), dict(Local=9)]
            and [s['symbol'] for s in methods[0]['symbols'] if s['pc'] in (285, 294)] ==
            [dict(Class='com/sun/jna/WString'), R._call(R.ROW, 'Get', R.GET)],
            'Expected WString, zero flags, result and type pointers, null flavor')
    fn = records['com/sun/jna/Function']['methods']
    integer = fn[str(inventory['context']['UID'])]
    converters = [m for m in fn.values() if m['selected'] and m['name'] == 'convertArgument']
    require(len(converters) == 1 and integer['selected'] and integer['name'] == 'invoke'
            and [s['symbol'] for s in integer['symbols'] if s['pc'] in (200, 213)] ==
            [dict(Class='java/lang/Integer'), R._call('com/sun/jna/Native', 'invokeInt',
             '(Lcom/sun/jna/Function;JI[Ljava/lang/Object;)I')], 'Wrong integer invocation')
    require([s['symbol'] for s in converters[0]['symbols'] if s['pc'] in (254, 324)] ==
            [R._call('com/sun/jna/' + kind, 'getPointer', '()Lcom/sun/jna/Pointer;')
             for kind in ('Structure', 'NativeString')], 'Wrong JNA conversion')
    pids = set()
    for obs, run in samples:
        reader, query = obs['wbem_row_read'], obs['wbem_query']
        require(obs['verified'] and run['natural_termination'] and not run['timed_out']
                and obs['actual_build'] == run['actual_build'] == request['actual_build']
                and obs['actual_PE'] == run['actual_PE'] == request['actual_PE']
                and obs['main_called'] and obs['original_Context'] == inventory['context']
                and reader['tables'] == reader['get_slots'] == 1 and not reader['rejected']
                and query['requests'] == 2 and query['calls'] == query['unsupported'] == query['stage'] == 1,
                'Expected a second six-argument request after the property lookup')
        pids.add(run['owned_PID'])
    require(len(pids) == len(samples) >= 2, 'Independent property observations required')
    return dict(verified=True, actual_parent=request['actual_build'], actual_PE=request['actual_PE'],
                contract=check, layouts=layouts, samples=len(samples), executed=False)


def project(shared, entry, proof):
    require(proof['verified'] and not proof['executed'] and proof['contract']['count'] == 6
            and proof['contract']['slot'] == R.SLOT and proof['contract']['offset'] == 32
            and proof['layouts'] == {key: dict(id=cid, offsets=f) for key, (cid, f) in LAYOUTS.items()},
            'Unverified property inputs')
    source = ('jwn_query:\n cmp DWORD PTR [rsi-20],6\n jne jqx_connect\n lock dec jwc_requests\n'
              ' mov rcx,rbx\n mov rdx,rsi\n mov r8,rdi\n call boom_jna_wbem_query\n jmp jwc_return\n')
    drain = ' mov jwn_drain_thread,eax\njwn_pop:\n'
    require(shared.count(source) == shared.count(drain) == 1 and SERVICE not in shared
            and shared.endswith('\nEND\n') and R.KERNEL.read_text('utf8') in shared,
            'Expected the owned result reader and six-argument route')
    # The query has a non-null enumerator output in element five. Get has
    # a null flavor pointer. The kernel still checks both This and its target.
    split = (' cmp QWORD PTR [rsi-16],48\n jne jwg_query\n cmp QWORD PTR [rsi+40],0\n jne jwg_query\n'
             ' cmp jwn_live,0\n je jwg_query\n call ' + SERVICE + '\n jmp jwc_return\njwg_query:\n')
    projected = source.replace(' call boom_jna_wbem_query\n', split + ' call boom_jna_wbem_query\n')
    release = drain.replace('jwn_pop:', ' call ' + DRAIN + '\njwn_pop:')
    shared = shared[:-4].replace(source, projected).replace(drain, release) + KERNEL.read_text('utf8') + 'END\n'
    start, end = ' lea rcx,jwn_report_name\n', ' lea rcx,jrl_report_name\n'
    require(entry.count(start) == entry.count(end) == 1 and entry.index(start) < entry.index(end)
            and REPORT not in entry and entry.endswith('\nEND\n'), 'Unexpected property report placement')
    block = entry[entry.index(start):entry.index(end)]
    prior = 'boom_jna_wbem_next_report'
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1
            and block.count(' mov r8d,128\n') == block.count(' cmp DWORD PTR [boom_vm_entry_written],128\n') == 1
            and block.count(' lea rdx,' + prior + '\n') == 1,
            'Changed result report ABI')
    write = block.replace('jwn_report_name', 'jwg_report_name').replace(prior, REPORT)
    units = ','.join(str(ord(c)) for c in REPORT_FILE)
    entry = (f'EXTERN {REPORT}:BYTE\n' + entry[:-4].replace(end, write + end)
             + f'.const\njwg_report_name WORD {units},0\nEND\n')
    return shared, entry


def decode(data, com, rows, reader, *, explicit=None):
    require(len(data) == 128, 'Wrong WMI Get report size')
    words = struct.unpack('<32I', data)
    require(words[:4] == (0x47574e4a, 1, 128, R.SLOT), 'Wrong property reader ABI')
    fields = ('magic abi size slot requests completed invalid unsupported calls created failed cleared live '
              'peak thread drain_thread hresult published borrowed returned span_errors cleanup_errors '
              'acquired retired targets arguments names stage vartype cimtype clear_status discarded')
    r = dict(zip(fields.split(), words, strict=True))
    require(r['requests'] == r['completed'] + r['invalid'] + r['unsupported']
            and r['calls'] == r['completed'] == r['created'] + r['failed']
            and r['created'] == r['published'] == r['cleared'] and r['peak'] <= r['created']
            and bool(r['peak']) == bool(r['created']) and not (r['live'] or r['cleanup_errors'])
            and r['calls'] <= r['names'] <= r['acquired'] == r['retired'] == r['targets']
            <= r['arguments'] <= r['requests'] and r['failed'] <= r['discarded'] <= r['acquired']
            and 3 * r['names'] <= r['borrowed'] == r['returned'] <= 3 * r['acquired']
            and r['span_errors'] <= min(r['acquired'], r['unsupported'])
            and r['stage'] <= 14 and (not r['stage'] or r['invalid'] or r['unsupported']),
            'Unbalanced Get calls, memory or output ownership')
    if r['acquired']:
        require(com['initialized'] and com['closed'] and reader['get_slots'] and rows['readbacks']
                and r['thread'] == reader['thread'] == com['owner'] == com['drain_thread'] ==
                rows['thread'] != 0 and (rows['thread'] == rows['drain_thread']
                or (not rows['drain_thread'] and rows.get('explicit_releases') == rows['released'])), 'Wrong apartment for property call')
    else:
        require(not r['thread'], 'Unexpected property thread')
    cleared = explicit['cleared'] if explicit else 0
    require(0 <= cleared <= r['cleared'] and (not cleared or explicit['thread'] == r['thread'] != 0),
            'Explicit clear count or thread differs from property owner')
    if cleared:
        r['explicit_clears'] = cleared
    require(r['drain_thread'] == (r['thread'] if r['cleared'] > cleared else 0)
            and (r['created'] or not (r['vartype'] or r['cimtype'] or r['clear_status']))
            and r['vartype'] <= 65535 and not r['clear_status'] & 0x80000000,
            'Invalid property cleanup')
    require((not r['calls'] and not r['hresult']) or
            (r['failed'] if r['hresult'] & 0x80000000 else r['created']), 'Wrong property HRESULT')
    return r
