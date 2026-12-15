"""Match Java Unknown.Release to the owning Win64 locator's IUnknown slot."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('release_locator_read', Path(__file__).with_name('jna-locator-read.py'))
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
require = R.require
KERNEL = R.KERNEL.with_name('jna_locator_release.asm.inc')
UNKNOWN = R.L.WIN + 'COM/Unknown'
SIGNATURE = '(I[Ljava/lang/Object;)I'
REPORT = 'boom_jna_locator_release_report'
REPORT_FILE = 'boom-jna-locator-release.bin'
SERVICE = 'boom_jna_locator_release'
TARGET = 'boom_jna_locator_release_target'


def check_sites(release, invoke):
    call = release['original_ops']
    require(release['name'] == 'Release' and release['descriptor'] == '()I'
            and [op['opcode'] for op in call] == [42, 5, 4, 189, 89, 3, 42, 182, 83, 182, 172]
            and call[3]['operand'] == dict(Class='java/lang/Object') and call[7]['operand'] == dict(Method=dict(
                owner=UNKNOWN, name='getPointer', descriptor='()Lcom/sun/jna/Pointer;', interface=False))
            and call[9]['pc'] == 13 and call[9]['operand'] == dict(Method=dict(owner=UNKNOWN,
                name='_invokeNativeInt', descriptor=SIGNATURE, interface=False)),
            'Expected Unknown.Release with method index 2 and the single pointer argument')
    ops = invoke['original_ops']
    require(invoke['name'] == '_invokeNativeInt' and invoke['descriptor'] == SIGNATURE
            and [op['opcode'] for op in ops] == [42, 182, 9, 182, 78, 45, 27, 178, 104, 133, 182,
                                                 184, 58, 25, 44, 182, 172]
            and ops[1]['operand'] == dict(Method=dict(owner=R.INVOKER, name='getPointer',
                descriptor='()Lcom/sun/jna/Pointer;', interface=False))
            and ops[3]['operand'] == ops[10]['operand'] == dict(Method=R.READ)
            and [ops[i]['pc'] for i in [3, 10, 11, 15]] == [5, 16, 19, 27]
            and ops[7]['operand'] == dict(Field=dict(owner='com/sun/jna/Native', name='POINTER_SIZE', descriptor='I'))
            and ops[11]['operand'] == dict(Method=dict(owner='com/sun/jna/Function', name='getFunction',
                descriptor='(Lcom/sun/jna/Pointer;)Lcom/sun/jna/Function;', interface=False))
            and ops[12]['operand'] == ops[13]['operand'] == dict(Local=4)
            and ops[15]['operand'] == dict(Method=dict(owner='com/sun/jna/Function', name='invokeInt',
                descriptor='([Ljava/lang/Object;)I', interface=False)), 'Unexpected integer invocation path')
    return dict(caller=release['UID'], invoke=invoke['UID'], slot=2, offset=16, reads=[5, 16])


def qualify(index, selection, reader, header, stops):
    require(index['verified'] and not index['execution_inferred'] and reader['verified']
            and sha256(header).hexdigest() == reader['sdk_sha256'] and R.sdk_slot(header) == 3,
            'Expected the SDK locator table with IUnknown.Release before ConnectServer')

    def original(owner, name):
        cls = index['classes'][owner]
        rows = [m for m in cls['methods'].values() if m['name'] == name]
        require(len(rows) == 1, 'Expected one original release method')
        row = rows[0]
        require(row['selected'] and row['ClassID'] == cls['cls']['id'] and cls['cls']['name'] == owner
                and cls['cls']['origin']['loader'] == 'vanilla-application'
                and selection['selected_methods'][str(row['UID'])] == dict(class_id=row['ClassID'], name=name,
                    descriptor=row['descriptor'], source_sha256=cls['cls']['origin']['sha256'],
                    code_sha256=row['code_SHA256']), 'Changed original COM method')
        return row

    contract = check_sites(original(UNKNOWN, 'Release'), original(R.INVOKER, '_invokeNativeInt'))
    pids = set()
    require(len(stops) >= 2, 'Independent observed stops required')
    first = stops[0][0]
    for source, ob, run in stops:
        require(source['verified'] and ob['verified'] and run['verified']
                and first['actual_build'] == source['actual_build'] == ob['actual_build'] == run['actual_build']
                and first['actual_PE'] == source['actual_PE'] == ob['actual_PE'] == run['actual_PE']
                and run['natural_termination'] and not run['timed_out'] and run['process_exit'] == ob['process_exit'] == 70
                and run['owned_PID'] > 0 and run['owned_PID'] not in pids and ob['main_called']
                and source['original_Context'] == ob['original_Context'] ==
                dict(kind=20, PC=16, UID=contract['invoke'], depth=0)
                and source['caller']['member'] == R.READ and not source['target'] and not source['diagnostic']
                and ob['connection']['created'] == ob['locator']['released'] == ob['invoke_void']['nonnull'] == 1
                and ob['pointer_load']['unavailable'] == ob['locator_reads']['unknown'] == 1
                and ob['locator_reads']['tables'] == 2, 'Unexpected locator read stop')
        pids.add(run['owned_PID'])
    return dict(verified=True, actual_parent=first['actual_build'], actual_PE=first['actual_PE'],
                contract=contract, samples=len(pids), executed=False, full_game_ready=False)


def project(shared, entry, proof):
    require(proof['verified'] and proof['contract']['slot'] == 2 and proof['contract']['offset'] == 16
            and proof['contract']['reads'] == [5, 16] and proof['samples'] >= 2, 'Missing release contract')
    require(shared.count(R.KERNEL.read_text('utf8')) == 1 and shared.endswith('\nEND\n')
            and shared.count('JWC_PEER EQU 0\n') == 1 and shared.count(' call jwl_release_all\n') == 1
            and SERVICE not in shared, 'Unexpected locator owner')
    slot = ' lea rax,[r10+8*JLR_CONNECT_SLOT]\n'
    direct = (' cmp QWORD PTR [rdi+JII_LIBRARY],0\n jne jii_unknown\n lock dec jii_requests\n'
              ' mov rcx,rbx\n mov rdx,[rsi+24]\n mov r8,r14\n call boom_jna_wbem_invoke\n')
    require(shared.count(slot) == shared.count(direct) == 1, 'Expected checked locator and direct integer routes')
    read = """ lea rax,[r10+8*JRL_RELEASE_SLOT]
 cmp rbx,rax
 jne jrl_next_slot
 mov rax,[r10+8*JRL_RELEASE_SLOT]
 test rax,rax
 jz jlr_broken
 ; The release report owns this read. Preserve the original slot-3 ABI.
 lock dec jlr_requests
 lock inc jrl_reads
 jmp jlr_done
jrl_next_slot:
"""
    route = f""" mov rcx,r14
 call {TARGET}
 test eax,eax
 jz jrl_connect
 mov rcx,rbx
 mov rdx,[rsi+24]
 mov r8,r14
 call {SERVICE}
 jmp jii_done
jrl_connect:
"""
    shared = (shared[:-4].replace('JLR_CONNECT_SLOT EQU 3\n', 'JLR_CONNECT_SLOT EQU 3\nJRL_RELEASE_SLOT EQU 2\n')
              .replace(slot, read + slot).replace(direct, direct.replace(' mov rcx,rbx\n', route + ' mov rcx,rbx\n'))
              + KERNEL.read_text('utf8') + 'END\n')
    begin, end = ' lea rcx,jlr_report_name\n', ' lea rcx,jbv_report_name\n'
    require(entry.count(begin) == entry.count(end) == 1 and REPORT not in entry
            and entry.endswith('\nEND\n'), 'Unexpected exit reporting')
    block = entry[entry.index(begin):entry.index(end)]
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1
            and block.count(',48\n') == 2 and block.count(' lea rdx,' + R.REPORT + '\n') == 1, 'Wrong reader ABI')
    write = block.replace('jlr_report_name', 'jrl_report_name').replace(R.REPORT, REPORT).replace(',48\n', ',64\n')
    units = ','.join(str(ord(c)) for c in REPORT_FILE)
    entry = (f'EXTERN {REPORT}:BYTE\n' + entry[:-4].replace(end, write + end)
             + f'.const\njrl_report_name WORD {units},0\nEND\n')
    return shared, entry


def decode(data, raw_locator, apartment):
    """Combine two independent counters. Preserve actual drain counts and thread."""
    require(len(data) == 64 and len(raw_locator) == 96, 'Missing locator release reports')
    words = struct.unpack('<16I', data)
    require(words[:4] == (0x52574e4a, 1, 64, 2), 'Wrong Release ABI')
    names = ('magic abi size slot reads requests completed invalid unsupported released owner result '
             'heap_errors wrong_thread inactive mismatch')
    r = dict(zip(names.split(), words, strict=True))
    require(r['requests'] == r['completed'] + r['invalid'] + r['unsupported']
            and r['completed'] == r['released'] and not r['heap_errors']
            and r['wrong_thread'] + r['inactive'] + r['mismatch'] <= r['unsupported'], 'Invalid Release counts')
    if r['released']:
        require(r['owner'] and r['owner'] == apartment['owner'] == apartment['drain_thread']
                and apartment['closed'] and apartment['initialized'], 'Wrong release thread')
    else:
        require(not (r['owner'] or r['result']), 'Unexpected Release result')
    values = struct.unpack('<24I', raw_locator)
    require(values[:4] == (0x4c574e4a, 1, 96, 1), 'Wrong locator ABI')
    fields = ('magic abi size signatures requests completed invalid unsupported activations created failed '
              'released live peak thread drain_thread hresult published borrowed returned span_errors '
              'cleanup_errors guid_mismatch reserved')
    loc = dict(zip(fields.split(), values, strict=True))
    loc['drained'] = loc['released']
    loc['released'] += r['released']
    require(loc['requests'] == loc['completed'] + loc['invalid'] + loc['unsupported']
            and loc['completed'] == loc['activations'] == loc['created'] + loc['failed']
            and loc['created'] == loc['published'] == loc['released'] and loc['peak'] <= loc['created']
            and bool(loc['peak']) == bool(loc['created']) and not (loc['live'] or loc['cleanup_errors'] or loc['reserved'])
            and 3 * loc['activations'] <= loc['borrowed'] == loc['returned'] <= 3 * loc['requests']
            and loc['span_errors'] + loc['guid_mismatch'] <= loc['unsupported'], 'Unbalanced locator ownership')
    if loc['thread']:
        require(loc['requests'] and apartment['initialized'] and apartment['closed']
                and loc['thread'] == apartment['owner'] == apartment['drain_thread'], 'Wrong locator thread')
    else:
        require(not any(values[8:]), 'Unexpected locator activity')
    if loc['activations']:
        require(loc['failed'] if loc['hresult'] & 0x80000000 else loc['created'], 'Unexpected activation result')
    else:
        require(not loc['hresult'], 'HRESULT without activation')
    require(loc['drain_thread'] == (loc['thread'] if loc['drained'] else 0), 'Wrong actual cleanup thread')
    return r, loc
