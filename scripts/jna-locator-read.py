"""Join the original COMInvoker reads to a live, thread-owned IWbemLocator."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import re
import struct


def load(name):
    spec = importlib.util.spec_from_file_location('locator_read_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


L = load('jna-wbem-locator')
P = load('jna-pointer-load')
require = L.require
KERNEL = L.KERNEL.with_name('jna_locator_read.asm.inc')
SERVICE = 'boom_jna_locator_read'
REPORT = 'boom_jna_locator_read_report'
REPORT_FILE = 'boom-jna-locator-read.bin'
INVOKER = L.WIN + 'COM/COMInvoker'
INVOKE = '(I[Ljava/lang/Object;Ljava/lang/Class;)Ljava/lang/Object;'
POINTER = 'com/sun/jna/Pointer'
READ = dict(owner=POINTER, name='getPointer', descriptor='(J)Lcom/sun/jna/Pointer;', interface=False)
BSTR = 'L' + L.WIN + 'WTypes$BSTR;'
CONNECT = ('(' + BSTR * 4 + 'I' + BSTR + 'L' + L.WIN + 'COM/Wbemcli$IWbemContext;'
           'Lcom/sun/jna/ptr/PointerByReference;)L' + L.WIN + 'WinNT$HRESULT;')


def sdk_slot(header):
    """Require the C vtable in the matching SDK, including the inherited IUnknown prefix."""
    bodies = re.findall(rb'typedef\s+struct\s+IWbemLocatorVtbl\s*\{(.*?)\}\s*IWbemLocatorVtbl\s*;', header, re.S)
    require(len(bodies) == 1, 'Unique IWbemLocator vtable declaration required')
    body = re.sub(rb'/\*.*?\*/|//[^\r\n]*', b'', bodies[0], flags=re.S)
    methods = re.findall(rb'(\w+)\s*\(\s*STDMETHODCALLTYPE\s*\*\s*(\w+)\s*\)', body)
    require(methods == [(b'HRESULT', b'QueryInterface'), (b'ULONG', b'AddRef'),
                        (b'ULONG', b'Release'), (b'HRESULT', b'ConnectServer')]
            and body.count(b';') == len(methods), 'Unexpected IWbemLocator slot order')
    return len(methods) - 1


def check_sites(invoke, connect, slot):
    require(invoke['selected'] and invoke['name'] == '_invokeNativeObject' and invoke['descriptor'] == INVOKE
            and connect['selected'] and connect['name'] == 'ConnectServer' and connect['descriptor'] == CONNECT,
            'Expected the selected COM object invocation and locator overload')
    ops = invoke['original_ops']
    require([(o['pc'], o['opcode']) for o in ops[:11]] == [
        (0, 42), (1, 182), (4, 9), (5, 182), (8, 58), (10, 25),
        (12, 27), (13, 178), (16, 104), (17, 133), (18, 182)],
        'Expected two pointer reads with zero and index times pointer size')
    require(ops[1]['operand'] == dict(Method=dict(owner=INVOKER, name='getPointer',
                descriptor='()Lcom/sun/jna/Pointer;', interface=False))
            and ops[3]['operand'] == ops[10]['operand'] == dict(Method=READ)
            and ops[4]['operand'] == ops[5]['operand'] == dict(Local=4)
            and ops[6]['operand'] == dict(Local=1)
            and ops[7]['operand'] == dict(Field=dict(owner='com/sun/jna/Native',
                                                     name='POINTER_SIZE', descriptor='I')),
            'Wrong COM member, local, or slot multiplier')
    calls = connect['original_ops']
    require(slot == 3 and [(o['pc'], o['opcode']) for o in calls[:4]] ==
            [(0, 42), (1, 3 + slot), (2, 16), (4, 189)]
            and calls[2]['operand'] == dict(Immediate=9)
            and calls[3]['operand'] == dict(Class='java/lang/Object')
            and [o['pc'] for o in calls if o['opcode'] == 182 and o['operand'] == dict(Method=dict(
                owner=L.LOCATOR, name='_invokeNativeObject', descriptor=INVOKE, interface=False))] == [59],
            'Unexpected locator method index or argument vector')
    return dict(slot=slot, width=8, offset=slot * 8, caller=connect['UID'], invoke=invoke['UID'],
                reads=[ops[3]['pc'], ops[10]['pc']])


def qualify(index, selection, locator, pointer, header, observations):
    require(index['verified'] and not index['execution_inferred'] and locator['verified'] and pointer['verified'],
            'Original Java and native ownership evidence required')
    slot = sdk_slot(header)

    def selected(name, method, descriptor):
        cls = index['classes'][name]
        methods = [r for r in cls['methods'].values() if r['name'] == method and r['descriptor'] == descriptor]
        require(len(methods) == 1, 'Ambiguous original COM method')
        row = methods[0]
        actual = selection['selected_methods'][str(row['UID'])]
        require(row['ClassID'] == cls['cls']['id'] and cls['cls']['name'] == name
                and cls['cls']['origin']['loader'] == 'vanilla-application'
                and actual == dict(class_id=row['ClassID'], name=method, descriptor=descriptor,
                    source_sha256=cls['cls']['origin']['sha256'], code_sha256=row['code_SHA256']),
                'COM Code selection differs')
        return row

    invoke = selected(INVOKER, '_invokeNativeObject', INVOKE)
    connect = selected(L.LOCATOR, 'ConnectServer', CONNECT)
    read = selected(POINTER, READ['name'], READ['descriptor'])
    contract = check_sites(invoke, connect, slot)
    native, = pointer['entries']
    require(native['name'] == '_getPointer' and native['descriptor'] == '(J)J'
            and locator['ids'][L.LOCATOR] == connect['ClassID'] and pointer['pointer']['UID'] == read['UID']
            and locator['ids'][POINTER] == read['ClassID'] and len(observations) >= 2,
            'Pointer reader and COM locator must agree')
    pids = set()
    for ob, run in observations:
        pid = run['owned_PID']
        require(ob['verified'] and run['verified'] and run['natural_termination'] and not run['timed_out']
                and ob['actual_build'] == run['actual_build'] == index['actual_build']
                and ob['actual_PE'] == run['actual_PE'] == index['actual_PE']
                and pid > 0 and pid not in pids and run['process_exit'] == ob['process_exit'] == 70
                and ob['main_called'] and ob['original_Context'] == dict(kind=20, UID=invoke['UID'], PC=5, depth=0)
                and ob['locator']['published'] == ob['locator']['released'] == 1
                and ob['pointer_load'] == dict(nonzero=1, null=0, invalid=0, unavailable=1),
                'Expected matching independent COM read stops')
        pids.add(pid)
    return dict(verified=True, contract=contract, sdk_sha256=sha256(header).hexdigest(),
                actual_parent=index['actual_build'], actual_PE=index['actual_PE'], observed_processes=len(pids),
                native=native['method'], pointer=read['UID'], executed=False, full_game_ready=False)


def project(shared, reader, entry, binding):
    contract = binding['contract']
    require(binding['verified'] and contract['slot'] == 3 and contract['width'] == 8 and contract['offset'] == 24
            and contract['reads'] == [5, 18] and binding['observed_processes'] >= 2,
            'Missing original slot contract')
    require(shared.endswith('\nEND\n') and shared.count(L.KERNEL.read_text('utf8')) == 1
            and shared.count(' call jwl_release_all\n') == 1 and SERVICE not in shared
            and reader.count(P.KERNEL.read_text('utf8')) == 1 and SERVICE not in reader
            and reader.startswith('option casemap:none\n'), 'Unexpected locator or pointer owner')
    shared = (shared[:-4] + f"JLR_CONNECT_SLOT EQU {contract['slot']}\n"
              + KERNEL.read_text('utf8') + 'END\n')
    original = ' call boom_native_memory_service\n test eax,eax\n jnz jpl_unavailable_path\n'
    require(reader.count(original) == 1, 'Expected a single typed load')
    replacement = f""" call boom_native_memory_service
 test eax,eax
 jz jpl_owned
 ; Only nm_find_range's miss (1) permits a different owner. Preserve
 ; bounds, busy, stale-allocation and closed-owner failures.
 cmp eax,1
 jne jpl_unavailable_path
 cmp DWORD PTR [rsp+108],1
 jne jpl_unavailable_path
 mov rcx,[rsp+40]
 call {SERVICE}
 test rax,rax
 jz jpl_unavailable_path
 jmp jpl_value
jpl_owned:
"""
    reader = reader.replace(original, replacement).replace(
        'option casemap:none\n', f'option casemap:none\nEXTERN {SERVICE}:PROC\n', 1)
    start, end = ' lea rcx,jws_report_name\n', ' lea rcx,jbp_report_name\n'
    require(entry.count(start) == entry.count(end) == 1 and REPORT not in entry and entry.endswith('\nEND\n'),
            'Missing report owner')
    block = entry[entry.index(start):entry.index(end)]
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1
            and block.count(',48\n') == 2 and block.count(' lea rdx,boom_jna_wide_store_report\n') == 1,
            'Unexpected report size')
    write = block.replace('jws_report_name', 'jlr_report_name').replace('boom_jna_wide_store_report', REPORT)
    name = ','.join(str(ord(ch)) for ch in REPORT_FILE)
    entry = (f'EXTERN {REPORT}:BYTE\n' + entry[:-4].replace(end, write + end)
             + f'.const\njlr_report_name WORD {name},0\nEND\n')
    return shared, reader, entry


def decode(data):
    require(len(data) == 48, 'Expected a locator pointer report')
    words = struct.unpack('<12I', data)
    require(words[:4] == (0x524c4e4a, 1, 48, 3), 'Invalid locator pointer ABI')
    names = 'magic abi size slot requests tables methods rejected wrong_owner inactive inconsistent unknown'
    result = dict(zip(names.split(), words, strict=True))
    require(result['requests'] == sum(result[k] for k in ('tables', 'methods', 'rejected'))
            and result['rejected'] == sum(words[8:]), 'Inconsistent locator read counts')
    return result
