"""Bind the original WbemcliUtil call to a local, owned IWbemServices reference."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('blanket_com', Path(__file__).with_name('jna-com-process-source.py'))
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
F, require, once = B.F, B.require, B.once
KERNEL = B.KERNEL.with_name('jna_proxy_blanket.asm.inc')
SERVICE = 'boom_jna_proxy_blanket'
REPORT = SERVICE + '_report'
REPORT_FILE = 'boom-jna-proxy-blanket.bin'
API = 'CoSetProxyBlanket'
WIN = B.C.OLE.rsplit('/', 1)[0] + '/'
HELPER = WIN + 'COM/WbemcliUtil'
WBEM = WIN + 'COM/Wbemcli$IWbem'
CALLER = '(Ljava/lang/String;)L' + WBEM + 'Services;'
SIGNATURE = (f'(L{WIN}COM/Unknown;IIL{WIN}WTypes$LPOLESTR;IILcom/sun/jna/Pointer;I)'
             f'L{WIN}WinNT$HRESULT;')
MEMBER = dict(owner=B.C.OLE, name=API, descriptor=SIGNATURE, interface=True)
POLICY = [10, 0, None, 3, 3, None, 0]


def arguments(ops, source):
    """Require the service returned by ConnectServer and the original constant policy."""
    group = [o for o in ops if 26 <= o['pc'] <= 47]
    require([o['pc'] for o in group] == [26, 29, 30, 31, 34, 35, 38, 39, 41, 42, 43, 44, 45, 46, 47]
            and [o['opcode'] for o in group] == [182, 77, 43, 182, 87, 178, 44, 16, 3, 1, 6, 6, 1, 3, 185],
            'Changed original service or argument producer')
    connect = source.member(group[0]['operand']['Constant'])
    require(connect['owner'] == WBEM + 'Locator' and connect['name'] == 'ConnectServer'
            and connect['descriptor'].endswith(')L' + WBEM + 'Services;') and not connect['interface']
            and group[1]['operand'] == group[6]['operand'] == dict(Local=2)
            and source.member(group[3]['operand']['Constant']) ==
            dict(owner=WBEM + 'Locator', name='Release', descriptor='()I', interface=False)
            and source.member(group[5]['operand']['Constant']) ==
            dict(owner=B.C.OLE, name='INSTANCE', descriptor='L' + B.C.OLE + ';'), 'Changed receiver')
    interface = group[-1]['operand']['Interface']
    require(group[7]['operand'] == dict(Immediate=10) and group[-1]['next'] == 52
            and interface['count'] == 9 and source.member(interface['constant']) == MEMBER,
            'Changed Ole32 call')
    return dict(pc=47, end=52, cp=interface['constant'], service_local=2, policy=list(POLICY))


def qualify(methods, classes, sites, links, samples):
    def original(owner, name, signature):
        cls, blob = classes[owner]
        raw = F.J.I.Source(blob)
        require(cls['name'] == raw.name == owner and cls['origin']['loader'] == 'vanilla-application'
                and cls['origin']['sha256'] == sha256(blob).hexdigest(), 'Wrong original class')
        uid, method = F.S.L.M._unique(cls, raw, name, signature)
        return uid, cls, raw, method

    declaration, _, ole, method = original(B.C.OLE, API, SIGNATURE)
    require(method['access'] == 0x401 and ole.code(method) is None, 'Wrong Ole32 declaration')
    uid, cls, raw, method = original(HELPER, 'connectServer', CALLER)
    code = raw.code(method)['bytes']
    selected = methods[str(uid)]
    require(selected == dict(class_id=cls['id'], name='connectServer', descriptor=CALLER,
            source_sha256=cls['origin']['sha256'], code_sha256=sha256(code).hexdigest()),
            'Changed WbemcliUtil.connectServer')
    contract = arguments(F.J.I.stream(code), raw)
    pc, cp = contract['pc'], contract['cp']
    label = f"boom_batch_call_{cls['id']}_{cp}_185"
    require(sites['verified'] and links['verified'] and not sites['execution_inferred']
            and not links['execution_inferred'] and sites['actual_build'] == links['actual_build']
            and sites['actual_PE'] == links['actual_PE']
            and dict(uid=uid, method=selected, pc=pc, cp=cp, member=MEMBER) in sites['original_calls']
            and sum(edge['caller'] == uid and edge['PC'] == pc and edge['end_PC'] == contract['end']
                    and edge['label'] == label and edge['call_RVA'] > 0 and edge['adapter_RVA'] > 0
                    for edge in links['edges']) == 1, 'Missing original linked WMI call')
    # A Java context at an ldc instruction is only a candidate. Confirm
    # runtime identity exclusively at the checked native dispatch.
    pids = set()
    for stop, obs, run in samples:
        require(stop['verified'] and obs['verified'] and run['verified'] and obs['main_called']
                and sites['actual_build'] == stop['actual_build'] == obs['actual_build'] == run['actual_build']
                and sites['actual_PE'] == stop['actual_PE'] == obs['actual_PE'] == run['actual_PE']
                and run['owned_PID'] > 0 and run['owned_PID'] not in pids and run['natural_termination']
                and not run['timed_out'] and run['process_exit'] == obs['process_exit'] == 70
                and stop['original_Context'] == obs['original_Context'] and stop['caller']['operation']['opcode'] == 18
                and not stop['diagnostic'] and not stop['target'] and obs['version']['unsupported'] == 1
                and obs['connection']['created'] == obs['locator_release']['released'] == 1,
                'Unexpected native frontier')
        pids.add(run['owned_PID'])
    require(len(pids) >= 2, 'Independent original runs required')
    return dict(verified=True, actual_parent=sites['actual_build'], actual_PE=sites['actual_PE'],
                caller=uid, label=label, platform_uid=declaration, contract=contract,
                samples=len(pids), executed=False, full_game_ready=False)


def project(shared, entry, proof):
    require(proof['verified'] and proof['contract']['policy'] == POLICY
            and proof['contract']['service_local'] == 2 and proof['samples'] >= 2, 'Missing original policy')
    required = [B.KERNEL.read_text('utf8'), 'JWC_PEER EQU 0', 'JII_I32 EQU 0',
                'JWC_POINTER TEXTEQU <boom_layout26965>', 'JII_INTEGER TEXTEQU <boom_layout4556>',
                'JII_ARGS TEXTEQU <boom_t58257>', 'JCO_OLE_INDEX EQU 10', 'jwc_head QWORD 0',
                ' call boom_jna_services_drain\n', ' call jsym_wait\n']
    require(shared.startswith('option casemap:none\n') and shared.endswith('\nEND\n')
            and API not in shared and SERVICE not in shared and all(shared.count(s) == 1 for s in required),
            'Different Ole32 module, service owner or Java layout')
    kernel = KERNEL.read_text('utf8')
    body = kernel.index('; The registered reader')
    shared = once(shared, 'JCO_SELECT MACRO\n', kernel[:body] + 'JCO_SELECT MACRO\n')
    shared = once(shared, ' JWL_SELECT\n JCS_SELECT\n', ' JPB_SELECT\n JWL_SELECT\n JCS_SELECT\n')
    dispatch = ' JWL_DISPATCH\n JCS_DISPATCH\n JCO_DISPATCH\n'
    shared = once(shared, dispatch, ' JPB_DISPATCH\n' + dispatch)
    shared = once(shared, 'option casemap:none\n', f'option casemap:none\nEXTERN {API}:PROC\n')
    shared = shared[:-4] + kernel[body:] + 'END\n'

    begin, end = ' lea rcx,jrl_report_name\n', ' lea rcx,jbv_report_name\n'
    old = 'boom_jna_locator_release_report'
    require(entry.count(begin) == entry.count(end) == 1 and REPORT not in entry
            and entry.endswith('\nEND\n'), 'Unexpected exit reporting')
    block = entry[entry.index(begin):entry.index(end)]
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1
            and block.count(',64\n') == 2 and block.count(' lea rdx,' + old + '\n') == 1, 'Wrong release ABI')
    write = block.replace('jrl_report_name', 'jpb_report_name').replace(old, REPORT).replace(',64\n', ',80\n')
    units = ','.join(str(ord(c)) for c in REPORT_FILE)
    entry = (f'EXTERN {REPORT}:BYTE\n' + entry[:-4].replace(end, write + end)
             + f'.const\njpb_report_name WORD {units},0\nEND\n')
    return shared, entry


def decode(data, apartment, connection):
    require(len(data) == 80, 'Missing proxy report')
    words = struct.unpack('<20I', data)
    require(words[:4] == (0x42504e4a, 1, 80, 1), 'Wrong proxy ABI')
    fields = ('magic abi size signatures requests completed invalid unsupported thread hresult '
              'authn authz level impersonation capabilities failed exports owned rejected_at null_pairs')
    v = dict(zip(fields.split(), words, strict=True))
    rejected = v['invalid'] + v['unsupported']
    require(v['requests'] == v['completed'] + rejected
            and v['failed'] <= v['completed'] <= v['owned'] <= v['null_pairs'] <= v['exports'] <= v['requests']
            and (v['rejected_at'] in (1, 2, 3, 4, 5, 6, 7, 9, 10, 12, 13, 15) if rejected
                 else v['rejected_at'] == 0 and v['exports'] == v['completed']), 'Unbalanced proxy report')
    if v['completed']:
        require(v['thread'] and v['thread'] == apartment['owner'] == apartment['drain_thread'] == connection['thread']
                and apartment['initialized'] and apartment['closed'] and connection['created']
                and list(words[10:15]) == [x for x in POLICY if x is not None]
                and (v['failed'] if v['hresult'] & 0x80000000 else v['completed'] > v['failed']),
                'Wrong service owner, policy or HRESULT')
    else:
        require(not any(words[8:16]), 'Proxy result without a native call')
    return v
