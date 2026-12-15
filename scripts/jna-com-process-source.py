"""Route OSHI's original, process-local Ole32 call through the checked JNA owner."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('com_apartment', Path(__file__).with_name('jna-com-source.py'))
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
F, require, once = C.F, C.require, C.once
KERNEL = C.APARTMENT.with_name('jna_com_process.asm.inc')
REPORT = 'boom_jna_com_process_report'
REPORT_FILE = 'boom-jna-com-process.bin'
API = 'CoInitializeSecurity'
SIGNATURE = ('(Lcom/sun/jna/platform/win32/WinNT$SECURITY_DESCRIPTOR;ILcom/sun/jna/Pointer;'
             'Lcom/sun/jna/Pointer;IILcom/sun/jna/Pointer;ILcom/sun/jna/Pointer;)'
             'Lcom/sun/jna/platform/win32/WinNT$HRESULT;')
MEMBER = dict(owner=C.OLE, name=API, descriptor=SIGNATURE, interface=True)
VALUES = (None, -1, None, None, 0, 3, None, 0, None)
RPC_E_TOO_LATE = 0x80010119


def qualify(methods, classes, prior, apartment, observations):
    """Match an exact null/int call, including the OSHI producer and Ole32 declaration."""
    C.validate(apartment, prior)
    for name, proof in ((C.OLE, apartment['export']), (C.HELPER, apartment['helper'])):
        cls, blob = classes[name]
        require(cls['id'] == proof['class_id'] and cls['name'] == name
                and cls['origin']['loader'] == 'vanilla-application'
                and sha256(blob).hexdigest() == cls['origin']['sha256'], 'Wrong source identity')
    cls, blob = classes[C.OLE]
    ole = F.J.I.Source(blob)
    uid, method = F.S.L.M._unique(cls, ole, API, SIGNATURE)
    require(ole.name == C.OLE and cls['origin']['sha256'] == apartment['export']['class_sha256']
            and method['access'] == 0x401 and ole.code(method) is None, 'Wrong Ole32 declaration')
    cls, blob = classes[C.HELPER]
    source = F.J.I.Source(blob)
    caller, helper = F.S.L.M._unique(cls, source, 'initCOM', '()Z')
    body = source.code(helper)
    selected = methods[str(caller)]
    require(source.name == C.HELPER and selected['name'] == 'initCOM' and selected['descriptor'] == '()Z'
            and selected['class_id'] == cls['id'] and selected['source_sha256'] == cls['origin']['sha256']
            and selected['code_sha256'] == sha256(body['bytes']).hexdigest(), 'Wrong OSHI method')
    ops = list(F.J.I.stream(body['bytes']))
    sites = F.call_sites(source, body, 185, MEMBER)
    require(len(sites) == 1, 'Expected one Ole32 process call')
    site = sites[0]
    pos, = [i for i, op in enumerate(ops) if op['pc'] == site['PC']]
    require(pos >= 10 and ops[pos]['operand']['Interface']['count'] == 10, 'Different interface stack')
    receiver = ops[pos - 10]
    require(receiver['opcode'] == 178 and source.member(receiver['operand']['Constant']) ==
            dict(owner=C.OLE, name='INSTANCE', descriptor='L' + C.OLE + ';'), 'Different receiver')
    # Only aconst_null and iconst_m1 .. iconst_5 are admitted here.
    args = ops[pos - 9:pos]
    require(all(1 <= op['opcode'] <= 8 and op['next'] == op['pc'] + 1 for op in args),
            'Unsupported argument producer')
    values = [None if op['opcode'] == 1 else op['opcode'] - 3 for op in args]
    binding = dict(verified=True, original_native_binding_retained=True, platform_uid=uid, caller=caller,
                   helper=selected, site=site, values=values, observations=observations, native_executed=False)
    validate(binding, prior, apartment)
    return binding


def validate(binding, prior, apartment):
    C.validate(apartment, prior)
    observations = binding['observations']
    site = binding['site']
    require(binding['verified'] and binding['original_native_binding_retained']
            and binding['platform_uid'] != apartment['export']['UID']
            and binding['caller'] != apartment['helper']['UID']
            and binding['helper']['class_id'] == apartment['helper']['class_id']
            and site['opcode'] == 185 and site['member'] == MEMBER and site['constant'] > 0
            and site['PC'] >= 12 and tuple(binding['values']) == VALUES, 'Unsupported Ole32 process signature')
    require(len(observations) >= 2 and len({o['pid'] for o in observations}) == len(observations),
            'Expected independent observations')
    layout = prior['layout']
    types = [None if v is None else layout['classes']['INTEGER'] for v in VALUES]
    for obs in observations:
        request = obs['request']
        require(type(obs['pid']) is int and obs['pid'] > 0 and obs['same_startup_reports']
                and obs['invoke_int_same'] and obs['apartment_initialized']
                and request['original_method'] == apartment['native']['method']
                and request['library'].lower() == 'ole32' and request['function_name'] == API
                and request['passed_flags'] == request['stored_flags'] == 63
                and request['peer_matches'] and request['library_handle_present']
                and request['rejection_in_assembly_service'] and request['argument_array'] == layout['args']
                and request['argument_count'] == len(VALUES) and request['argument_types'] == types
                and request['integer_and_nulls'] == binding['values'], 'Different process request')


def project(previous, binding, prior, apartment):
    validate(binding, prior, apartment)
    header = 'option casemap:none\n'
    invoke = C.INVOKE.read_text('utf8')
    require(previous.startswith(header) and previous.endswith('\nEND\n') and REPORT not in previous
            and previous.count(C.APARTMENT.read_text('utf8')) == 1 and previous.count(invoke) == 1
            and previous.count(' call jsym_wait\n') == 1 and f'EXTERN {API}:' not in previous,
            'Expected the current COM owner')
    require(previous.count(f"JCO_OLE_INDEX EQU {F.S.L.MODULES.index(('Ole32', 'ole32')) + 1}\n") == 1
            and previous.count(f"JII_INTEGER TEXTEQU <boom_layout{prior['layout']['classes']['INTEGER']}>\n") == 1
            and previous.count(f"JII_ARGS TEXTEQU <boom_t{prior['layout']['args']}>\n") == 1
            and previous.count('JII_I32 EQU 0\n') == 1, 'Different Java shape or module')
    branch = ' cmp edx,JCO_LENGTH\n'
    change = once(invoke, branch, ' JCS_SELECT\n' + branch)
    value = previous.replace(invoke, KERNEL.read_text('utf8') + change)
    dispatch = ' inc jsl_busy\n JCO_DISPATCH\n JPQ_DISPATCH\n'
    value = once(value, dispatch, ' inc jsl_busy\n JCS_DISPATCH\n JCO_DISPATCH\n JPQ_DISPATCH\n')
    return header + f'EXTERN {API}:PROC\n' + value[len(header):]


def project_entry(previous):
    start = ' lea rcx,jco_report_name\n'
    end = ' jz vpe_io_failed\n'
    require(previous.count(start) == 1 and previous.endswith('\nEND\n')
            and previous.count(f' call {C.DRAIN}\n') == 2 and REPORT not in previous,
            'Unexpected COM report source')
    pos = previous.index(start)
    stop = previous.index(end, pos) + len(end)
    template = previous[pos:stop]
    require(template.count(' call WriteFile\n') == template.count(' call CloseHandle\n') == 1
            and template.count(',96\n') == 2 and template.count(f' lea rdx,{C.REPORT}\n') == 1,
            'Unexpected apartment report')
    write = template.replace('jco_report_name', 'jcs_report_name').replace(C.REPORT, REPORT)
    units = ','.join(str(ord(ch)) for ch in REPORT_FILE)
    return (f'EXTERN {REPORT}:BYTE\n' + previous[:stop] + write.replace(',96\n', ',64\n') + previous[stop:-4]
            + f'.const\njcs_report_name WORD {units},0\nEND\n')


def decode(data, apartment):
    require(len(data) == 64, 'Expected COM process report')
    values = struct.unpack('<16I', data)
    require(values[:4] == (0x50434e4a, 1, 64, 1), 'Wrong process report ABI')
    fields = ('magic abi size signatures requests completed invalid unsupported thread hresult '
              'services level impersonation capabilities failed too_late').split()
    r = dict(zip(fields, values, strict=True))
    require(r['requests'] == r['completed'] + r['invalid'] + r['unsupported']
            and r['too_late'] <= r['failed'] <= r['completed'], 'Different process call counts')
    if r['completed']:
        require(apartment['initialized'] and r['thread'] == apartment['owner'] == apartment['last_thread']
                and values[10:14] == (0xffffffff, 0, 3, 0)
                and (r['failed'] if r['hresult'] & 0x80000000 else r['completed'] > r['failed'])
                and (r['hresult'] != RPC_E_TOO_LATE or r['too_late']), 'Invalid process call result')
    else:
        require(not any(values[8:]), 'Unexpected process call data')
    return r
