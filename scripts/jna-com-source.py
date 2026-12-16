"""Qualify the original OSHI -> JNA COM call and extend the assembly owner."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('com_query_owner', Path(__file__).with_name('jna-processor-query-runtime.py'))
Q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(Q)
F, require, once = Q.F, Q.require, Q.replace_once
APARTMENT = F.KERNEL.with_name('jna_com_apartment.asm.inc')
INVOKE = F.KERNEL.with_name('jna_com_invoke.asm.inc')
REPORT = 'boom_jna_com_report'
REPORT_FILE = 'boom-jna-com.bin'
DRAIN = 'boom_jna_com_drain'
OLE = 'com/sun/jna/platform/win32/Ole32'
API = 'CoInitializeEx'
SIGNATURE = '(Lcom/sun/jna/Pointer;I)Lcom/sun/jna/platform/win32/WinNT$HRESULT;'
HELPER = 'oshi/util/platform/windows/WmiQueryHandler'
MEMBER = dict(owner=OLE, name=API, descriptor=SIGNATURE, interface=True)
IMPORTS = (API, 'CoUninitialize')


def qualify(selection, prior, classes, samples):
    """Read each method from its source class and bind to the selected IDs."""
    row = F.validate(prior)
    selected = selection['selected_runtime_provider_natives'][str(row['method'])]
    require(selected['family'] == 'jna_invoke_int' and all(selected[k] == v for k, v in row.items()),
            'Unexpected native provider')
    require(prior['platform']['digest']['sha256'] == F.S.L.PLATFORM, 'Different platform JAR')

    def method(name, member, descriptor):
        cls, blob = classes[name]
        source = F.J.I.Source(blob)
        origin = cls['origin']
        require(source.name == cls['name'] == name and origin['loader'] == 'vanilla-application'
                and sha256(blob).hexdigest() == origin['sha256'], 'Wrong original class')
        uid, entry = F.S.L.M._unique(cls, source, member, descriptor)
        return cls, uid, entry, source

    cls, uid, entry, source = method(OLE, API, SIGNATURE)
    require(entry['access'] == 0x401 and source.code(entry) is None and
            cls['origin']['source_id'].endswith('/jna-platform/5.14.0/jna-platform-5.14.0.jar'),
            'Wrong original Ole32 interface')
    export = dict(UID=uid, class_id=cls['id'], class_sha256=cls['origin']['sha256'], member=MEMBER)
    cls, uid, entry, source = method(HELPER, 'initCOM', '(I)Z')
    java = selection['selected_methods'][str(uid)]
    body = source.code(entry)
    require(java['class_id'] == cls['id'] and java['source_sha256'] == cls['origin']['sha256']
            and java['code_sha256'] == sha256(body['bytes']).hexdigest(), 'Different selected helper')
    sites = F.call_sites(source, body, 185, MEMBER)
    require(len(sites) == 1 and body['bytes'][sites[0]['PC'] - 2:sites[0]['PC']] == b'\x01\x1b'
            and not (entry['access'] & 8), 'Expected null and the instance method int parameter')
    helper = dict(UID=uid, class_id=cls['id'], site=sites[0], code_sha256=java['code_sha256'])
    binding = dict(verified=True, original_native_binding_retained=True, native=row,
                   export=export, helper=helper, samples=samples, native_executed=False)
    validate(binding, prior)
    return binding


def validate(binding, prior):
    row = F.validate(prior)
    helper, export = binding['helper'], binding['export']
    site = helper['site']
    require(binding['verified'] and binding['original_native_binding_retained'] and binding['native'] == row
            and export['member'] == site['member'] == MEMBER and site['opcode'] == 185
            and site['constant'] > 0 and site['PC'] >= 2 and helper['UID'] != export['UID']
            and len(bytes.fromhex(helper['code_sha256'])) == len(bytes.fromhex(export['class_sha256'])) == 32,
            'Different original COM call')
    samples = binding['samples']
    require(len(samples) >= 2 and len({r['pid'] for r in samples}) == len(samples)
            and all(type(r['pid']) is int and r['pid'] > 0 and r['same_startup_reports'] is True
                    and r['request'] == samples[0]['request'] for r in samples),
            'Independent matching observations required')
    req = samples[0]['request']
    layout = prior['layout']
    require(req['original_method'] == row['method'] and req['function_name'] == API
            and req['library'].lower() == 'ole32' and req['passed_flags'] == req['stored_flags'] == 63
            and req['peer_matches'] and req['library_handle_present'] and req['rejection_in_assembly_service']
            and req['argument_array'] == layout['args'] and req['argument_count'] == 2
            and req['argument_types'] == [None, layout['classes']['INTEGER']], 'Different COM request')


def project(previous, binding, prior):
    validate(binding, prior)
    header = 'option casemap:none\n'
    core = Q.query_dispatch(F.KERNEL.read_text('utf8'))
    require(previous.startswith(header) and previous.endswith('\nEND\n') and previous.count(core) == 1
            and previous.count(' call jsym_wait\n') == 1 and 'EXTERN GetCurrentThreadId:PROC\n' in previous
            and REPORT not in previous and 'JCO_SELECT' not in previous, 'Unexpected invokeInt owner')
    layout = prior['layout']
    for key, symbol in dict({k: f'boom_layout{v}' for k, v in layout['classes'].items()},
                            ARGS=f"boom_t{layout['args']}").items():
        require(previous.count(f'JII_{key} TEXTEQU <{symbol}>\n') == 1, 'Different Java type')
    for key, offset in layout['offsets'].items():
        require(previous.count(f'JII_{key} EQU {offset}\n') == 1, 'Different Java field')
    ole = F.S.L.MODULES.index(('Ole32', 'ole32')) + 1
    extra = ''
    for name in IMPORTS:
        line = f'EXTERN {name}:PROC\n'
        if f'EXTERN {name}:' in previous:
            require(previous.count(line) == 1, 'Conflicting COM import')
        else:
            extra += line
    dispatch = once(core, ' cmp eax,JII_KERNEL_INDEX\n', ' JCO_SELECT\n cmp eax,JII_KERNEL_INDEX\n')
    dispatch = once(dispatch, ' call GetModuleHandleW\n', 'jii_check_module:\n call GetModuleHandleW\n')
    dispatch = once(dispatch, ' JPQ_DISPATCH\n', ' JCO_DISPATCH\n JPQ_DISPATCH\n')
    extension = f'JCO_OLE_INDEX EQU {ole}\n' + APARTMENT.read_text('utf8') + INVOKE.read_text('utf8')
    return header + extra + previous[len(header):].replace(core, extension + dispatch)


def project_entry(previous):
    """Bind the owner at process start. Cover normal and early teardown."""
    start = ' lea rcx,jpq_report_name\n'
    end = ' jz vpe_io_failed\n'
    require(previous.count(start) == 1 and previous.endswith('\nEND\n') and REPORT not in previous
            and 'EXTERN GetCurrentThreadId:PROC\n' in previous, 'Unexpected entry report owner')
    pos = previous.index(start)
    stop = previous.index(end, pos) + len(end)
    template = previous[pos:stop]
    require(template.count(' call WriteFile\n') == template.count(' call CloseHandle\n') == 1
            and template.count(',96\n') == 2 and template.count(f' lea rdx,{Q.REPORT}\n') == 1,
            'Unexpected processor report ABI')
    write = template.replace('jpq_report_name', 'jco_report_name').replace(Q.REPORT, REPORT)
    value = previous[:stop] + write + previous[stop:]
    begin = ' mov DWORD PTR [boom_vm_entry_report],052454D56h\n'
    drain = 'vpe_native_owners_clear:\n call boom_jna_system_drain\n'
    report = 'vpe_report:\n call boom_windows_directory_write_report\n'
    require(value.index(begin) < value.index(' call boom_vm_call_game_main\n') < value.index(drain)
            < value.index(report) < value.index(start), 'Unexpected startup ordering')
    value = once(value, begin, begin + f' call GetCurrentThreadId\n mov DWORD PTR [{REPORT}+16],eax\n')
    value = once(value, drain, f'vpe_native_owners_clear:\n call {DRAIN}\n test eax,eax\n'
                 ' jnz vpe_native_owner_error\n call boom_jna_system_drain\n')
    value = once(value, report, f'vpe_report:\n cmp DWORD PTR [{REPORT}+84],0\n jne vpe_com_released\n'
                 f' call {DRAIN}\n test eax,eax\n jz vpe_com_released\n'
                 ' mov DWORD PTR [boom_vm_entry_report+68],eax\n mov DWORD PTR [boom_vm_entry_report+80],70\n'
                 'vpe_com_released:\n call boom_windows_directory_write_report\n')
    units = ','.join(str(ord(ch)) for ch in REPORT_FILE)
    return (f'EXTERN {REPORT}:BYTE\nEXTERN {DRAIN}:PROC\n' + value[:-4]
            + f'.const\njco_report_name WORD {units},0\nEND\n')


def decode(data, *, explicit=None):
    """Validate quiescent state without conflating HRESULT failure and adapter rejection."""
    require(len(data) == 96, 'Expected COM report')
    values = struct.unpack('<24I', data)
    require(values[:4] == (0x4f434e4a, 1, 96, 1), 'Wrong COM report ABI')
    names = ('magic abi size signatures owner requests completed invalid unsupported active peak '
             'initialized repeated failed outstanding uninitialized last_thread last_flags last_hresult '
             'drain_thread drain_error closed peak_owned reserved').split()
    r = dict(zip(names, values, strict=True))
    require(r['owner'] and not r['reserved'] and not r['active'] and r['peak'] <= 1
            and r['requests'] == r['completed'] + r['invalid'] + r['unsupported']
            and r['completed'] == r['initialized'] + r['failed']
            and r['initialized'] == r['outstanding'] + r['uninitialized']
            and r['repeated'] <= r['initialized'] and r['peak_owned'] <= r['initialized']
            and bool(r['peak_owned']) == bool(r['initialized'])
            and r['closed'] in (0, 1), 'Inconsistent COM counts')
    calls = explicit['calls'] if explicit else 0
    require(0 <= calls <= r['uninitialized'] and (not calls or explicit['thread'] == r['owner'])
            and r['peak_owned'] >= r['initialized'] - calls, 'Invalid apartment release history')
    if calls:
        r['explicit_uninitializations'] = calls
        r['drained'] = r['uninitialized'] - calls
    if r['completed']:
        require(r['peak'] and r['last_thread'] == r['owner'] and not r['last_flags'] & ~14
                and (r['failed'] if r['last_hresult'] & 0x80000000 else r['initialized'])
                and (r['last_hresult'] != 1 or r['repeated']), 'Invalid COM result')
    else:
        require(not any(values[16:19]), 'Unexpected COM result')
    if r['closed']:
        require(r['drain_thread'] == r['owner'] and not r['drain_error'] and not r['outstanding'],
                'Unbalanced COM shutdown')
    else:
        require(r['drain_error'] and not r['drain_thread'] and r['uninitialized'] == calls, 'Missing COM shutdown')
    return r
