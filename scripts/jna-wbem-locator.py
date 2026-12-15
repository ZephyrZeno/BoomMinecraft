"""Bind the original IWbemLocator factory to one checked local COM activation."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
from uuid import UUID


spec = importlib.util.spec_from_file_location('com_process', Path(__file__).with_name('jna-com-process-source.py'))
Z = importlib.util.module_from_spec(spec)
spec.loader.exec_module(Z)
C, F, require, once = Z.C, Z.F, Z.require, Z.once
I, M = F.J.I, F.S.L.M
KERNEL = Z.KERNEL.with_name('jna_wbem_locator.asm.inc')
INVOKE = KERNEL.with_name('jna_wbem_invoke.asm.inc')
REPORT = 'boom_jna_wbem_locator_report'
REPORT_FILE = 'boom-jna-wbem-locator.bin'
API = 'CoCreateInstance'
WIN = 'com/sun/jna/platform/win32/'
LOCATOR = WIN + 'COM/Wbemcli$IWbemLocator'
REFERENCE = 'com/sun/jna/ptr/PointerByReference'
MEMORY, POINTER = 'com/sun/jna/Memory', 'com/sun/jna/Pointer'
AUTO, INTEGER = 'com/sun/jna/Structure$AutoAllocated', 'java/lang/Integer'
SIGNATURE = ('(Lcom/sun/jna/platform/win32/Guid$GUID;Lcom/sun/jna/Pointer;I'
             'Lcom/sun/jna/platform/win32/Guid$GUID;Lcom/sun/jna/ptr/PointerByReference;)'
             'Lcom/sun/jna/platform/win32/WinNT$HRESULT;')
MEMBER = dict(owner=C.OLE, name=API, descriptor=SIGNATURE, interface=True)
GUIDS = (
    ('clsid', 'CLSID_WbemLocator', WIN + 'Guid$CLSID', '4590f811-1d3a-11d0-891f-00aa004b2e24'),
    ('iid', 'IID_IWbemLocator', WIN + 'Guid$GUID', 'dc12a687-737f-11cf-884d-00aa004b2e24'),
)


def field(owner, name, kind):
    return dict(owner=owner, name=name, descriptor='L' + kind + ';')


def constructor(kind, descriptor):
    return dict(owner=kind, name='<init>', descriptor=descriptor, interface=False)


def check_guids(raw, code):
    """Check the two putstatic producers and the little-endian Win64 representation."""
    ops = list(I.stream(code))
    require([op['opcode'] for op in ops] == [187, 89, 18, 183, 179] * 2 + [177], 'Different GUID setup')
    kernel = KERNEL.read_text('utf8')
    for i, (symbol, name, kind, value) in enumerate(GUIDS):
        new, _, ldc, init, put = ops[i * 5:i * 5 + 5]
        require(raw.symbol(new['operand']['Constant']) == {'Class': kind}
                and raw.symbol(ldc['operand']['Constant']) == {'StringUtf16': list(value.encode('ascii'))}
                and raw.member(init['operand']['Constant']) == constructor(kind, '(Ljava/lang/String;)V')
                and raw.member(put['operand']['Constant']) == field(LOCATOR, name, kind), 'Different GUID')
        data = ','.join(f'0{b:02X}h' for b in UUID(value).bytes_le)
        require(kernel.count(f'jwl_{symbol} BYTE {data}\n') == 1, 'Different native GUID')


def check_factory(raw, code):
    ops = list(I.stream(code))
    sites = F.call_sites(raw, {'bytes': code}, 185, MEMBER)
    require(len(sites) == 1 and sites[0]['PC'] == 20
            and [op['opcode'] for op in ops[:11]] == [187, 89, 183, 75, 178, 178, 1, 4, 178, 42, 185]
            and ops[10]['operand']['Interface']['count'] == 6, 'Different locator factory')
    require(raw.symbol(ops[0]['operand']['Constant']) == {'Class': REFERENCE}
            and raw.member(ops[2]['operand']['Constant']) == constructor(REFERENCE, '()V')
            and raw.member(ops[4]['operand']['Constant']) == field(C.OLE, 'INSTANCE', C.OLE),
            'Different output or receiver')
    for pos, (_, name, kind, _) in zip((5, 8), GUIDS, strict=True):
        require(raw.member(ops[pos]['operand']['Constant']) == field(LOCATOR, name, kind),
                'Different activation argument')
    return sites[0]


def check_layouts(ids, layouts):
    memory = [(ids[MEMORY], 'cleanable', 'Lcom/sun/jna/internal/Cleaner$Cleanable;', 0, 8, True),
              (ids[POINTER], 'peer', 'J', 8, 8, False), (ids[MEMORY], 'size', 'J', 16, 8, False)]
    for name, size, refs, expected in ((AUTO, 24, 1, memory), (MEMORY, 24, 1, memory),
                                       (INTEGER, 4, 0, [(ids[INTEGER], 'value', 'I', 0, 4, False)])):
        layout = layouts[name]
        actual = [(m['owner'], m['name'], m['descriptor'], f['offset'], f['storage_bytes'], f['reference'])
                  for f in layout['fields'] for m in [f['member']]]
        require(layout['class'] == ids[name] and layout['payload_bytes'] == size
                and layout['reference_prefix'] == refs and actual == expected, 'Different argument layout')


def qualify(methods, classes, prior, apartment, process, samples):
    Z.validate(process, prior, apartment)
    ids, layouts = {}, {}
    for name in (LOCATOR, C.OLE, AUTO, MEMORY, POINTER, INTEGER):
        cls, blob, layout = classes[name]
        loader = 'bootstrap' if name == INTEGER else 'vanilla-application'
        require(name == cls['name'] == layout['name'] == I.Source(blob).name
                and cls['origin']['loader'] == layout['defining_loader'] == loader
                and sha256(blob).hexdigest() == cls['origin']['sha256'] == layout['source_sha256']
                and cls['id'] == layout['class_id'] and not layout['diagnostic'], 'Wrong source identity')
        ids[name] = cls['id']
        if name in (AUTO, MEMORY, INTEGER):
            layouts[name] = layout['candidate']
    cls, blob, _ = classes[C.OLE]
    raw = I.Source(blob)
    uid, m = M._unique(cls, raw, API, SIGNATURE)
    require(ids[C.OLE] == apartment['export']['class_id']
            and cls['origin']['sha256'] == apartment['export']['class_sha256']
            and m['access'] == 0x401 and raw.code(m) is None, 'Different Ole32 declaration')
    cls, blob, _ = classes[LOCATOR]
    raw = I.Source(blob)

    def selected(name, signature):
        method, member = M._unique(cls, raw, name, signature)
        code = raw.code(member)['bytes']
        source = methods[str(method)]
        require(source['class_id'] == cls['id'] and source['source_sha256'] == cls['origin']['sha256']
                and source['name'] == name and source['descriptor'] == signature
                and source['code_sha256'] == sha256(code).hexdigest(), 'Different original method')
        return method, code

    init, clinit = selected('<clinit>', '()V')
    caller, code = selected('create', '()L' + LOCATOR + ';')
    check_guids(raw, clinit)
    site = check_factory(raw, code)
    binding = dict(verified=True, platform_uid=uid, caller=caller, initializer=init, site=site, ids=ids,
                   layouts=layouts, samples=samples, native_executed=False)
    validate(binding, prior, apartment, process)
    return binding


def validate(binding, prior, apartment, process):
    Z.validate(process, prior, apartment)
    ids, site = binding['ids'], binding['site']
    check_layouts(ids, binding['layouts'])
    layout = prior['layout']
    require(binding['verified'] and len(set(ids.values())) == len(ids)
            and ids[INTEGER] == layout['classes']['INTEGER'] and ids[AUTO] == layout['classes']['STRUCTURE']
            and ids[C.OLE] == apartment['export']['class_id']
            and len({binding['platform_uid'], binding['caller'], binding['initializer'],
                     process['platform_uid'], apartment['export']['UID']}) == 5
            and site['member'] == MEMBER and site['PC'] == 20 and site['opcode'] == 185
            and site['constant'] > 0, 'Different activation site')
    samples = binding['samples']
    require(len(samples) >= 2 and len({r['pid'] for r in samples}) == len(samples), 'Need independent runs')
    for sample in samples:
        request = sample['request']
        require(type(sample['pid']) is int and sample['pid'] > 0 and sample['same_startup_reports']
                and sample['invoke_int_same'] and sample['apartment_initialized'] and sample['output_zeroed']
                and request['original_method'] == apartment['native']['method']
                and request['library'].lower() == 'ole32' and request['function_name'] == API
                and request['passed_flags'] == request['stored_flags'] == 63
                and request['peer_matches'] and request['library_handle_present']
                and request['rejection_in_assembly_service'] and request['only_types_recorded']
                and request['argument_array'] == layout['args'] and request['argument_count'] == 5
                and request['argument_types'] == [ids[AUTO], None, ids[INTEGER], ids[AUTO], ids[MEMORY]],
                'Different locator invocation')


def project(previous, binding, prior, apartment, process):
    validate(binding, prior, apartment, process)
    ids = binding['ids']
    header = 'option casemap:none\n'
    original = Z.KERNEL.read_text('utf8')
    require(previous.startswith(header + 'EXTERN CoInitializeSecurity:PROC\n') and previous.endswith('\nEND\n')
            and REPORT not in previous and f'EXTERN {API}:' not in previous
            and previous.count(C.APARTMENT.read_text('utf8')) == 1
            and previous.count(' call jsym_wait\n') == 1, 'Unexpected COM owner')
    for line in (f'EXTERN boom_layout{ids[MEMORY]}:BYTE', f'JII_STRUCTURE TEXTEQU <boom_layout{ids[AUTO]}>',
                 f'JII_INTEGER TEXTEQU <boom_layout{ids[INTEGER]}>', 'JII_I32 EQU 0', 'JII_ADDRESS EQU 8',
                 'JII_BYTES EQU 16', f"JII_ARGS TEXTEQU <boom_t{prior['layout']['args']}>",
                 f"JCO_OLE_INDEX EQU {F.S.L.MODULES.index(('Ole32', 'ole32')) + 1}"):
        require(previous.count(line + '\n') == 1, 'Different JNA ABI')
    extension = (f'JWL_MEMORY TEXTEQU <boom_layout{ids[MEMORY]}>\n'
                 + KERNEL.read_text('utf8') + INVOKE.read_text('utf8'))
    text = once(previous, original, extension + original)
    text = once(text, ' JCS_SELECT\n', ' JWL_SELECT\n JCS_SELECT\n')
    text = once(text, ' JCS_DISPATCH\n', ' JWL_DISPATCH\n JCS_DISPATCH\n')
    text = once(text, ' mov jco_drain_thread,eax\njco_balance:\n',
                ' mov jco_drain_thread,eax\n call jwl_release_all\njco_balance:\n')
    return header + f'EXTERN {API}:PROC\n' + text[len(header):]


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
    write = template.replace('jco_report_name', 'jwl_report_name').replace(C.REPORT, REPORT)
    units = ','.join(str(ord(ch)) for ch in REPORT_FILE)
    return (f'EXTERN {REPORT}:BYTE\n' + previous[:stop] + write + previous[stop:-4]
            + f'.const\njwl_report_name WORD {units},0\nEND\n')


def decode(data, apartment):
    """Read a post-drain report. An HRESULT failure is not an adapter rejection."""
    require(len(data) == 96, 'Expected locator report')
    values = struct.unpack('<24I', data)
    require(values[:4] == (0x4c574e4a, 1, 96, 1), 'Wrong locator report ABI')
    names = ('magic abi size signatures requests completed invalid unsupported activations created failed '
             'released live peak thread drain_thread hresult published borrowed returned span_errors '
             'cleanup_errors guid_mismatch reserved').split()
    r = dict(zip(names, values, strict=True))
    require(r['requests'] == r['completed'] + r['invalid'] + r['unsupported']
            and r['completed'] == r['activations'] == r['created'] + r['failed']
            and r['created'] == r['published'] == r['released'] == r['peak']
            and not (r['live'] or r['cleanup_errors'] or r['reserved'])
            and 3 * r['activations'] <= r['borrowed'] == r['returned'] <= 3 * r['requests']
            and r['span_errors'] + r['guid_mismatch'] <= r['unsupported'], 'Unbalanced locator report')
    if r['thread']:
        require(apartment['initialized'] and apartment['closed'] and r['requests']
                and r['thread'] == apartment['owner'] == apartment['drain_thread'], 'Wrong apartment')
    else:
        require(not any(values[8:]), 'Unexpected activation data')
    if r['activations']:
        require(r['failed'] if r['hresult'] & 0x80000000 else r['created'], 'Unexpected HRESULT')
    else:
        require(not r['hresult'], 'Unexpected result without activation')
    require(r['drain_thread'] == (r['thread'] if r['released'] else 0), 'Wrong release thread')
    return r
