"""Project explicit OleAuto.VariantClear calls into the owning WMI component."""
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('wbem_strings', Path(__file__).with_name('jna-wbem-bstr.py'))
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
once, require = B.once, B.require
KERNEL = B.KERNEL.with_name('jna_wbem_variant_clear.asm.inc')
SERVICE = 'boom_jna_wbem_variant_clear'
REPORT = SERVICE + '_report'
REPORT_FILE = 'boom-jna-wbem-variant-clear.bin'


def qualify(request, inventory, header, imports, modules, samples):
    """A call is a candidate until runtime name, peer, argument and ownership checks pass."""
    require(request['verified'] and inventory['verified'] and not request['call_identity_observed']
            and not request['execution_inferred'] and request['query_PC'] == 656
            and request['invoke_PC'] == 213 and request['context_PC'] == 200, 'Unexpected original route')
    classes = inventory['methods']
    def symbols(owner, uid):
        method = classes['com/sun/jna/' + owner]['methods'][str(uid)]
        require(method['selected'] and method['uid'] == uid, 'Missing original caller')
        return {r['pc']: r['symbol'] for r in method['symbols']}

    query = symbols('platform/win32/COM/WbemcliUtil$WmiQuery', 226305)
    function = symbols('Function', 223573)
    clear = dict(owner='com/sun/jna/platform/win32/OleAuto', name='VariantClear', interface=True,
                 descriptor='(Lcom/sun/jna/platform/win32/Variant$VARIANT;)Lcom/sun/jna/platform/win32/WinNT$HRESULT;')
    require(query[651]['Field']['owner'] == clear['owner'] and query[651]['Field']['name'] == 'INSTANCE'
            and query[656]['Method'] == clear == request['query_candidate']
            and query[670]['Method']['name'] == 'Release', 'Unexpected OleAuto signature')
    native = classes['com/sun/jna/Native']['methods']['223806']
    require(native['uid'] == request['unsupported_native_UID'] and native['name'] == 'invokeInt'
            and native['descriptor'] == '(Lcom/sun/jna/Function;JI[Ljava/lang/Object;)I'
            and function[200] == {'Class': 'java/lang/Integer'}
            and function[213]['Method'] == dict(owner='com/sun/jna/Native', name='invokeInt', interface=False,
                                                 descriptor=native['descriptor']), 'Expected integer return path')
    export = imports['proofs']['VariantClear']
    require(imports['verified'] and export['verified'] and export['member']['symbol'] == 'VariantClear'
            and export['member']['dll'].lower() == 'oleaut32.dll' and export['member']['ordinal'] > 0
            and header.count(b'WINOLEAUTAPI VariantClear(_Inout_ VARIANTARG * pvarg);') == 1, 'Wrong system export')
    require(samples and set(samples) == request['runs'].keys(), 'Missing original samples')
    for key, r in samples.items():
        require(r['verified'] and r['main_called'] and r['actual_build'] == request['actual_build']
                and r['actual_PE'] == request['actual_PE'] and r['execution'] == request['runs'][key]['execution']
                and r['version']['unsupported'] == 1 and r['wbem_bstr']['copies'] == 1
                and r['wbem_property']['published'] == r['wbem_property']['cleared'] == 1,
                'Unmatched WMI result or unsupported call')
    index = modules.index(('OleAuto', 'oleaut32')) + 1
    return dict(verified=True, module_index=index, export=export['member'], width=24, argument_count=1,
                actual_parent=request['actual_build'], actual_PE=request['actual_PE'], samples=len(samples),
                original_call=clear, call_identity_observed=False, executed=False)


def property_owner(text):
    """Attach the address and the Job128 allocation ID before publishing a result."""
    text = once(text, ' mov r8d,40\n call HeapAlloc\n', ' mov r8d,56\n call HeapAlloc\n')
    before = ' mov rdx,[rsp+48]\n mov rax,jwg_head\n'
    # Output job at rsp+208. Its generation is stable across reader and writer leases.
    return once(text, before, ' mov rdx,[rsp+48]\n mov [rdx+40],rsi\n'
                ' mov rax,[rsp+208+56]\n mov [rdx+48],rax\n mov rax,jwg_head\n')


def project(shared, entry, proof):
    require(proof['verified'] and not proof['executed'] and proof['width'] == 24
            and proof['argument_count'] == 1 and proof['export']['symbol'] == 'VariantClear'
            and proof['export']['dll'].lower() == 'oleaut32.dll', 'Unverified clear contract')
    index = proof['module_index']
    require(type(index) is int and index > 0 and shared.count(f'JBP_OLEAUT_INDEX EQU {index}\n') == 1
            and shared.count('JII_STRUCTURE TEXTEQU <boom_layout26974>\n') == 1
            and shared.count('JII_ADDRESS EQU 8\nJII_BYTES EQU 16\n') == 1
            and shared.count(B.KERNEL.read_text('utf8')) == 1 and shared.endswith('\nEND\n')
            and entry.endswith('\nEND\n') and SERVICE not in shared and REPORT not in entry,
            'Unexpected WMI library, memory layout or report')
    prop = B.PROPERTY.read_text('utf8')
    shared = once(shared, prop, property_owner(prop))
    macros, body = KERNEL.read_text('utf8').split('\n.data\n')
    marker = 'JII_OS_SIZE EQU 284\n'
    shared = once(shared, marker, f'JVC_INDEX EQU {index}\n' + macros + '\n' + marker)
    shared = once(shared, ' call jsl_match\n JCO_SELECT\n', ' call jsl_match\n JVC_SELECT\n JCO_SELECT\n')
    shared = once(shared, ' inc jsl_busy\n JPB_DISPATCH\n', ' inc jsl_busy\n JVC_DISPATCH\n JPB_DISPATCH\n')
    shared = shared[:-4] + '.data\n' + body + 'END\n'
    start, end = ' lea rcx,jbs_report_name\n', ' lea rcx,jrl_report_name\n'
    require(entry.count(start) == entry.count(end) == 1 and entry.index(start) < entry.index(end),
            'Expected a single BSTR report')
    block = entry[entry.index(start):entry.index(end)]
    require(block.count(' call WriteFile\n') == block.count(' call CloseHandle\n') == 1, 'Wrong report writer')
    write = once(block, 'jbs_report_name', 'jvc_report_name')
    write = once(write, ' lea rdx,' + B.REPORT + '\n', ' lea rdx,' + REPORT + '\n')
    write = once(write, ' mov r8d,32\n', ' mov r8d,96\n')
    write = once(write, ' cmp DWORD PTR [boom_vm_entry_written],32\n', ' cmp DWORD PTR [boom_vm_entry_written],96\n')
    units = ','.join(str(ord(c)) for c in REPORT_FILE)
    entry = (f'EXTERN {REPORT}:BYTE\n' + once(entry[:-4], end, write + end)
             + f'.const\njvc_report_name WORD {units},0\nEND\n')
    return shared, entry


def decode(data, com):
    require(len(data) == 96, 'Wrong VariantClear report length')
    words = struct.unpack('<24I', data)
    require(words[:4] == (0x43564e4a, 1, 96, 24) and not any(words[22:]), 'Wrong VariantClear report ABI')
    fields = ('requests completed invalid unsupported resolved arguments admitted retired borrowed returned '
              'matched calls cleared failed cleanup_errors stage thread hresult')
    r = dict(zip(fields.split(), words[4:22], strict=True))
    require(r['requests'] == r['completed'] + r['invalid'] + r['unsupported']
            and r['completed'] == r['calls'] == r['cleared'] + r['failed']
            and r['calls'] == r['matched'] <= r['borrowed'] == r['returned'] <= r['arguments'] <= r['resolved']
            <= r['admitted'] == r['retired'] <= r['requests'] and not r['cleanup_errors']
            and r['stage'] <= 8 and (not r['stage'] or r['invalid'] or r['unsupported']),
            'Unbalanced VariantClear report')
    if r['thread'] or r['borrowed']:
        require(com['initialized'] and com['closed'] and r['thread'] == com['owner'] == com['drain_thread'] != 0,
                'Wrong VariantClear apartment')
    require((not r['hresult'] and not r['calls']) or
            (r['failed'] if r['hresult'] & 0x80000000 else r['cleared']), 'Wrong VariantClear result')
    return r
