"""Attach the two qualified Kernel32 paths to the existing x64 JNA owner."""
import importlib.util
from pathlib import Path
import struct

spec = importlib.util.spec_from_file_location('processor_contract', Path(__file__).with_name('jna-processor-query-source.py'))
Q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(Q)
F, require = Q.F, Q.require
KERNEL = F.KERNEL.with_name('jna_processor_query.asm.inc')
REPORT = 'boom_jna_processor_query_report'
REPORT_FILE = 'boom-jna-processor-query.bin'
IMPORTS = (Q.API, 'TlsAlloc', 'TlsGetValue', 'TlsSetValue', 'TlsFree')


def validate(binding, prior):
    row = F.validate(prior)
    query, error = binding['calls']
    layout, helper = binding['memory'], binding['helper']
    memory = layout['class_id']
    require(binding['verified'] and binding['original_native_binding_retained'] and binding['native'] == row
            and type(memory) is int and memory > 0 and memory != prior['layout']['args']
            and layout['address'] == 8 and layout['size'] == 16
            and len(bytes.fromhex(layout['class_sha256'])) == 32, 'Different Memory or native declaration')
    require(helper['name'] == Q.METHOD and helper['descriptor'] == Q.DESCRIPTOR
            and query['table'] != error['table'] and query['target'] != error['target']
            and query['PC'] < error['PC'] and binding['retry']['retry'] < query['PC']
            and binding['retry']['success'] > error['PC'] and binding['retry']['query'] == query['PC']
            and binding['retry']['get_last_error'] == error['PC'] and binding['retry']['error'] == Q.INSUFFICIENT_BUFFER,
            'Missing error path')
    for call, name, descriptor in ((query, Q.API, Q.SIGNATURE), (error, 'GetLastError', '()I')):
        require(call['opcode'] == 185 and call['member'] == dict(owner=F.KERNEL32, name=name,
                descriptor=descriptor, interface=True) and call['constant'] > 0
                and call['label'] == f"boom_batch_call_{helper['class_id']}_{call['constant']}_185",
                'Different Kernel32 dispatch')
    samples, repeat = binding['samples']
    require(samples == repeat and Q.first_query(samples, prior, memory) == binding['request'],
            'Missing independent processor observations')
    return memory


def replace_once(text, anchor, replacement):
    require(text.count(anchor) == 1, 'Missing or ambiguous assembly anchor')
    return text.replace(anchor, replacement)


def query_dispatch(core):
    """Render the invokeInt body shared with later platform extensions."""
    dispatch = replace_once(core, ' cmp edx,JII_LENGTH\n', ' JPQ_SELECT\n cmp edx,JII_LENGTH\n')
    mark = ' ; Only borrow a live reference owned by this JNA library table.\n'
    dispatch = replace_once(dispatch, mark, mark + ' lea rdi,jii_symbol\njii_library:\n')
    dispatch = replace_once(dispatch, ' inc jsl_busy\n inc jii_active\n',
                            ' inc jsl_busy\n JPQ_DISPATCH\n inc jii_active\n')
    return dispatch


def project(previous, binding, prior):
    """Keep the version implementation and its reader lifetime checks in one owner."""
    memory = validate(binding, prior)
    header = 'option casemap:none\n'
    core = F.KERNEL.read_text('utf8')
    layout = f'boom_layout{memory}'
    require(previous.startswith(header) and previous.endswith('\nEND\n') and REPORT not in previous
            and previous.count(core) == 1 and previous.count(' call jsym_wait\n') == 1
            and 'EXTERN GetLastError:PROC\n' in previous, 'Unexpected invokeInt owner')
    for name, cid in prior['layout']['classes'].items():
        require(previous.count(f'JII_{name} TEXTEQU <boom_layout{cid}>\n') == 1, 'Different Java class')
    for name, value in prior['layout']['offsets'].items():
        require(previous.count(f'JII_{name} EQU {value}\n') == 1, 'Different field offset')
    require(previous.count(f"JII_ARGS TEXTEQU <boom_t{prior['layout']['args']}>\n") == 1, 'Different Object[]')
    imports = {name: 'PROC' for name in IMPORTS}
    imports[layout] = 'BYTE'
    extra = ''
    for name, kind in imports.items():
        line = f'EXTERN {name}:{kind}\n'
        if f'EXTERN {name}:' in previous:
            require(previous.count(line) == 1, 'Conflicting import')
        else:
            extra += line
    dispatch = query_dispatch(core)
    drain = ' mov jsl_stopping,1\n jmp jsl_drain_done\n'
    previous = replace_once(previous, drain, ' call jpq_drain\n test ebx,ebx\n cmovz ebx,eax\n' + drain)
    code = f'JPQ_MEMORY TEXTEQU <{layout}>\n' + KERNEL.read_text('utf8') + dispatch
    return header + extra + previous[len(header):].replace(core, code)


def project_entry(previous):
    start = ' lea rcx,jii_report_name\n'
    end = ' jz vpe_io_failed\n'
    require(previous.count(start) == 1 and previous.endswith('\nEND\n') and REPORT not in previous,
            'Unexpected entry report owner')
    pos = previous.index(start)
    stop = previous.index(end, pos) + len(end)
    template = previous[pos:stop]
    require(template.count(' call WriteFile\n') == template.count(' call CloseHandle\n') == 1
            and template.count(',96\n') == 2 and template.count(f' lea rdx,{F.REPORT}\n') == 1,
            'Unexpected version report ABI')
    write = template.replace('jii_report_name', 'jpq_report_name').replace(F.REPORT, REPORT)
    units = ','.join(str(ord(ch)) for ch in REPORT_FILE)
    return (f'EXTERN {REPORT}:BYTE\n' + previous[:stop] + write + previous[stop:-4]
            + f'.const\njpq_report_name WORD {units},0\nEND\n')


def decode(data):
    """Decode a quiescent snapshot. A retry is evidence only if the caller also checks the lengths."""
    require(len(data) == 96, 'Expected processor report')
    values = struct.unpack('<24I', data)
    require(values[:4] == (0x51504e4a, 1, 96, 2), 'Wrong processor report ABI')
    names = ('magic abi size signatures requests completed invalid unsupported active peak '
             'success insufficient other_errors error_reads first_length required last_input last_output '
             'last_result last_error returned_error tls_created tls_freed reserved').split()
    r = dict(zip(names, values, strict=True))
    queries = r['success'] + r['insufficient'] + r['other_errors']
    require(r['requests'] == r['completed'] + r['invalid'] + r['unsupported'] + r['active']
            and r['active'] <= r['peak'] <= r['requests'] and r['completed'] == queries + r['error_reads']
            and r['error_reads'] <= r['insufficient'] + r['other_errors'] and not r['reserved']
            and r['tls_freed'] <= r['tls_created'] <= 1
            and (not r['completed'] or r['peak'] and r['tls_created']), 'Inconsistent processor counters')
    require((r['first_length'] < r['required'] if r['insufficient'] else not any(values[14:16]))
            and (r['error_reads'] or not r['returned_error']), 'Inconsistent length or error read')
    if not queries:
        require(not any(values[16:21]), 'Processor result without query')
    elif r['last_result']:
        require(r['success'] and not r['last_error'] and r['last_output'] <= r['last_input'],
                'Invalid successful processor query')
    elif r['last_error'] == Q.INSUFFICIENT_BUFFER:
        require(r['insufficient'] and r['last_output'] > r['last_input'], 'Missing length update')
    else:
        require(r['other_errors'] and not r['last_output'], 'Undefined length on failed query')
    return r
