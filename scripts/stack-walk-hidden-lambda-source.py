"""Build the class-only StackWalker allowlist from a verified normal Lambda batch.

Method IDs are sparse in TracePool3. Bind both the physical ordinal and the
logical ID, then recheck their relationship in the linked image.
"""
import hashlib
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parents[1] / 'native' / 'providers'
KERNEL = HERE / 'stack_walk_hidden_lambda.asm.inc'
BASE = HERE / 'stack_walk_class_only_v2.asm.inc'
TABLE = 'boom_stack_walk_lambda_frames'
ROLE = 'stack-walk-class-only-v2-service'
RULES = frozenset('normal-lambda-' + suffix for suffix in (
    'static-reference-v1', 'static-exact-primitive-v1', 'public-noarg-constructor-v1',
    'same-runtime-package-instance-reference-v1', 'public-instance-reference-v1',
    'own-private-special-normalized-reference-z-v1', 'public-static-module-reference-v2',
))
OLD_TEST = ' test DWORD PTR [rax+4],132\n jnz sw_node_unsupported\n'


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def class_frames(row, blob, parse):
    """Check the generated class, host call site, and three method declarations."""
    origin, contract = row['origin'], row['contract']
    g, host, site = origin['generated'], contract['host'], contract['source_instruction']
    source = host['origin']
    cid, name = row['type_id'], contract['generated_name']
    require(row['class_id'] == cid and g['generator'] == contract['rule'] in RULES
            and g['abi'] == 1 and origin['source_id'] == 'boom:' + contract['rule']
            and contract['generated_is_original'] is False and contract['original_Java_Code_modified'] is False,
            'Unrecognized Lambda generator or class')
    require(g['host_loader'] == origin['loader'] == source['loader']
            and g['host_class'] == host['name'] == source['binary_name'].replace('.', '/')
            and g['host_source_id'] == source['source_id'] and g['host_sha256'] == source['sha256']
            and g['host_method'] == site['method'] and g['host_Code_sha256'] == site['code_sha256']
            and g['site'] == contract['constant'] and g['pc'] == site['pc']
            and name == origin['binary_name'].replace('.', '/')
            and name.startswith(host['name'] + '$$BoomNormalLambda$'), 'Lambda host or site differs')
    digest = hashlib.sha256(blob).hexdigest()
    require(row['class_file']['digest'] == dict(size=len(blob), sha256=digest)
            and origin['sha256'] == digest, 'Generated Classfile differs')
    raw = parse(blob)
    require(raw.name == name and raw.parent == 'java/lang/Object'
            and list(raw.interfaces) == [contract['interface']['name']]
            and len(raw.methods) == len(row['methods']) == 3, 'Lambda class shape differs')
    factory = contract['factory_descriptor']
    expected = [('<init>', factory.split(')')[0] + ')V', 0x1002, 21),
                ('$capture', factory, 0x1009, 20),
                (contract['sam_name'], contract['sam_descriptor'], 0x1011, 20)]
    frames = []
    for record, method, (name, descriptor, access, flags) in zip(row['methods'], raw.methods, expected):
        require(record['original'] is False and record['class_id'] == cid and record['frame_flags'] == flags
                and all((m['name'], m['descriptor'], m['access']) == (name, descriptor, access)
                        for m in (record, method)), 'Lambda method or hidden flags differ')
        code = raw.code(method)
        require(code and record['code_length'] == len(code['bytes'])
                and record['code_sha256'] == hashlib.sha256(code['bytes']).hexdigest(),
                'Lambda Code differs')
        frames.append((record['id'], cid, record['code_length'], flags))
    return frames


def packed(frames):
    require(frames, 'Missing Lambda frames')
    first = frames[0][0]
    result = bytearray()
    for index, (uid, cid, length, flags) in enumerate(frames):
        require(all(type(n) is int for n in (uid, cid, length, flags))
                and 0 <= uid == first + index < 2**31 and 0 < cid < 2**31
                and 0 < length <= 65535 and flags in (20, 21), 'Invalid or sparse Lambda frame')
        result.extend(struct.pack('<IHH', cid, length, flags))
    return bytes(result)


def trace_row(uid, cid, length, flags):
    label = f'boom_trace_method{uid}'
    return (f'PUBLIC {label}\n{label} DWORD {uid},{flags}\n'
            f' QWORD OFFSET boom_t{cid}\n DWORD {length},{cid}\n QWORD 0\n')


def project(batch, read_class, parse, trace):
    frames = []
    seen = set()
    for row in batch:
        require(row['type_id'] not in seen, 'Repeated Lambda class')
        seen.add(row['type_id'])
        frames.extend(class_frames(row, read_class(row['class_file']), parse))
    packed(frames)
    marker = 'boom_trace_methods LABEL BYTE\n'
    block = ''.join(trace_row(*frame) for frame in frames)
    require(trace.count(marker) == trace.count(block) == 1, 'Missing or ambiguous physical Lambda rows')
    start, offset = trace.index(marker) + len(marker), trace.index(block)
    ordinal = trace.count('PUBLIC boom_trace_method', start, offset)
    require(offset >= start and trace.count('\n', start, offset) == 5 * ordinal,
            'Unexpected TracePool3 layout before Lambda frames')
    return ordinal, frames


def assembly(previous, ordinal, frames, current):
    """Keep all existing type, PC, context, and caller checks after admitting a row."""
    require(previous == current.runtime_assembly(BASE.read_text('utf8')), 'Unexpected parent service')
    require(type(ordinal) is int and 0 <= ordinal < 2**31, 'Invalid physical row')
    packed(frames)
    gate = KERNEL.read_text('utf8').rstrip() + '\n'
    constants = (f'SW_LAMBDA_FIRST EQU {frames[0][0]}\nSW_LAMBDA_ROW EQU {ordinal}\n'
                 f'SW_LAMBDA_COUNT EQU {len(frames)}\n.const\nALIGN 8\nPUBLIC {TABLE}\n{TABLE} LABEL BYTE\n')
    table = constants + ''.join(f' DWORD {cid}\n WORD {length},{flags}\n'
                                for _, cid, length, flags in frames)
    require(previous.count('\n.data\n') == previous.count(OLD_TEST) == 1
            and previous.index('sw_node PROC PRIVATE') < previous.index(OLD_TEST) < previous.index('sw_node ENDP')
            and previous.count(' test DWORD PTR [rax+4],16\n jnz sw_fill_hidden') == 1,
            'Class-only filter changed')
    result = previous.replace('\n.data\n', '\n' + table + '.data\n').replace(OLD_TEST, gate)
    require(result.replace(table, '').replace(gate, OLD_TEST) == previous, 'Unexpected service changes')
    return result


def verify_linked(image, symbols, ordinal, frames):
    table = packed(frames)
    addr = symbols[TABLE]
    require(addr % 8 == 0 and not image.virtual_section(addr, len(table))['flags'] & 0x80000000
            and image.at(addr, len(table)) == table, 'Linked Lambda table differs or is writable')
    begin = symbols['boom_trace_methods'] + ordinal * 32
    require(begin == symbols[f'boom_trace_method{frames[0][0]}'], 'Linked physical ordinal differs')
    for index, (uid, cid, length, flags) in enumerate(frames):
        pointer = image.base + symbols[f'boom_t{cid}']
        require(image.at(begin + 32 * index, 32) == struct.pack('<IIQIIQ', uid, flags, pointer, length, cid, 0),
                f'Linked Lambda trace row differs at {uid}')
    return len(frames)
