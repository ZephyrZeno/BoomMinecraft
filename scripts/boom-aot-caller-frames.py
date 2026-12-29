"""Extend the class-only StackWalker from source-verified generated Lambda frames."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
from struct import pack


spec = spec_from_file_location('caller_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
H = B._load('stack-walk-hidden-lambda-source')
W = B._load('stack-walk-current-source')
read, checked, require = B.read, B.checked, B.require
SYMBOLS = {H.ROLE: [H.TABLE, 'boom_provider_stack_walk_service', 'boom_stack_walk_active_count',
                    'boom_stack_walk_counters']}


def original(text):
    """Reconstruct the entire existing kernel, including its contiguous prefix."""
    header, = re.findall(r'SW_LAMBDA_FIRST EQU (\d+)\nSW_LAMBDA_ROW EQU (\d+)\nSW_LAMBDA_COUNT EQU (\d+)\n', text)
    first, ordinal, count = map(int, header)
    require(count > 0 and text.count(H.TABLE + ' LABEL BYTE\n') == 1, 'Invalid caller lookup header')
    section = text.split(H.TABLE + ' LABEL BYTE\n', 1)[1].split('.data\n', 1)[0]
    rows = [(first + i, int(cid), int(size), int(flags)) for i, (cid, size, flags) in enumerate(
        re.findall(r' DWORD (\d+)\n WORD (\d+),(\d+)\n', section))]
    base = W.runtime_assembly(H.BASE.read_text('utf8'))
    require(len(rows) == count and H.assembly(base, ordinal, rows, W) == text, 'Changed caller lookup kernel')
    return ordinal, rows


def sparse(prefix, extra, capacity):
    """Leave every hole closed. A zero slot cannot match a hidden frame's flags and code length."""
    table = bytearray(H.packed(prefix))
    first = prefix[0][0]
    last = prefix[-1][0]
    for frame in extra:
        uid = frame[0]
        require(last < uid < capacity, 'Overlapping or out-of-range generated frame')
        table.extend(bytes(8 * (uid - last - 1)))
        table.extend(H.packed([frame]))
        last = uid
    return bytes(table)


def project(text, namespace, read_class):
    ordinal, prefix = original(text)
    extra, seen = [], set()
    for row in namespace['all_normal_additions']:
        if row['contract']['rule'] not in H.RULES:
            continue
        cid = row['type_id']
        require(cid not in seen and 0 < cid < namespace['type_capacity'], 'Different generated class domain')
        seen.add(cid)
        extra.extend(H.class_frames(row, read_class(row['class_file']), B.REPLAY.RAW.Source))
    extra.sort()
    table = sparse(prefix, extra, namespace['method_capacity'])
    # The existing ordinal and UID comparisons still run on every lookup.
    count = len(table) // 8
    payload = []
    cursor = prefix[-1][0] + 1
    for uid, cid, length, flags in extra:
        if uid > cursor:
            payload.append(f' QWORD {uid-cursor} DUP(0)\n')
        payload.append(f' DWORD {cid}\n WORD {length},{flags}\n')
        cursor = uid + 1
    source = text.replace(f'SW_LAMBDA_COUNT EQU {len(prefix)}\n', f'SW_LAMBDA_COUNT EQU {count}\n', 1)
    source = source.replace('\n.data\n', '\n' + ''.join(payload) + '.data\n', 1).encode('ascii')
    summary = dict(ordinal=ordinal, first=prefix[0][0], retained=len(prefix), added=len(extra),
                   slots=count, table_sha256=sha256(table).hexdigest(), projected_sha256=sha256(source).hexdigest())
    return source, summary, table, prefix + extra


def baseline(build):
    parent = read(build['parent'])
    selected = [ref for ref in parent['objects'] if Path(ref['path']).parent.name == H.ROLE]
    require(len(selected) == 1 and build['objects'].count(selected[0]) == 1, 'Missing original caller service')
    previous, = selected
    receipt = B.artifact(checked(previous).parent / 'verification.json')
    record = read(receipt)
    unit = record['unit']
    require(record['verified'] and unit['role'] == H.ROLE and unit['complete_COFF_equal']
            and unit['object'] == previous and set(unit['exports']) == set(SYMBOLS[H.ROLE])
            and unit['canonical_assembly']['digest'] == unit['assembly']['digest']
            and B.OWNER.normalized_coff(checked(previous)) == B.OWNER.normalized_coff(checked(unit['canonical_object'])),
            'Unverified original caller service')
    return unit, receipt


def prepare(folder, build, namespace, assembler, reserve):
    runtime = B._load('boom-aot-demand-runtime')
    previous, receipt = baseline(build)
    source, summary, _, _ = project(checked(previous['assembly']).read_text('ascii'), namespace,
                                    lambda ref: checked(ref).read_bytes())
    unit = runtime.C.streamed(runtime.Z, folder, assembler, H.ROLE, source, previous['object'], reserve_bytes=reserve)
    if 'deferred' in unit:
        return unit, None
    runtime.E.physical_symbols(unit, assembler, SYMBOLS[H.ROLE])
    require(summary['projected_sha256'] == unit['projected_sha256'], 'Different projected caller frames')
    print('class-only caller frames', summary['retained'], '+', summary['added'], 'slots', summary['slots'], flush=True)
    return unit, dict(summary, baseline=receipt)


def check_table(image, symbols, table, ordinal, frames):
    address = symbols[H.TABLE]
    require(address % 8 == 0 and not image.virtual_section(address, len(table))['flags'] & 0x80000000
            and image.at(address, len(table)) == table, 'Different or writable caller frame table')
    start = symbols['boom_trace_methods'] + ordinal * 32
    for uid, cid, length, flags in frames:
        site = start + 32 * (uid - frames[0][0])
        expected = pack('<IIQIIQ', uid, flags, image.base + symbols[f'boom_t{cid}'], length, cid, 0)
        require(symbols[f'boom_trace_method{uid}'] == site and image.at(site, 32) == expected,
                f'Different physical trace for generated method {uid}')


def provider(stack, ordinary):
    """The directory belongs to the generation that added the hidden classes."""
    selected = None
    for stage in (stack, ordinary):
        rows = [u for u in stage['units'] if u['role'] == H.ROLE]
        require(len(rows) == int('caller_frames' in stage), 'Missing or repeated caller frame proof')
        if rows:
            require(selected is None, 'Caller service replaced twice')
            selected = stage
    return selected


def verify_linked(result, image, symbols):
    """Replay the namespace and verify each accepted method against the actual PE."""
    I = B._load('boom-aot-demand-image')
    ordinary = dict(units=[])
    installed = result
    if 'ordinary_audit' in result:
        ordinary = read(read(result['ordinary_audit'])['ordinary_directories'])
        installed = read(result['previous_build'])
    demand = I.C.method_origin(installed)
    _, case, proposal, callback = I.installed_inputs(demand)
    stack = read(case['demand_stackwalk'])
    stage = provider(stack, ordinary)
    previous, receipt = baseline(callback)
    index = callback['objects'].index(previous['object'])
    if stage is None:
        require(result['objects'][index] == previous['object'], 'Unverified caller service')
        return None
    roots = read(case['demand_roots'])
    require(read(callback['callback_audit'])['namespace'] == roots['previous_namespace']
            and read(roots['proposal']) == proposal and stack['verified'], 'Different caller namespace origin')
    namespace = I.X.D.restore(read(roots['previous_namespace']), read(roots['namespace_delta']))
    _, summary, table, frames = project(checked(previous['assembly']).read_text('ascii'), namespace,
                                        lambda ref: checked(ref).read_bytes())
    unit, = [u for u in stage['units'] if u['role'] == H.ROLE]
    I.verify_pair(unit, proposal['assembler'])
    inherited = unit['object'] if stage is stack else previous['object']
    require(stage['caller_frames'] == dict(summary, baseline=receipt)
            and demand['objects'][index] == installed['objects'][index] == inherited
            and result['objects'][index] == unit['object'] and previous['object'] == unit['previous']
            and previous['object'] not in result['objects'] and unit['projected_sha256'] == summary['projected_sha256'],
            'Detached caller lookup service')
    check_table(image, symbols, table, summary['ordinal'], frames)
    return summary
