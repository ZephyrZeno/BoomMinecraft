"""Verify no-argument Java reference getters and their forwarding instance methods.

The verifier consumes the original class bytes, a replayed method pair and the
linked Win64 image. It checks the call and return paths without executing Java.
"""
from bisect import bisect_left
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import struct


def _load(name):
    spec = spec_from_file_location('reference_return_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


STATIC = _load('original-static-int-linked')
GETTER = _load('original-int-getter-linked')
ENTRIES = _load('original-dispatch-entries-linked')
require = STATIC.require


def _pair(caller, getter, raw):
    """Bind the sole invokestatic to the exact declaration of the static reader."""
    require(caller['UID'] != getter['UID'] and caller['descriptor'] == getter['descriptor']
            and re.fullmatch(r'\(\)L[^.;\[/]+(?:/[^.;\[/]+)*;', getter['descriptor']),
            'Expected two distinct methods returning the same object type')
    for method, local_count, opcode in ((caller, 1, 184), (getter, 0, 178)):
        owner = raw[method['Class']]
        declaration = owner.methods[method['declared_slot']]
        body = owner.code(declaration)
        code = body['bytes']
        require(declaration['access'] == method['access'] and (method['access'] & 0x528) == (0 if local_count else 8)
                and not owner.access & 0x200 and method['name'] not in ('<init>', '<clinit>')
                and body['max_locals'] == method['max_locals'] == local_count
                and body['max_stack'] == method['max_stack'] == 1
                and body['handlers'] == method['original_handlers'] == []
                and method['emitted_PCs'] == [0, 3] and len(code) == 4
                and code[0] == opcode and code[3] == 176, 'Expected a single reference producer and areturn')
    source = raw[caller['Class']]
    call = source.code(source.methods[caller['declared_slot']])['bytes']
    member = source.member(int.from_bytes(call[1:3], 'big'))
    require(member == dict(owner=raw[getter['Class']].name, name=getter['name'],
                           descriptor=getter['descriptor'], interface=False),
            'Static invocation does not identify the original getter')


def project(caller, getter, classes, blobs, directory):
    """Use the original field declaration, its registered root and its actual type."""
    operations = STATIC.plan([caller, getter], classes, blobs, directory, reference_reads=True)
    require(len(operations) == 1, 'Expected one static reference read')
    field = operations[0]
    raw = {cid: STATIC.IR.Source(blobs[cid]) for cid in classes}
    _pair(caller, getter, raw)
    loader = classes[caller['Class']]['origin']['loader']
    require(field['caller'] == getter['UID'] and field['PC'] == 0 and field['opcode'] == 178
            and field['foreign'] and field['symbolic_owner'] == field['owner']
            and all(classes[cid]['origin']['loader'] == loader for cid in (getter['Class'], field['owner'])),
            'Expected a direct field declaration in a separate class of the same loader')
    # A singleton can be declared as the concrete subclass of the API return type.
    result = getter['descriptor'][2:]
    owner = raw[field['owner']]
    require(field['descriptor'] == result or
            (field['descriptor'] == 'L' + owner.name + ';' and owner.parent and result == 'L' + owner.parent + ';'),
            'Field type must equal the declared return type or directly extend it')
    return field


def _flow(body, start, symbols, method, assembly, *, target=None, field=None):
    """Check the linked trace interval, failure edges and the full-width return spill."""
    require((field is None) != (target is None), 'Expected one reference producer')
    uid = method['UID']
    spans = STATIC.STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    require(set(spans) == {0} and spans[0][0] == 3, 'Unexpected getter trace')
    _, lo, hi = spans[0]
    slot = 192 + method['max_locals'] * 8
    # Reserve the trace and spill area, then account for the return address at entry.
    frame = ((slot + 64 + 15) & ~15) + 8
    size = struct.pack('<I', frame)
    require(body.startswith(b'\x48\x81\xec' + size), 'Wrong reference frame allocation')
    trace = slot + 8
    result = slot + 56
    marker = bytes.fromhex('c78424') + struct.pack('<II', trace + 24, 3)
    require(body.startswith(marker, hi), 'Invalid areturn position')
    at = lo

    def exact(data):
        nonlocal at
        require(body.startswith(data, at), f'Unexpected reference flow at offset {at}')
        at += len(data)

    def relative(instruction, name):
        nonlocal at
        exact(bytes.fromhex(instruction))
        require(at + 4 <= len(body) and symbols[name] > 0 and
                start + at + 4 + struct.unpack_from('<i', body, at)[0] == symbols[name],
                'Wrong linked target for ' + name)
        at += 4

    def stack(op, offset):
        exact(bytes.fromhex(op) + struct.pack('<I', offset))

    context = bytes.fromhex('488b4c2430')
    check = bytes.fromhex('4c8b542430')
    # In this two-instruction shape areturn loads the reference and jumps over the throw path.
    throw = hi + len(marker) + 8 + 2
    if field is None:
        exact(context + bytes.fromhex('488d542440'))
        source = start + at
        relative('e8', 'boom_m' + str(target))
        exact(check + bytes.fromhex('41833a00 75'))
    else:
        relative('488d0d', 'boom_class' + str(field['owner']))
        exact(bytes.fromhex('488b542430'))
        relative('e8', 'boom_class_ensure32')
        exact(bytes.fromhex('85c0 7417') + check + bytes.fromhex('41c74204 00000000 41c74208'))
        exact(struct.pack('<I', uid) + b'\xeb')
    require(0 < throw - at - 1 < 128, 'Invalid exception branch')
    exact(bytes([throw - at - 1]))
    if field is not None:
        source = start + at
        relative('488b05', field['symbol'])
    stack('48898424', slot)
    require(at == hi, 'Unexpected instructions before areturn')
    exact(marker)
    stack('488b8424', slot)
    exact(bytes.fromhex('eb0c') + context)
    relative('e8', 'boom_exception_materialize')
    exact(bytes.fromhex('33c0'))
    stack('48898424', result)
    relative('488d0d', 'boom_trace_pool')
    stack('488d9424', trace)
    exact(bytes.fromhex('4c8b442430'))
    relative('e8', 'boom_trace_leave')
    stack('488b8424', result)
    exact(check + bytes.fromhex('41ff4a0c eb'))
    require(at < len(body), 'Missing return branch')
    epilogue = at + 1 + struct.unpack_from('<b', body, at)[0]
    require(epilogue > at and body[epilogue:] == b'\x48\x81\xc4' + size + b'\xc3',
            'Return does not reach the matching Win64 epilogue')
    return dict(UID=uid, producer_RVA=source, return_RVA=start + hi, throw_RVA=start + throw,
                epilogue_RVA=start + epilogue, result_bits=64)


def verify(image, symbols, materialized, caller, getter, assembly, field):
    """Check both entries, their bodies and the static reference in a single image."""
    return _verify(image, symbols, caller, getter, field, materialized, assembly, materialized, assembly)


def _object_frames(image, record):
    material = record['materialization']
    rows = material['runtime_functions']
    require(record['verified'] and material['verified'] and rows
            and material['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized']
            and len(rows) == material['runtime_function_count'], 'Incomplete object materialization')
    for start, end, unwind in rows:
        index = bisect_left(image.frame_starts, start)
        require(0 < start < end and index < len(image.frames)
                and tuple(image.frames[index]) == (start, end, unwind), 'Stale object unwind interval')
    return material


def verify_separate(image, symbols, caller_record, getter_record, caller, getter,
                    caller_assembly, getter_assembly, field):
    """Check a newly emitted forwarder against a getter retained in another object."""
    require(caller_record['EXE'] == getter_record['EXE']
            and caller_record['object']['path'] != getter_record['object']['path'],
            'Expected distinct objects from the same linked image')
    left = _object_frames(image, caller_record)
    right = _object_frames(image, getter_record)
    ranges = sorted((lo, hi) for unit in (left, right) for lo, hi, _ in unit['runtime_functions'])
    require(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), 'Overlapping object frames')
    return _verify(image, symbols, caller, getter, field, left, caller_assembly, right, getter_assembly)


def _verify(image, symbols, caller, getter, field, materialized, assembly, getter_material, getter_assembly):
    frames = {start: end for start, end, _ in materialized['runtime_functions']}
    require(len(frames) == len(materialized['runtime_functions']), 'Duplicate function entry')
    getter_frames = {start: end for start, end, _ in getter_material['runtime_functions']}
    require(field['caller'] == getter['UID'] and field['emitted_PCs'] == getter['emitted_PCs']
            and field['PC'] == 0 and field['opcode'] == 178 and field['foreign'],
            'Wrong reference getter')
    ENTRIES.instance_entry(image, symbols, caller['UID'], caller['access'], frames)
    wrapper = GETTER._static_entry(image, symbols, getter_material, getter)
    access, = STATIC.verify(image, symbols, getter_material, [field], assembly=getter_assembly)

    def flow(method, intervals, source, **kwargs):
        start = symbols[f"boom_m{method['UID']}_body"]
        end = intervals.get(start, 0)
        require(0 < start < end and image.virtual_section(start, end - start)['flags'] & 0xa0000000 == 0x20000000,
                'Missing read-only executable reference body')
        return _flow(image.at(start, end - start), start, symbols, method, source, **kwargs)

    path = flow(caller, frames, assembly, target=getter['UID'])
    read = flow(getter, getter_frames, getter_assembly, field=field)
    require(read['producer_RVA'] == access['access_RVA'], 'Wrong static reference load')
    return dict(verified=True, caller=path, getter=read, field=access,
                static_entry_RVA=wrapper, separate_objects=materialized is not getter_material,
                execution_inferred=False)
