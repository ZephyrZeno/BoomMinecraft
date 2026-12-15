"""Verify post-error LambdaForm input from a separate diagnostic build.

Only the hidden definition kernel differs from the target image. Bind the raw
request to the process that emitted it, never to a separate clean execution.
Object addresses are observation data only. They are not part of generated Code.
"""
import struct
from pathlib import Path

NAMES = ('java/lang/invoke/LambdaForm$MH', 'java/lang/invoke/LambdaForm$DMH',
         'java/lang/invoke/LambdaForm$BMH')
KERNEL = 'hidden-class-definition-kernel'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def decode(record):
    """Decode the diagnostic envelope. Bytecode qualification is separate."""
    require(len(record) >= 256, 'Complete request header required')
    magic, abi, header, host, kind, pc, uid, depth = struct.unpack_from('<8I', record)
    require((magic, abi, header, host) == (0x31515242, 2, 256, 4925) and
            (kind, pc, uid) == (20, 57, 47313) and depth > 0, 'Original bootstrap failure context required')
    offset, length, init, flags = struct.unpack_from('<4Q', record, 32)
    mask = struct.unpack_from('<6I', record, 64)
    size, = struct.unpack_from('<Q', record, 88)
    argv = list(struct.unpack_from('<10Q', record, 96))
    data_type, coder, name_bytes, class_flags = struct.unpack_from('<4I', record, 176)
    require(mask == (0, 1, 1, 0, 1, 0) and (offset, init, flags) == (0, 1, 10)
            and len(record) == header+length and size == length and 10 <= length <= 65536,
            'Exact initialized hidden request and whole Classfile required')
    require(argv == [0, argv[1], argv[2], argv[3], offset, length, 0, init, flags, argv[9]] and
            len({argv[1], argv[2], argv[3], argv[9]}) == 4 and
            all(v > 0 and v % 8 == 0 for v in (argv[1], argv[2], argv[3], argv[9])),
            'Original argument vector must match the header and object kinds')
    require((data_type, class_flags) == (4925, 1) and coder in (0, 1) and
            0 < name_bytes <= 64 and name_bytes % (1 << coder) == 0 and
            not any(record[192+name_bytes:header]), 'Canonical Class, ClassData and complete name required')
    name = record[192:192+name_bytes].decode('utf-16le' if coder else 'latin1')
    require(name in NAMES and record[header:header+8] == bytes.fromhex('cafebabe00000041'),
            'Exact bootstrap LambdaForm name and Java 21 class version required')
    return dict(verified=True, argv=argv, lookup_class=dict(oop=argv[1], represented_type_id=host,
                loader_index=0, module_index=0, class_flags=class_flags), name=dict(oop=argv[2], text=name),
                source_byte_array=dict(oop=argv[3], payload=size), offset=offset, length=length,
                loader_argument=dict(oop=0), protection_domain=dict(oop=0), initialize=init, definition_flags=flags,
                class_data=dict(oop=argv[9], type_id=data_type), captured_Context_kind=kind,
                failure_context=dict(kind=kind, UID=uid, PC=pc, depth=depth, pending=0),
                clean_Context_not_claimed=True, full_game_ready=False), record[header:]


def preserved_entry(io, target, parent, actual, receipt):
    """Bind a retained server entry to a verified clean execution and the diagnostic PE."""
    if 'Original_Game_Main_call_preserved' in parent:
        require(parent['Original_Game_Main_call_preserved'] is True, 'Unpreserved clean entry')
        return []
    clean_pe = actual['clean_PE']
    entry = parent['entry_projection']
    require(parent['verified'] and not parent.get('diagnostic_only')
            and parent['inputs_before_after_equal'] and actual['diagnostic_only']
            and actual['entry_projection'] == entry
            and actual['runtime'] == parent['runtime']
            and actual['server_argument'] == parent['server_argument'] == 'nogui',
            'Diagnostic must retain the same verified server and runtime')
    source = io.read(entry)
    contract = io.read(source['contract'])
    model, projection = contract['model'], source['projection']
    require(source['verified'] and contract['verified'] and model['kind'] == 'original_dedicated_server_main'
            and model['method'] == projection['main'] and model['class_id'] == projection['class_id']
            and not model['original_Java_Code_changed'] and not model['host_writes_Java_argv']
            and model['argv'] == projection['argv'] and not model['argv']['credentials']
            and [r['text'] for r in model['argv']['rows']] == ['nogui'], 'Changed original server entry')
    clean, diagnostic = io.read(clean_pe), io.read(receipt['actual_PE'])
    require(diagnostic['parent_PE'] == clean_pe and diagnostic['diagnostic_only']
            and not clean.get('diagnostic_only') and clean['actual_build'] == target,
            'Clean and diagnostic links are unrelated')
    for pe, image in ((clean, parent), (diagnostic, actual)):
        require(pe['verified'] and pe['EXE'] == image['EXE'] and pe['namespace'] == image['namespace']
                and pe['complete_named_relocation_closure'] and pe['exported_entry_exact']
                and pe['linked_object_count'] == len(image['objects'])
                and pe['server_argv']['argc'] == 1 and pe['server_argv']['argument'] == 'nogui',
                'Invalid linked server entry')
    execution = io.read(receipt['clean_execution'])
    require(execution['verified'] and execution['actual_build'] == target and execution['actual_PE'] == clean_pe
            and execution['EXE'] == parent['EXE'] and execution['Native_executed']
            and execution['entry_progress_error'] is None and execution['entry_progress']['main_called']
            and execution['input_artifacts_verified_before_and_after'] and not execution['account_or_token_files_read']
            and execution['natural_termination'] and not execution['timed_out'],
            'Original server Main must have been reached in the clean image')
    return [entry, source['contract'], clean_pe, receipt['clean_execution']]


def verify_record(io, target, capture):
    request = io.read(capture)
    observation_ref = request['actual_observation']
    receipt_ref = request['actual_observation_proof']
    observation, receipt = io.read(observation_ref), io.read(receipt_ref)
    observed = request['parent_build']
    require(receipt['verified'] and observed != target and receipt['actual_build'] == observed
            and receipt['result'] == observation_ref and receipt['target_build'] == target
            and request['available'] and request['complete_original_arguments_observed'],
            'Separate diagnostic origin and selected compilation target required')
    actual = io.read(observed)
    parent = io.read(target)
    require(actual['verified'] and parent['verified'] and actual['clean_actual'] == target
            and actual['namespace'] == parent['namespace'] and actual['diagnostic_kernel_after_error_only']
            and actual['Original_Game_Main_call_preserved'] is True,
            'Unchanged entry and lookup namespace required')
    entry_inputs = preserved_entry(io, target, parent, actual, receipt)
    before, after = parent['objects'], actual['objects']
    require(len(before) == len(after) and len(before) > 1, 'Complete diagnostic object graph required')
    different = [(a, b) for a, b in zip(before, after) if a != b]
    require(len(different) == 1, 'Exactly one development-only kernel may differ')
    for image, obj in zip((parent, actual), different[0]):
        units = [u for u in image['changed_units'] if u['role'] == KERNEL]
        require(len(units) == 1 and units[0]['object'] == obj and units[0]['complete_COFF_equal']
                and image['objects'].count(obj) == 1, 'Exact paired kernel identity required')
    pe = io.read(receipt['actual_PE'])
    execution = io.read(receipt['execution'])
    report = receipt['report']
    require(pe['verified'] and pe['actual_build'] == observed and pe['complete_named_relocation_closure']
            and pe['EXE'] == execution['EXE'] == actual['EXE'] and execution['actual_build'] == observed
            and execution['actual_PE'] == receipt['actual_PE'] and execution['Native_executed']
            and execution['input_artifacts_verified_before_and_after'] and execution['natural_termination']
            and not execution['timed_out'] and execution['process_exit'] == 70
            and [r for r in execution['reports'] if Path(r['path']).name == 'class-request.bin'] == [report],
            'Native execution and original report must identify the same image')
    raw, blob = decode(io.checked(report).read_bytes())
    require(observation == dict(raw, classfile=request['classfile']) and
            all(request.get(k) == v for k, v in observation.items()) and
            blob == io.checked(request['classfile']).read_bytes(), 'Observed request or original bytes differ')
    inputs = [*entry_inputs, target, observed, capture, observation_ref, receipt_ref, receipt['actual_PE'],
              receipt['execution'], report, request['classfile'], *different[0], io.artifact(__file__)]
    for ref in inputs:
        io.checked(ref)
    return observed, inputs
