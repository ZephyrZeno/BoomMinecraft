"""Source-owned original Class-byte book and assembly matcher preparation.

No assembler, native library, Java VM or class definition is executed here.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
KERNEL = ROOT / 'native/providers/class_bytes_match.asm.inc'
ABI = ROOT / 'native-config/class-bytes-match-abi.json'
PARSER = ROOT / 'scripts/verify-translation-ir.py'
MASK64 = (1 << 64) - 1
LOADERS = {'bootstrap': 0, 'platform': 1, 'vanilla-application': 2}


def require(value, message):
    if not value:
        raise ValueError(message)


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def checked(value):
    require(artifact(value['path']) == value, 'Changed Source input: ' + value['path'])
    return Path(value['path'])


def save(path, value):
    with Path(path).open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')
    return artifact(path)


def fnv64(raw):
    value = 0xcbf29ce484222325
    for byte in raw:
        value = ((value ^ byte) * 0x100000001b3) & MASK64
    return value


def parser():
    spec = importlib.util.spec_from_file_location('class_bytes_original_reader', PARSER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def project(classes, type_rows, capacity):
    """Pure book projection; caller supplies exact original catalogue rows."""
    require(type(capacity) is int and 0 < capacity <= 1048576
        and len(type_rows) == capacity * 16, 'Exact current TypeRow16 capacity')
    require(0 < len(classes) <= 1048576, 'Nonempty bounded original Class selection')
    I = parser()
    seen, names, records = set(), set(), []
    for catalogue, raw in classes:
        cid = catalogue['id']
        require(type(cid) is int and 0 <= cid < capacity and cid not in seen,
            'Unique source Class ID below actual type capacity')
        origin = catalogue['origin']
        require(not origin.get('generated') and origin['loader'] in LOADERS,
            'Only original builtin-domain Class sources')
        loader = LOADERS[origin['loader']]
        nameid, definer, flags, reserved = struct.unpack_from('<4I', type_rows, cid * 16)
        require(flags == 1 and reserved == 0 and nameid != 0xffffffff and definer == loader,
            'Actual nonhidden named type and exact Source defining loader required')
        require(type(raw) is bytes and 10 <= len(raw) <= 0x7fffffff
            and hashlib.sha256(raw).hexdigest() == origin['sha256'], 'Exact original Class digest')
        source = I.Source(raw)
        require(source.name == catalogue['name'] and not source.name.startswith('[')
            and (loader, source.name) not in names, 'Exact unique original Classfile name')
        seen.add(cid)
        names.add((loader, source.name))
        records.append(dict(class_id=cid, loader=loader, name=source.name,
            source_id=origin['source_id'], length=len(raw), FNV64=fnv64(raw),
            original_sha256=origin['sha256'], raw=raw))
    records.sort(key=lambda row: (row['loader'], row['length'], row['FNV64'], row['class_id']))
    blob = bytearray()
    table = bytearray()
    model = []
    for row in records:
        blob.extend(bytes((-len(blob)) % 8))
        offset = len(blob)
        blob.extend(row['raw'])
        table.extend(struct.pack('<4I3Q', row['class_id'], row['loader'], row['length'],
            1, row['FNV64'], offset, 0))
        model.append({key: value for key, value in row.items() if key != 'raw'} | dict(offset=offset))
    return model, bytes(table), bytes(blob)


def prepare(data_handoff, selections, output):
    output = Path(output).resolve()
    require(not output.exists() and any(output != ROOT / name and output.is_relative_to(ROOT / name)
        for name in ('.boom', 'target', 'dist')), 'Fresh ignored project output')
    handoff_ref = artifact(data_handoff)
    handoff = json.loads(checked(handoff_ref).read_bytes())
    require(handoff['verified'] and handoff['Source_only'] and handoff['coverage'] == [0, 0, 0],
        'Source registry data must not claim completed loading')
    provenance_ref = handoff['Source_provenance']
    provenance = json.loads(checked(provenance_ref).read_bytes())
    catalogue_ref = provenance['original_Class_plan']
    namespace_ref = provenance['namespace']
    namespace = json.loads(checked(namespace_ref).read_bytes())
    types_ref = handoff['binary_table_witnesses']['type_rows']
    type_rows = checked(types_ref).read_bytes()
    capacity = namespace['type_capacity']
    require(provenance['JCLS_Row48_count'] == capacity and handoff['Source_epoch'] > 0
        and handoff['Source_epoch'] == provenance['Source_epoch']
        and types_ref['digest'] == provenance['table_binary_layouts']['type_rows'],
        'Current original Source namespace/type book joins')
    requested = {}
    for selection in selections:
        cid, filename = selection.split('=', 1)
        cid = int(cid)
        require(cid not in requested, 'Duplicate --class source selection')
        requested[cid] = artifact(filename)
    selected = []
    with checked(catalogue_ref).open('r', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            if row['id'] in requested:
                selected.append((row, checked(requested[row['id']]).read_bytes()))
    require(len(selected) == len(requested), 'All selected IDs must be original catalogue members')
    model, rows, blob = project(selected, type_rows, capacity)
    inputs = [handoff_ref, provenance_ref, catalogue_ref, namespace_ref, types_ref]
    inputs += [artifact(path) for path in (__file__, KERNEL, ABI, PARSER)]
    inputs += list(requested.values())
    kernel = KERNEL.read_text(encoding='utf-8')
    require(kernel.count(' PROC FRAME') == 1 and kernel.count('PUBLIC boom_class_bytes_match') == 1
        and kernel.count('EXTERN ') == 1 and 'EXTERN boom_heap_contains:PROC' in kernel,
        'Closed assembly recognition API with one FRAME and one heap validation import')
    require('cmp QWORD PTR [rbx+16],0' in kernel and 'cmp al,BYTE PTR [r10+rcx]' in kernel
        and 'imul r15,r11' in kernel, 'Complete Context guard and hash-plus-all-bytes identity')
    output.mkdir(parents=True)
    asm = output / 'class-bytes-match.asm'
    asm.write_text('option casemap:none\n' + kernel + '\nEND\n', encoding='utf-8', newline='\n')
    row_path, blob_path = output / 'rows.bin', output / 'classes.bin'
    row_path.write_bytes(rows)
    blob_path.write_bytes(blob)
    book_ref = save(output / 'book.json', dict(schema='source_original_class_bytes_book_v1',
        Source_only=True, Source_epoch=handoff['Source_epoch'], type_capacity=capacity,
        row_count=len(model), rows=artifact(row_path), blob=artifact(blob_path), classes=model,
        Source_Class_byte_recognition_only=True, original_classes_defined=False, coverage=[0,0,0]))
    for value in inputs:
        checked(value)
    result = save(output / 'verification.json', dict(verified=True, Source_only=True,
        book=book_ref, assembly=artifact(asm), inputs=inputs, inputs_before_after_equal=True,
        native_method_admitted=False, definition_or_loading_executed=False,
        ML_LINK_Native_JVM_GPU_executed=False, full_game_ready=False))
    return result


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--data-handoff', type=Path, required=True)
    ap.add_argument('--class', dest='selections', action='append', required=True)
    ap.add_argument('--output', type=Path, required=True)
    print(json.dumps(prepare(**vars(ap.parse_args()))))
