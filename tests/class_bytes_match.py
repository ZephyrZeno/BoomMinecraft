"""Source regressions and opt-in real-heap tests for original Class-byte recognition.

This checks a byte[] recognizer, never class definition or loaded-state publication.
Native execution requires both a completed component proof and --execute-root-native.
"""
import argparse
import copy
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import uuid

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SOURCE_API = ROOT / 'scripts/class-bytes-match-source.py'
DEFAULT_SOURCE = ROOT / '.boom/class-bytes-match-v714-a/source-b/verification.json'
MASK64 = (1 << 64) - 1


def require(value, message):
    if not value:
        raise AssertionError(message)


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=digest))


def checked(ref):
    require(artifact(ref['path']) == ref, 'Changed input: ' + ref['path'])
    return Path(ref['path'])


def load(ref):
    return json.loads(checked(ref).read_bytes())


def references(value):
    if isinstance(value, dict):
        if set(value) == {'path', 'digest'}:
            yield value
        else:
            for child in value.values():
                yield from references(child)
    elif isinstance(value, list):
        for child in value:
            yield from references(child)


def unique_refs(values):
    found = {}
    for ref in values:
        key = os.path.normcase(str(Path(ref['path']).resolve()))
        require(key not in found or found[key] == ref, 'Conflicting input pins: ' + key)
        found[key] = ref
    return list(found.values())


def write_json(path, value):
    with Path(path).open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')
    return artifact(path)


def source_module():
    spec = importlib.util.spec_from_file_location('class_bytes_match_source_tests', SOURCE_API)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def reference_hash(raw):
    # Independent implementation; FNV is a candidate key, never byte identity.
    result = 14695981039346656037
    for byte in raw:
        result = ((result ^ byte) * 1099511628211) % (1 << 64)
    return result


def expect_rejection(action, message, expected=None):
    try:
        action()
    except (ValueError, AssertionError, KeyError, TypeError, IndexError) as error:
        if expected is not None:
            require(expected in str(error), message + ': wrong rejection: ' + str(error))
        return dict(case=message, rejected=True, reason=str(error))
    raise AssertionError('Accepted negative case: ' + message)


def source_tests(source_path):
    S = source_module()
    source_ref = artifact(source_path)
    proof = load(source_ref)
    require(proof['verified'] is True and proof['Source_only'] is True
            and proof['inputs_before_after_equal'] is True
            and proof['definition_or_loading_executed'] is False
            and proof['ML_LINK_Native_JVM_GPU_executed'] is False,
            'Completed Source-only recognition proof required')
    inputs = unique_refs([source_ref, artifact(__file__)] + list(references(proof)))
    for ref in inputs:
        checked(ref)
    book = load(proof['book'])
    rows, blob = checked(book['rows']).read_bytes(), checked(book['blob']).read_bytes()
    inputs += [book['rows'], book['blob']]
    require(book['schema'] == 'source_original_class_bytes_book_v1'
            and book['Source_only'] is True and book['coverage'] == [0, 0, 0]
            and book['original_classes_defined'] is False
            and book['Source_Class_byte_recognition_only'] is True,
            'Recognition cannot claim defined or complete loading')
    require(len(rows) == 40 * book['row_count'] == 40 * len(book['classes']),
            'Exact Row40 byte extent')
    handoff = load(proof['inputs'][0])
    provenance = load(handoff['Source_provenance'])
    type_ref = handoff['binary_table_witnesses']['type_rows']
    type_rows = checked(type_ref).read_bytes()
    namespace = load(provenance['namespace'])
    require(book['Source_epoch'] == handoff['Source_epoch'] == provenance['Source_epoch'] > 0,
            'One actual Source epoch')
    require(book['type_capacity'] == namespace['type_capacity']
            == provenance['JCLS_Row48_count'] and len(type_rows) == book['type_capacity'] * 16,
            'One actual type capacity')
    require(type_ref['digest'] == provenance['table_binary_layouts']['type_rows'],
            'TypeRow16 bytes must join original provenance')
    wanted = {row['class_id'] for row in book['classes']}
    catalogue = {}
    with checked(provenance['original_Class_plan']).open(encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            if row['id'] in wanted:
                catalogue[row['id']] = row
    require(set(catalogue) == wanted, 'All book IDs have original catalogue origins')
    raw_refs = {ref['digest']['sha256']: ref for ref in proof['inputs']
                if Path(ref['path']).suffix == '.class'}
    selections, independent_model, expected_rows = [], [], bytearray()
    expected_blob = bytearray()
    require(reference_hash(b'') == 0xcbf29ce484222325
            and reference_hash(b'a') == 0xaf63dc4c8601ec8c
            and reference_hash(b'foobar') == 0x85944171f73967e8, 'Independent FNV known vectors')
    loaders = {'bootstrap': 0, 'platform': 1, 'vanilla-application': 2}
    for i, model in enumerate(book['classes']):
        row = catalogue[model['class_id']]
        raw = checked(raw_refs[row['origin']['sha256']]).read_bytes()
        cid, loader, length, flags, candidate, offset, reserved = struct.unpack_from('<4I3Q', rows, i * 40)
        nameid, definer, typeflags, typereserved = struct.unpack_from('<4I', type_rows, cid * 16)
        require((cid, loader, length, flags, reserved)
                == (row['id'], loaders[row['origin']['loader']], len(raw), 1, 0),
                'Row40 original identity/length/definer/flags')
        require((definer, typeflags, typereserved) == (loader, 1, 0) and nameid != 0xffffffff,
                'Current nonhidden named TypeRow16')
        require(candidate == reference_hash(raw) and blob[offset:offset + length] == raw
                and hashlib.sha256(raw).hexdigest() == row['origin']['sha256'],
                'Candidate hash and every original Class byte')
        require(S.parser().Source(raw).name == row['name'] == model['name'], 'Classfile internal name')
        expected_blob.extend(bytes((-len(expected_blob)) % 8))
        require(offset == len(expected_blob), 'Exact aligned original-byte concatenation')
        expected_blob.extend(raw)
        expected_rows.extend(struct.pack('<4I3Q', cid, loader, length, 1, reference_hash(raw), offset, 0))
        independent_model.append(dict(class_id=cid, loader=loader, name=row['name'],
            source_id=row['origin']['source_id'], length=length, FNV64=reference_hash(raw),
            original_sha256=row['origin']['sha256'], offset=offset))
        selections.append((row, raw))
    require(rows == bytes(expected_rows) and blob == bytes(expected_blob)
            and book['classes'] == independent_model, 'Whole independent book reconstruction')
    keys = [(row['loader'], row['length'], row['FNV64'], row['class_id']) for row in independent_model]
    require(keys == sorted(keys), 'Unsigned full candidate tuple ordering')
    require(S.project(selections, type_rows, book['type_capacity'])
            == (independent_model, rows, blob), 'Pure producer matches independent reconstruction')
    assembly = checked(proof['assembly']).read_bytes()
    kernel = S.KERNEL.read_bytes()
    require(assembly == b'option casemap:none\n' + kernel.replace(b'\r\n', b'\n') + b'\nEND\n',
            'Complete generated assembly inverse to frozen kernel')
    text = kernel.decode()
    require(text.index('cmp QWORD PTR [rbx+16],0') < text.index('mov rax,QWORD PTR [rdx]')
            and text.index('call boom_heap_contains') < text.index('cmp QWORD PTR [r13-8],264'),
            'Full Context and heap ownership checks precede input/header reads')
    require(text.count(' PROC FRAME') == 1 and text.count(' push ') == 8
            and 'sub rsp,72' in text and (8 - 8 * 8 - 72) % 16 == 0,
            'One aligned Win64 FRAME with preserved nonvolatile registers')
    require('cmp al,BYTE PTR [r10+rcx]' in text and 'jne cbm_next' in text
            and 'cbm_next:\n inc ebp\n jmp cbm_candidate' in text.replace('\r\n', '\n'),
            'Full-byte collision comparison continues to the next candidate')
    negatives = []
    first, raw = selections[0]
    def reject_catalogue(label, change):
        altered = copy.deepcopy(first)
        change(altered)
        negatives.append(expect_rejection(lambda: S.project([(altered, raw)], type_rows,
            book['type_capacity']), label))
    reject_catalogue('generated origin', lambda row: row['origin'].update(generated=True))
    reject_catalogue('unknown defining loader', lambda row: row['origin'].update(loader='custom'))
    reject_catalogue('wrong original Class digest', lambda row: row['origin'].update(sha256='0' * 64))
    reject_catalogue('wrong internal Class name', lambda row: row.update(name=row['name'] + '$Wrong'))
    negatives.append(expect_rejection(lambda: S.project([selections[0], selections[0]], type_rows,
        book['type_capacity']), 'duplicate Class ID'))
    negatives.append(expect_rejection(lambda: S.project([], type_rows, book['type_capacity']),
        'empty original selection'))
    negatives.append(expect_rejection(lambda: S.project(selections, type_rows[:-1],
        book['type_capacity']), 'truncated current TypeRow16 book'))
    for label, field, value in [('excluded type', 2, 0), ('array type', 2, 2),
            ('hidden type', 2, 4), ('TypeRow reserved', 3, 1),
            ('wrong current definer', 1, (loaders[first['origin']['loader']] + 1) % 3),
            ('unknown name ID', 0, 0xffffffff)]:
        mutated = bytearray(type_rows)
        struct.pack_into('<I', mutated, first['id'] * 16 + field * 4, value)
        negatives.append(expect_rejection(lambda m=bytes(mutated): S.project([selections[0]], m,
            book['type_capacity']), label))
    # Mutate a nonselected row: selected-class validation alone cannot catch this cohort drift.
    scratch = ROOT / '.boom/class-bytes-match-tests' / uuid.uuid4().hex
    scratch.mkdir(parents=True)
    mutation_refs = []
    wrong_epoch = copy.deepcopy(handoff)
    wrong_epoch['Source_epoch'] += 1
    epoch_ref = write_json(scratch / 'wrong-epoch-handoff.json', wrong_epoch)
    mutation_refs.append(epoch_ref)
    args = [str(row['id']) + '=' + raw_refs[row['origin']['sha256']]['path'] for row, _ in selections]
    epoch_output = scratch / 'must-not-exist-epoch'
    negatives.append(expect_rejection(lambda: S.prepare(epoch_ref['path'], args, epoch_output),
        'reject mixed Source epoch', 'Current original Source namespace/type book joins'))
    require(not epoch_output.exists(), 'Mixed epoch rejected before Source output publication')
    cid = next(cid for cid in range(book['type_capacity']) if cid not in wanted)
    mutated = bytearray(type_rows)
    mutated[cid * 16] ^= 1
    type_path = scratch / 'changed-unselected-type-row.bin'
    type_path.write_bytes(mutated)
    altered_handoff = copy.deepcopy(handoff)
    altered_handoff['binary_table_witnesses']['type_rows'] = artifact(type_path)
    types_handoff = write_json(scratch / 'wrong-type-digest-handoff.json', altered_handoff)
    mutation_refs += [artifact(type_path), types_handoff]
    types_output = scratch / 'must-not-exist-types'
    negatives.append(expect_rejection(lambda: S.prepare(types_handoff['path'], args, types_output),
        'reject unselected TypeRow cohort drift', 'Current original Source namespace/type book joins'))
    require(not types_output.exists(), 'Changed type cohort rejected before Source output publication')
    inputs = unique_refs(inputs)
    for ref in inputs:
        checked(ref)
    report = dict(verified=True, original_classes_checked=len(selections), all_original_bytes_checked=True,
        independent_book_reconstruction=True, complete_generated_assembly_inverse=True,
        source_cohort_negative_tests=2, negatives=negatives,
        negative_fixture_artifacts=mutation_refs, negative_fixtures_Source_admitted=False)
    return dict(source_ref=source_ref, proof=proof, book=book, rows=rows, blob=blob,
                selections=selections, inputs=inputs, report=report)


def machine_inputs(machine_path, fixture):
    ref = artifact(machine_path)
    proof = load(ref)
    require(proof['schema'] == 'class_bytes_match_component_build_v1' and proof['verified'] is True
            and proof['source_verification'] == fixture['source_ref']
            and proof['inputs_before_after_equal'] is True
            and proof['process_counts'] == dict(ML=2, LINK=1)
            and proof['Native_executed'] is False
            and proof['original_class_definition_admitted'] is False,
            'Completed exact-Source component build proof required')
    require(proof['inputs']['assembly'] == fixture['proof']['assembly']
            and proof['inputs']['book'] == fixture['proof']['book']
            and proof['runtime_copy']['digest'] == proof['inputs']['runtime_DLL']['digest'],
            'Component assembly/book and actual runtime copy remain exactly pinned')
    inputs = unique_refs([ref] + list(references(proof)))
    for item in inputs:
        checked(item)
    pair, physical = load(proof['paired_COFF']), load(proof['physical_checkpoint'])
    require(pair['verified'] is True and pair['whole_nondebug_COFF_equal'] is True
            and pair['FRAME_count'] == 1 and pair['exports'] == ['boom_class_bytes_match']
            and pair['imports'] == ['boom_heap_contains'], 'Closed paired COFF proof')
    require(physical['verified'] is True and physical['DLL'] == proof['DLL']
            and physical['pending_named_targets'] == []
            and physical['named_import_DLLs'] == ['boom-runtime.dll']
            and physical['import_symbols'] == ['boom_heap_contains']
            and set(physical['exports']) == {'boom_class_bytes_match'}
            and physical['complete_pdata_bytes'] == 12
            and physical['materialization']['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized'] is True,
            'Complete finite PE materialization and imports')
    inputs = unique_refs(inputs + list(references(pair)))
    for item in inputs:
        checked(item)
    return proof, ref, inputs


def native_tests(machine, fixture):
    require(os.name == 'nt' and C.sizeof(C.c_void_p) == 8, 'Native tests require Windows x64')
    P, U, I, Q = C.c_void_p, C.c_uint32, C.c_int32, C.c_uint64
    dll_dir = os.add_dll_directory(str(Path(machine['runtime_copy']['path']).parent))
    runtime = C.WinDLL(machine['runtime_copy']['path'])
    component = C.WinDLL(machine['DLL']['path'])
    def function(lib, name, result, *args):
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = result, args
        return fn
    create = function(runtime, 'boom_heap_create', P, Q)
    alloc = function(runtime, 'boom_heap_alloc', P, P, Q, U, Q)
    destroy = function(runtime, 'boom_heap_destroy', U, P)
    contains = function(runtime, 'boom_heap_contains', U, P, P)
    array_new = function(runtime, 'boom_array_new', P, P, I, U, P)
    array_store = function(runtime, 'boom_array_store', U, P, I, Q, U, P)
    match = function(component, 'boom_class_bytes_match', P, P, P, P, U)
    counters = dict(heap_create=0, heap_destroy=0, heap_alloc=0, array_new=0,
                    array_store=0, heap_contains=0, matcher=0)
    def context(kind=0, pending=0):
        return (U * 8)(kind, 0x89abcdef, 0x76543210, 0xfedcba98,
                       pending & 0xffffffff, pending >> 32, 0xa55a5aa5, 0x13579bdf)
    def address(value):
        return C.addressof(value)
    def buffer(raw):
        value = C.create_string_buffer(raw, len(raw))
        require(address(value) % 8 == 0, 'Borrowed host metadata is aligned')
        return value
    def pack_request(oop, off, length, loader):
        return buffer(struct.pack('<QiiIIQ', oop or 0, off, length, loader, 0, 0))
    heap = create(4 * 1024 * 1024)
    counters['heap_create'] += 1
    require(heap, 'Real runtime heap created')
    other_heap = None
    cases = []
    arrays = {}
    try:
        other_heap = create(1024 * 1024)
        counters['heap_create'] += 1
        require(other_heap, 'Independent runtime heap created')
        heap_cell = Q(heap)
        row_mem, blob_mem = buffer(fixture['rows']), buffer(fixture['blob'])
        def pool(rows=row_mem, blob=blob_mem, count=None):
            raw = bytearray(128)
            struct.pack_into('<6I5Q', raw, 0, 0x54594243, 1, 128,
                fixture['book']['row_count'] if count is None else count,
                fixture['book']['type_capacity'], 3, fixture['book']['Source_epoch'],
                address(heap_cell), address(rows), address(blob), len(blob))
            return buffer(bytes(raw))
        original_pool = pool()
        def new_array(raw, owner=heap, kind=8):
            ctx = context()
            before = bytes(ctx)
            oop = array_new(owner, len(raw), kind, address(ctx))
            counters['array_new'] += 1
            require(oop and bytes(ctx) == before, 'Real array_new preserved healthy Context')
            if kind == 8:
                for index, byte in enumerate(raw):
                    array_store(oop, index, byte, 8, address(ctx))
                    counters['array_store'] += 1
                require(bytes(ctx) == before and C.string_at(oop, len(raw)) == raw,
                        'Every fixture byte stored through real runtime array_store')
            counters['heap_contains'] += 1
            require(contains(owner, oop) == 1, 'Actual live heap owns array')
            return oop
        def check(label, request, expected=0, error=0, metadata=original_pool,
                  ctx=None, operation=0, request_offset=0, pool_offset=0):
            ctx = context() if ctx is None else ctx
            before_ctx = bytes(ctx)
            snapshots = [(value, bytes(value)) for value in
                         (request, metadata, row_mem, blob_mem) if value is not None]
            result = match(address(ctx), address(request) + request_offset if request is not None else 0,
                address(metadata) + pool_offset if metadata is not None else 0, operation) or 0
            counters['matcher'] += 1
            require(result == expected, label + ': exact result pointer')
            after_ctx = bytearray(before_ctx)
            if error:
                struct.pack_into('<I', after_ctx, 0, error)
            require(bytes(ctx) == after_ctx, label + ': complete Context32 preservation/error')
            require(all(bytes(value) == before for value, before in snapshots),
                    label + ': request and all borrowed inputs immutable')
            cases.append(dict(case=label, error=error, passed=True))
        for index, model in enumerate(fixture['book']['classes']):
            raw = fixture['blob'][model['offset']:model['offset'] + model['length']]
            oop = new_array(raw)
            arrays[model['class_id']] = oop
            saved = C.string_at(oop - 32, len(raw) + 32)
            for repeat in range(2):
                check('complete original Class ' + str(model['class_id']) + '/' + str(repeat),
                    pack_request(oop, 0, len(raw), model['loader']), address(row_mem) + index * 40)
            padded = new_array(b'0123456789ABC' + raw + b'suffix!')
            check('offset slice Class ' + str(model['class_id']),
                pack_request(padded, 13, len(raw), model['loader']), address(row_mem) + index * 40)
            for loader in range(3):
                if loader != model['loader']:
                    check('definer isolation ' + str(model['class_id']) + '/' + str(loader),
                        pack_request(oop, 0, len(raw), loader), error=20)
            for position in (0, len(raw) // 2, len(raw) - 1):
                ctx = context()
                array_store(oop, position, raw[position] ^ 0x80, 8, address(ctx))
                counters['array_store'] += 1
                require(ctx[0] == 0 and ctx[4] == 0 and ctx[5] == 0, 'Mutation setup healthy')
                check('different byte ' + str(model['class_id']) + '/' + str(position),
                    pack_request(oop, 0, len(raw), model['loader']), error=20)
                array_store(oop, position, raw[position], 8, address(ctx))
                counters['array_store'] += 1
            require(C.string_at(oop - 32, len(raw) + 32) == saved,
                    'Matcher never changed real array headers or payload')
        selected = fixture['book']['classes'][0]
        oop = arrays[selected['class_id']]
        n, loader = selected['length'], selected['loader']
        good_request = pack_request(oop, 0, n, loader)
        for label, off, length, error in [('negative offset', -1, n, 5),
                ('negative length', 0, -1, 5), ('past payload', 1, n, 5),
                ('huge positive offset', 0x7fffffff, 1, 5),
                ('huge length', 0, 0x7fffffff, 5), ('empty slice', 0, 0, 20)]:
            check(label, pack_request(oop, off, length, loader), error=error)
        check('null byte array', pack_request(0, 0, n, loader), error=4)
        for key in (3, 0xffffffff):
            check('unprovided definer ' + str(key), pack_request(oop, 0, n, key), error=20)
        for kind in (4, 10, 12):
            wrong_array = new_array(bytes(8), kind=kind)
            check('non byte array kind ' + str(kind), pack_request(wrong_array, 0, 1, loader), error=7)
        foreign = new_array(bytes(32), owner=other_heap)
        check('foreign heap array', pack_request(foreign, 0, 16, loader), error=7)
        naked = buffer(bytes(64))
        check('bare host pointer', pack_request(address(naked), 0, 16, loader), error=7)
        for offset in (1, 16):
            check('interior array pointer ' + str(offset), pack_request(oop + offset, 0, 1, loader), error=7)
        bad_refs = alloc(heap, 16, 1, 264)
        counters['heap_alloc'] += 1
        require(bad_refs, 'Real heap allocation with reference slots')
        check('byte tag with references', pack_request(bad_refs, 0, 8, loader), error=7)
        for label, at, fmt, value in [('request reserved D20', 20, '<I', 1),
                                    ('request reserved Q24', 24, '<Q', 1)]:
            mutated = bytearray(bytes(good_request))
            struct.pack_into(fmt, mutated, at, value)
            check(label, buffer(bytes(mutated)), error=7)
        check('nonzero operation', good_request, error=7, operation=1)
        check('null request', None, error=7)
        check('unaligned request', good_request, error=7, request_offset=1)
        check('null pool', good_request, error=7, metadata=None)
        check('unaligned pool', good_request, error=7, pool_offset=1)
        for label, at, fmt, value in [('pool magic', 0, '<I', 0), ('pool ABI', 4, '<I', 2),
                ('pool bytes', 8, '<I', 127), ('empty row count', 12, '<I', 0),
                ('oversize row count', 12, '<I', 1048577), ('empty type cap', 16, '<I', 0),
                ('oversize type cap', 16, '<I', 1048577), ('loader count', 20, '<I', 4),
                ('zero epoch', 24, '<Q', 0), ('null heap cell pointer', 32, '<Q', 0),
                ('unaligned rows', 40, '<Q', address(row_mem) + 1),
                ('null blob', 48, '<Q', 0), ('short blob', 56, '<Q', 9),
                ('oversize blob', 56, '<Q', 0x100000001), ('pool reserved', 120, '<Q', 1)]:
            mutated = bytearray(bytes(original_pool))
            struct.pack_into(fmt, mutated, at, value)
            check(label, good_request, error=7, metadata=buffer(bytes(mutated)))
        for label, at, fmt, value in [('row flags', 12, '<I', 2), ('row reserved', 32, '<Q', 1),
                ('row CID bound', 0, '<I', fixture['book']['type_capacity']),
                ('row blob overflow', 24, '<Q', MASK64), ('row blob past end', 24, '<Q', len(blob_mem))]:
            mutated = bytearray(fixture['rows'])
            struct.pack_into(fmt, mutated, at, value)
            changed_rows = buffer(bytes(mutated))
            before_rows = bytes(changed_rows)
            check(label, good_request, error=7, metadata=pool(rows=changed_rows))
            require(bytes(changed_rows) == before_rows, 'Malformed borrowed rows not changed')
        heap_cell.value = 0
        check('unbound heap cell', good_request, error=20)
        heap_cell.value = heap
        for label, kind, pending in [('incoming kind', 23, 0), ('pending low word', 0, 1),
                                    ('pending high word', 0, 1 << 32), ('both error channels', 9, 1 << 63)]:
            check(label, None, metadata=None, ctx=context(kind, pending))
        require((match(0, 0, 0, 0) or 0) == 0, 'Null Context avoids all input dereferences')
        counters['matcher'] += 1
        cases.append(dict(case='null Context', error=0, passed=True))
        # These two host rows deliberately violate Source hash provenance. They only
        # exercise collision handling; no class/mirror/loading admission is claimed.
        target = next(row for row in fixture['book']['classes'] if row['class_id'] == 51135)
        raw = fixture['blob'][target['offset']:target['offset'] + target['length']]
        changed = bytearray(raw)
        changed[len(raw) // 2] ^= 1
        false_blob = buffer(bytes(changed) + raw)
        false_rows = buffer(struct.pack('<4I3Q', target['class_id'] - 1, target['loader'], len(raw),
            1, target['FNV64'], 0, 0) + struct.pack('<4I3Q', target['class_id'], target['loader'],
            len(raw), 1, target['FNV64'], len(raw), 0))
        collision_request = pack_request(arrays[target['class_id']], 0, len(raw), target['loader'])
        false_before = bytes(false_rows), bytes(false_blob)
        check('controlled candidate collision skips unequal first row', collision_request,
            address(false_rows) + 40, metadata=pool(rows=false_rows, blob=false_blob, count=2))
        check('candidate hash equality alone cannot match', collision_request, error=20,
            metadata=pool(rows=false_rows, blob=false_blob, count=1))
        require((bytes(false_rows), bytes(false_blob)) == false_before, 'Collision metadata immutable')
        require(bytes(row_mem) == fixture['rows'] and bytes(blob_mem) == fixture['blob'],
                'All admitted Source metadata unchanged')
    finally:
        results = []
        for owned in (other_heap, heap):
            if owned:
                results.append(destroy(owned))
                counters['heap_destroy'] += 1
        dll_dir.close()
        require(all(results), 'Both real runtime heaps destroyed successfully')
    return dict(verified=True, cases=cases, cases_passed=len(cases), API_calls=counters,
        all_original_classes_checked=len(fixture['book']['classes']), actual_runtime_heap_byte_arrays=True,
        byte_setup_only_via_runtime_array_store=True, all_inputs_immutable_during_match=True,
        full_Context32_preserved=True, full_pending_QWORD_checked=True,
        controlled_collision_metadata_Source_admitted=False, collision_is_candidate_key_only=True,
        no_concurrent_mutation_or_collection=True, Java_fields_written=False, SALC_written=False,
        Class_mirrors_created=False, class_definition_executed=False, loaded_events_published=False)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source-verification', type=Path, default=DEFAULT_SOURCE)
    ap.add_argument('--machine-verification', type=Path)
    ap.add_argument('--receipt', type=Path, required=True)
    ap.add_argument('--execute-root-native', action='store_true')
    args = ap.parse_args()
    require(args.execute_root_native == (args.machine_verification is not None),
            'Native execution requires both --machine-verification and --execute-root-native')
    receipt = args.receipt.resolve()
    require(not receipt.exists() and any(receipt != ROOT / name and receipt.is_relative_to(ROOT / name)
            for name in ('.boom', 'target', 'dist')), 'Fresh ignored receipt path required')
    fixture = source_tests(args.source_verification)
    inputs, native, machine_ref = fixture['inputs'], None, None
    if args.execute_root_native:
        machine, machine_ref, machine_refs = machine_inputs(args.machine_verification, fixture)
        inputs = unique_refs(inputs + machine_refs)
        native = native_tests(machine, fixture)
    for ref in inputs:
        checked(ref)
    receipt.parent.mkdir(parents=True, exist_ok=True)
    result = dict(schema='class_bytes_match_tests_v1', verified=True,
        Source_only=not args.execute_root_native, source_verification=fixture['source_ref'],
        machine_verification=machine_ref, source_tests=fixture['report'], native_tests=native,
        inputs=inputs, inputs_before_after_equal=True, Native_executed=args.execute_root_native,
        ML_LINK_JVM_GPU_executed=False, original_class_definition_admitted=False,
        original_game_started=False, full_game_ready=False, coverage=[0, 0, 0])
    print(json.dumps(write_json(receipt, result)))


if __name__ == '__main__':
    main()
