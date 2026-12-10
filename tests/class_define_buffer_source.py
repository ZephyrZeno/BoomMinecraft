"""Portable Source tests. No assembler, native execution, JVM or game is used."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import re
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


A = load('define_buffer_portable_API', ROOT / 'scripts/class-define-buffer-source.py')
F = load('define_buffer_portable_Frame', ROOT / 'scripts/verify-batch-frames.py')


def class_bytes(name, parent, fields=(), methods=(), access=0x21):
    """Independent minimal Classfile writer for actual original readers."""
    pool, cache = [], {}
    def utf(value):
        key = ('utf', value)
        if key not in cache:
            data = value.encode('utf-8')
            pool.append(b'\x01' + struct.pack('>H', len(data)) + data)
            cache[key] = len(pool)
        return cache[key]
    def cls(value):
        key = ('class', value)
        if key not in cache:
            ident = utf(value)
            pool.append(b'\x07' + struct.pack('>H', ident))
            cache[key] = len(pool)
        return cache[key]
    this_, super_ = cls(name), cls(parent)
    field_data = []
    for field, descriptor, flags in fields:
        field_data.append(struct.pack('>4H', flags, utf(field), utf(descriptor), 0))
    method_data = []
    for method, descriptor, flags, code in methods:
        ni, di = utf(method), utf(descriptor)
        attrs = b''
        if code is not None:
            ci = utf('Code')
            payload = struct.pack('>HHI', 1, 1, len(code)) + code + b'\x00\x00\x00\x00'
            attrs = struct.pack('>HI', ci, len(payload)) + payload
        method_data.append(struct.pack('>4H', flags, ni, di, int(code is not None)) + attrs)
    return (struct.pack('>IHHH', 0xcafebabe, 0, 65, len(pool) + 1) + b''.join(pool)
        + struct.pack('>4H', access, this_, super_, 0) + struct.pack('>H', len(fields))
        + b''.join(field_data) + struct.pack('>H', len(methods)) + b''.join(method_data) + b'\x00\x00')


def catalogue(cid, name, parent, fields=(), methods=()):
    blob = class_bytes(name, parent, fields, methods)
    row = dict(id=cid, name=name, access=0x21, superclass=parent,
        fields=[dict(name=n, descriptor=d, access=a) for n, d, a in fields],
        method_ids=list(range(cid * 100, cid * 100 + len(methods))),
        origin=dict(loader='bootstrap', source_id='jdk:java.base', java_class_major=65,
            sha256=hashlib.sha256(blob).hexdigest()))
    return row, blob


def fixture():
    names = [A.BUFFER, 'java/nio/ByteBuffer', 'java/nio/MappedByteBuffer', *A.DIRECT]
    ids = {name: i + 1 for i, name in enumerate(names)}
    specs = [('address', 'J', 0), ('capacity', 'I', 0x12), ('position', 'I', 2), ('limit', 'I', 2)]
    classes, originals, types_, layouts, ufmp, maps = [], {}, [], [], [], []
    for name in names:
        cid = ids[name]
        parent = A.PARENTS.get(name, 'java/lang/Object')
        methods = [('isDirect', '()Z', 1, b'\x04\xac')] if name in A.DIRECT else []
        row, raw = catalogue(cid, name, parent, specs if name == A.BUFFER else (), methods)
        classes.append(row); originals[cid] = raw
        types_.append(dict(id=cid, name=name, kind=1, defining_loader='bootstrap',
            source_sha256=row['origin']['sha256'], parent_component=ids.get(parent),
            ancestors=[ids[A.BUFFER]] if name != A.BUFFER else []))
        if name in A.DIRECT:
            entries = []
            for index, (field, desc, access) in enumerate(specs):
                offset = [8, 16, 20, 24][index]
                entries.append(dict(member=dict(owner=ids[A.BUFFER], index=index, name=field,
                    descriptor=desc), storage_bytes=8 if desc == 'J' else 4, reference=False, offset=offset))
            layouts.append(dict(class_id=cid, source_sha256=row['origin']['sha256'], diagnostic=None,
                candidate=dict(payload_bytes=32, reference_prefix=1, fields=entries)))
    for index, (field, desc, access) in enumerate(specs):
        ident, width = 100 + index, 8 if desc == 'J' else 4
        ufmp.append(dict(id=ident, class_id=ids[A.BUFFER], field_index=index, name=field,
            descriptor=desc, access=access, class_sha256=classes[0]['origin']['sha256'],
            storage_bytes=width, reference=False, kind=6 if desc == 'J' else 5, address_map=ident))
        maps.append(dict(id=ident, declaring_class=ids[A.BUFFER], declaring_field=index,
            storage_bytes=width, reference=False,
            rows=[dict(receiver_class=ids[name], offset=[8, 16, 20, 24][index]) for name in A.DIRECT]))
    return dict(classes=classes, originals=originals, layouts=layouts, ufmp=ufmp,
        field_maps=maps, runtime_types=types_)


class DefineBufferSourceTests(unittest.TestCase):
    def setUp(self):
        self.inputs = fixture()
        self.cls, self.blob = catalogue(7, 'java/lang/ClassLoader', 'java/lang/Object', methods=[
            ('defineClass2', A.DESCRIPTOR, 0x108, None)])
        self.native = A.project(self.cls, self.blob, F.original_methods)

    def rows(self):
        return A.direct_rows(**self.inputs)

    def model(self):
        return A._sealed(dict(schema='boom-class-define-buffer-Source-v1', native=self.native,
            direct_rows=self.rows(), Source_only=True, memory_admitted=False, root_span_installed=False,
            assembled=False, linked=False, executed=False, automatic_GC=False, concurrent_GC=False,
            slot_count=64, slot_bytes=128, roots_per_slot=8, root_cells=512,
            native_root_spans=[dict(symbol=A.ROOTS, count=512, width=8)],
            strict_service='boom_class_define_builtin', byte_copy_native1_offset=0,
            byte_array=dict(allocation_kind=8, heap_tag=264, reference_prefix=0, payload_offset=0)))

    def test_original_native_inventory_is_read_from_whole_Classfile(self):
        self.assertEqual(self.native['method'], self.cls['method_ids'][0])
        self.assertIsNone(self.native['code_sha256'])
        self.assertEqual(self.native['argv_slots'], 7)

    def test_native_wrong_domain_bytes_inventory_access_and_Code_are_rejected(self):
        for field, value in [('loader', 'platform'), ('source_id', 'jdk:jdk.localedata'), ('generated', {'fake': True})]:
            cls = copy.deepcopy(self.cls); cls['origin'][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                A.project(cls, self.blob, F.original_methods)
        with self.assertRaises(ValueError): A.project(self.cls, self.blob + b'\x00', F.original_methods)
        cls = copy.deepcopy(self.cls); cls['method_ids'].append(9)
        with self.assertRaises(ValueError): A.project(cls, self.blob, F.original_methods)
        for flags, code in [(0x102, None), (0x108, b'\xb1')]:
            cls, blob = catalogue(7, self.cls['name'], 'java/lang/Object', methods=[('defineClass2', A.DESCRIPTOR, flags, code)])
            with self.subTest(flags=flags, code=code), self.assertRaises(ValueError): A.project(cls, blob, F.original_methods)

    def test_native_wrong_descriptor_and_operation_are_rejected(self):
        for key, value in [('descriptor', A.B.DESCRIPTOR), ('name', 'defineClass1'), ('operation', 1),
            ('argv_slots', 8), ('code_sha256', '0' * 64), ('access', 0x102), ('method', True)]:
            candidate = dict(self.native, **{key: value})
            with self.subTest(key=key), self.assertRaises(ValueError): A.validate_native(candidate)

    def test_true_direct_classes_join_all_original_field_sources(self):
        rows = self.rows()
        self.assertEqual([r['name'] for r in rows], list(A.DIRECT))
        self.assertEqual(rows[0]['offsets'], dict(address=8, capacity=16, position=20, limit=24))
        self.assertEqual(rows[1]['field_joins']['address']['field_id'], 100)
        self.assertEqual(rows[0]['original_isDirect']['code_hex'], '04ac')

    def test_changed_raw_Class_or_loader_domain_is_rejected(self):
        direct = self.inputs['classes'][-1]
        self.inputs['originals'][direct['id']] += b'\x00'
        with self.assertRaises(ValueError): self.rows()
        self.inputs = fixture(); self.inputs['classes'][-1]['origin']['loader'] = 'platform'
        with self.assertRaises(ValueError): self.rows()

    def test_same_shape_non_direct_Class_or_fake_isDirect_is_rejected(self):
        direct = self.inputs['classes'][-1]
        name, parent = direct['name'], direct['superclass']
        for code in (b'\x03\xac', b'\x04\x00\xac'):
            row, blob = catalogue(direct['id'], name, parent, methods=[('isDirect', '()Z', 1, code)])
            self.inputs['classes'][-1] = row; self.inputs['originals'][row['id']] = blob
            for key in ('runtime_types', 'layouts'):
                for value in self.inputs[key]:
                    if value.get('class_id', value.get('id')) == row['id']:
                        value['source_sha256'] = row['origin']['sha256']
            with self.subTest(code=code), self.assertRaises(ValueError): self.rows()
        self.inputs = fixture(); self.inputs['classes'][-1]['name'] = 'p/Lookalike'
        with self.assertRaises(ValueError): self.rows()

    def test_UFMP_wrong_owner_slot_width_kind_or_Class_digest_is_rejected(self):
        baseline = copy.deepcopy(self.inputs)
        for key, value in [('class_id', 2), ('field_index', 99), ('class_sha256', '0' * 64),
            ('storage_bytes', 4), ('reference', True), ('kind', 5), ('access', 8)]:
            self.inputs = copy.deepcopy(baseline); self.inputs['ufmp'][0][key] = value
            with self.subTest(key=key), self.assertRaises((ValueError, KeyError)): self.rows()

    def test_actual_receiver_FMAP_and_packed_offset_must_agree(self):
        baseline = copy.deepcopy(self.inputs)
        for variant in ('receiver', 'offset', 'owner', 'width', 'missing'):
            self.inputs = copy.deepcopy(baseline); mapping = self.inputs['field_maps'][0]
            if variant == 'receiver': mapping['rows'][0]['receiver_class'] = 987
            elif variant == 'offset': mapping['rows'][0]['offset'] = 16
            elif variant == 'owner': mapping['declaring_class'] = 2
            elif variant == 'width': mapping['storage_bytes'] = 4
            else: mapping['rows'].pop()
            with self.subTest(variant=variant), self.assertRaises(ValueError): self.rows()

    def test_scalar_cannot_overlap_references_be_unaligned_or_exceed_payload(self):
        baseline = copy.deepcopy(self.inputs)
        for offset in (0, 9, 32):
            self.inputs = copy.deepcopy(baseline)
            self.inputs['layouts'][0]['candidate']['fields'][0]['offset'] = offset
            self.inputs['field_maps'][0]['rows'][0]['offset'] = offset
            with self.subTest(offset=offset), self.assertRaises(ValueError): self.rows()

    def test_TYPE_original_superclass_digest_and_loader_are_required(self):
        baseline = copy.deepcopy(self.inputs)
        for key, value in [('parent_component', 99), ('source_sha256', '0' * 64),
            ('defining_loader', 'platform'), ('kind', 3), ('ancestors', [])]:
            self.inputs = copy.deepcopy(baseline); self.inputs['runtime_types'][-1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): self.rows()

    def test_slice_uses_explicit_offset_once_and_does_not_admit_memory(self):
        result = A.checked_slice(4096, 9, 6, 8, 2, 5)
        self.assertEqual(result, dict(address=4098, length=5, memory_admitted=False))
        self.assertEqual(A.checked_slice(4096, 0, 0, 0, 0, 0)['length'], 0)
        self.assertEqual(A.checked_slice(1, 0x7fffffff, 0, 0x7fffffff, 0x7fffffff, 0)['address'], 0x80000000)

    def test_negative_outside_capacity_invalid_Buffer_state_and_wrap_are_rejected(self):
        for args in [(100, 8, 0, 8, -1, 1), (100, 8, 0, 8, 0, -1), (100, 8, 0, 8, 9, 0),
            (100, 8, 0, 8, 7, 2), (100, 8, 9, 8, 0, 1), (100, 8, 0, 9, 0, 1),
            (0, 8, 0, 8, 0, 1), (2**64 - 2, 8, 0, 8, 3, 0), (2**64 - 2, 8, 0, 8, 0, 2),
            (100, 2**31, 0, 8, 0, 1)]:
            with self.subTest(args=args), self.assertRaises(ValueError): A.checked_slice(*args)

    def test_private_Frame_clone_does_not_change_native1_globals_or_output(self):
        native1 = dict(self.native, name='defineClass1', descriptor=A.B.DESCRIPTOR)
        before_globals = dict(A.B.assembly.__globals__)
        before, _ = A.B.assembly(native1, F.native_adapter)
        text, proof = A.assembly(self.native, F.native_adapter)
        after, _ = A.B.assembly(native1, F.native_adapter)
        self.assertEqual(before, after)
        self.assertEqual(before_globals, A.B.assembly.__globals__)
        self.assertTrue(proof['full_Source_inverse'])
        self.assertTrue(proof['isolated_function_globals'])
        self.assertIn('boom_class_define_buffer', text)
        self.assertNotIn('call boom_class_define_builtin', text)

    def test_root_span_and_pending_lease_storage_are_physical_and_zero_initialized(self):
        text, exports, imports = A.data_assembly(self.model())
        self.assertIn(A.ROOTS + ' QWORD 512 DUP(0)', text)
        self.assertIn(A.SLOTS + ' BYTE 8192 DUP(0)', text)
        self.assertIn('QWORD OFFSET ' + A.ROOTS + ',512', text)
        self.assertIn('boom_runtime_type_map', imports)
        self.assertIn(A.POOL, exports)

    def test_changed_qualified_model_or_colliding_symbols_are_rejected(self):
        for change in ('offset', 'root', 'strict', 'machine'):
            model = self.model()
            if change == 'offset': model['direct_rows'][0]['offsets']['address'] = 16
            elif change == 'root': model['root_cells'] = 511
            elif change == 'strict': model['strict_service'] = 'boom_m41573'
            else: model['executed'] = True
            with self.subTest(change=change), self.assertRaises(ValueError): A.data_assembly(model)
        symbols = dict(A.DEFAULT_SYMBOLS, strict=A.DEFAULT_SYMBOLS['runtime'])
        with self.assertRaises(ValueError): A.data_assembly(self.model(), symbols)

    def test_complete_bridge_Source_and_first_Context_writer_are_unchanged(self):
        text, exports, imports, proof = A.render_service(self.model())
        kernel = A.KERNEL.read_text(encoding='utf-8')
        self.assertEqual(text.removeprefix('OPTION CASEMAP:NONE\n').removesuffix('\nEND\n'), kernel.rstrip())
        self.assertEqual(exports, {A.SERVICE, A.DRAIN})
        self.assertIn('boom_native_memory_span_release', imports)
        self.assertTrue(proof['whole_kernel_inverse']); self.assertFalse(proof['root_span_installed'])
        error = kernel.split('cdbuf_error PROC PRIVATE\n', 1)[1].split('cdbuf_error ENDP', 1)[0]
        self.assertIn('cmp DWORD PTR [rcx],0', error)
        self.assertIn('cmp QWORD PTR [rcx+16],0', error)
        self.assertEqual(re.findall(r'^ mov (?:DWORD|QWORD) PTR \[rcx[^\]]*\],.*$', error, re.M), [' mov DWORD PTR [rcx],edx'])
        with self.assertRaises(ValueError): A.render_service(self.model(), kernel.replace('rep movsb', 'nop'))

    def test_canonical_roots_and_envelope_pool_cannot_be_silently_renamed(self):
        for key in ('pool', 'rows', 'roots', 'slots', 'root_span'):
            symbols = dict(A.DEFAULT_SYMBOLS); symbols[key] = 'foreign_' + key
            with self.subTest(key=key), self.assertRaises(ValueError): A.data_assembly(self.model(), symbols)

    def test_lease_release_precedes_strict_transaction_and_drain_retains_failure(self):
        kernel = A.KERNEL.read_text(encoding='utf-8')
        raw = kernel.split(A.SERVICE + ' PROC FRAME\n', 1)[1].split(A.SERVICE + ' ENDP', 1)[0]
        self.assertLess(raw.index('call boom_native_memory_span_acquire'), raw.index('rep movsb'))
        self.assertLess(raw.index('rep movsb'), raw.index('call boom_native_memory_span_release'))
        self.assertLess(raw.index('call boom_native_memory_span_release'), raw.index('call boom_class_define_builtin'))
        self.assertNotIn('call boom_m', raw)
        self.assertIn('movsxd r8,DWORD PTR [r12+24]', raw)
        self.assertIn('movsxd r9,DWORD PTR [r12+32]', raw)
        pending = raw.split('cdbuf_release_pending:\n', 1)[1].split('cdbuf_quarantine:', 1)[0]
        self.assertIn('mov DWORD PTR [r14],2', pending)
        self.assertNotIn('[r14+96],0', pending)
        self.assertNotIn('[r15+', pending)
        drain = kernel.split(A.DRAIN + ' PROC FRAME\n', 1)[1]
        self.assertIn('lock cmpxchg DWORD PTR [r12],edx', drain)
        self.assertIn('call boom_native_memory_span_release\n test eax,eax\n jnz cdbuf_d_pending', drain)
        self.assertIn('cdbuf_d_pending:\n mov DWORD PTR [r12],2', drain)


class DefineBufferCleanupSourceTests(unittest.TestCase):
    @staticmethod
    def entry():
        return ('EXTERN boom_main_jimage_prepare:PROC\n'
            'vpe_all_workers_joined:\n call boom_main_jimage_unload_modules\n'
            'vpe_jimage_modules_unloaded:\n'
            ' ; Source users/workers and original library unload completed above.\n'
            ' ; Release failure branches preserve all VM/common-owner memory.\n'
            ' call unrelated_owner_drain\n'
            'vpe_native_owner_error:\n'
            ' ; Keep all VM memory alive for process teardown if a native owner remains.\n'
            ' mov DWORD PTR [boom_vm_entry_report+68],eax\n'
            ' cmp DWORD PTR [boom_vm_entry_report+80],86\n'
            ' je vpe_report\n mov DWORD PTR [boom_vm_entry_report+80],70\n'
            ' jmp vpe_report\n'
            ' call boom_heap_destroy\n call boom_main_jimage_resources_close\n'
            ' call boom_main_native_memory_close\n')

    def test_cleanup_runs_after_users_before_every_owner_close_and_preserves_Context(self):
        old = self.entry()
        new, edits = A.derive_cleanup_entry(old)
        self.assertEqual(A.restore_cleanup_entry(new, edits), old)
        call = new.index(' call ' + A.DRAIN + '\n')
        self.assertLess(new.index(' call boom_main_jimage_unload_modules\n'), call)
        self.assertLess(call, new.index(' call unrelated_owner_drain\n'))
        self.assertLess(call, new.index(' call boom_heap_destroy\n'))
        self.assertIn(' call ' + A.DRAIN + '\n test eax,eax\n jnz vpe_native_owner_error\n', new)
        self.assertNotIn('boom_vm_entry_context', new)
        self.assertEqual(len(edits), 2)

    def test_cleanup_rejects_missing_ambiguous_reordered_or_installed_lifetimes(self):
        old = self.entry()
        bad = [old.replace('vpe_all_workers_joined:\n', ''),
            old + ' call boom_heap_destroy\n', old.replace(' call boom_heap_destroy\n', '')
                .replace('vpe_all_workers_joined:\n', ' call boom_heap_destroy\nvpe_all_workers_joined:\n'),
            old.replace(' je vpe_report\n', ' je vpe_heap_free\n'), old.replace('\n', '\r\n'),
            A.derive_cleanup_entry(old)[0]]
        for entry in bad:
            with self.subTest(entry=entry), self.assertRaises(ValueError): A.derive_cleanup_entry(entry)

    def test_cleanup_inverse_rejects_changed_or_duplicate_insertions(self):
        new, edits = A.derive_cleanup_entry(self.entry())
        for entry in (new.replace(' test eax,eax\n', ' nop\n', 1), new + edits[1]['after']):
            with self.subTest(entry=entry), self.assertRaises(ValueError): A.restore_cleanup_entry(entry, edits)


if __name__ == '__main__':
    unittest.main()
