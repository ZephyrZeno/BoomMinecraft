"""Exercise cross-class field and type checks on synthetic original classes and x64 bytes."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


spec = spec_from_file_location('typed_reads', Path(__file__).resolve().parents[1] / 'scripts/original-typed-reads-linked.py')
R = module_from_spec(spec)
spec.loader.exec_module(R)


class TypedReads(unittest.TestCase):
    base = 0x140000000

    def setUp(self):
        self.build('I')

    def build(self, descriptor):
        reference = descriptor.startswith(('L', '['))
        width = 8 if reference else 4
        tail = 'b0 b20004 57 01 b0' if reference else 'ac b20004 57 03 ac'
        code = bytes.fromhex('2a c10002 99000b 2a c00002 b40003 ' + tail)
        decl = dict(name='read', descriptor='()' + descriptor, access=1)
        pcs = [0, 1, 4, 7, 8, 11, 14, 15, 18, 19, 20]
        self.method = dict(decl, UID=32, Class=4, declared_slot=0, Class_SHA256='a' * 64,
                           Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(),
                           emitted_PCs=pcs, max_locals=1, max_stack=1, original_handlers=[])
        default = dict(name='DEFAULT', descriptor='LRoot;', access=26)
        value = dict(name='value', descriptor=descriptor, access=18)
        self.pool = {3: dict(owner='Item', name='value', descriptor=descriptor),
                     4: dict(owner='Root', name='DEFAULT', descriptor='LRoot;')}
        self.main = SimpleNamespace(name='Root', methods=[decl], fields=[default], member=self.pool.get,
                                    class_name={2: 'Item'}.get,
                                    code=lambda _: dict(bytes=code, max_locals=1, max_stack=1, handlers=[]))
        self.other = SimpleNamespace(name='Item', fields=[value])
        classes = {i: dict(id=i, name=name, method_ids=[32] if i == 4 else [],
                           origin=dict(loader='vanilla-application', sha256=digest))
                   for i, name, digest in ((4, 'Root', 'a' * 64), (5, 'Item', 'b' * 64))}
        self.sources = SimpleNamespace(classes=classes, raw=lambda c: self.main if c['id'] == 4 else self.other,
                                       lookup=lambda loader, name: next((c for c in classes.values()
                                           if c['name'] == name and c['origin']['loader'] == loader), None))
        packed = dict(member=dict(value, index=0, owner=5), storage_bytes=width, offset=0, reference=reference)
        self.layouts = {i: dict(class_id=i, defining_loader=c['origin']['loader'], diagnostic=None,
                                source_sha256=c['origin']['sha256'], name=c['name'],
                                candidate={'class': i, 'fields': [packed] if i == 5 else [],
                                           'reference_prefix': int(reference and i == 5), 'payload_bytes': 8})
                        for i, c in classes.items()}
        self.maps = [dict(id=17, declaring_class=5, declaring_field=0, reference=reference, storage_bytes=width,
                          rows=[dict(receiver_class=5, offset=0)])]
        self.labels = ''.join(f'boom_m32_body_L{p}:\n mov DWORD PTR [rsp+240], {p}\n' for p in pcs)
        self.symbols = dict(boom_m32_body=128, boom_runtime_instanceof=32, boom_runtime_cast=48,
                            boom_exception_materialize=64, boom_field_address=80, boom_field_map17=800,
                            boom_batch_field_record17=1024, boom_runtime_type_map=1080, boom_t5=1160,
                            boom_s4_0=1280)
        self.data = bytearray(1400)
        struct.pack_into('<3si3siBi', self.data, 800, bytes.fromhex('4c8d05'), 1024-807,
                         bytes.fromhex('4c8d0d'), 1080-814, 0xe9, 80-819)
        struct.pack_into('<6IQ2I', self.data, 1024, 0x464d4150, 1, 1, width, int(reference), 0, self.base+1056, 5, 0)
        self.starts, self.calls, jumps = {}, {}, []
        body = bytearray()

        def relative(prefix, dest):
            body.extend(bytes.fromhex(prefix))
            body.extend(struct.pack('<i', dest-128-len(body)-4))

        for pc in pcs:
            body.extend(bytes.fromhex('c78424') + struct.pack('<II', 240, pc))
            self.starts[pc] = 128 + len(body)
            if pc == 15:
                relative('488b05', 1280)
                body.extend(bytes.fromhex('48898424 c8000000'))
            if pc not in (1, 8, 11):
                continue
            body.extend(bytes.fromhex('488b8c24 c8000000'))
            if pc == 11:
                body.extend(bytes.fromhex('488b542430'))
            else:
                relative('488d15', 1080)
                relative('4c8d05', 1160)
                body.extend(bytes.fromhex('4c8b4c2430'))
            self.calls[pc] = 128 + len(body)
            relative('e8', {1: 32, 8: 48, 11: 800}[pc])
            body.extend(bytes.fromhex('4c8b542430 41833a00 74'))
            body.append(18 if pc == 11 else 21)
            body.extend(bytes.fromhex('41c74204') + struct.pack('<I', pc) + bytes.fromhex('41c74208 20000000'))
            jumps.append((len(body), pc == 11))
            if pc == 11:
                body.extend(bytes.fromhex('eb00 488b00' if reference else 'eb00 8b00'))
            else:
                body.extend(bytes.fromhex('e900000000'))
            body.extend(bytes.fromhex('48898424 c8000000'))
        for position, short in jumps:
            size, fmt = (2, '<b') if short else (5, '<i')
            struct.pack_into(fmt, body, position+1, len(body)-position-size)
        self.throw = 128 + len(body)
        body.extend(bytes.fromhex('488b4c2430'))
        relative('e8', 64)
        self.data[128:128+len(body)] = body
        self.materialized = dict(runtime_functions=[(128, 128+len(body), 0)])

    def virtual_section(self, address, size):
        return dict(flags=0x60000000 if address < 1024 else (0x40000000 if address < 1280 else 0xc0000000))

    def at(self, address, size):
        return bytes(self.data[address:address+size])

    def plan(self):
        return R.plan(self.method, self.sources, self.layouts, self.maps)

    def check(self):
        return R.verify(self, self.symbols, self.materialized, self.method, self.labels, self.plan())

    def reject_changes(self, *positions):
        for pos in positions:
            with self.subTest(position=pos):
                self.data[pos] ^= 1
                try:
                    self.assertRaises(ValueError, self.check)
                finally:
                    self.data[pos] ^= 1

    def test_checks_both_branch_widths_and_all_accesses(self):
        result = self.check()
        self.assertEqual(result['throw_RVA'], self.throw)
        self.assertEqual(result['maps']['17']['rows'], 1)
        self.assertEqual(result['static'], [dict(PC=15, cell_RVA=1280, slot=200)])
        self.assertEqual([e['PC'] for e in result['calls']], [1, 8, 11])
        self.assertFalse(result['execution_inferred'])

    def test_class_reference_cannot_use_different_loader(self):
        self.sources.classes[5]['origin']['loader'] = 'bootstrap'
        self.assertRaises(ValueError, self.plan)

    def test_reject_unresolved_cast_class(self):
        self.main.class_name = lambda cp: 'Missing'
        self.assertRaises(ValueError, self.plan)

    def test_static_reference_owner(self):
        self.pool[4]['owner'] = 'Item'
        self.assertRaises(ValueError, self.plan)

    def test_static_reference_must_not_be_volatile(self):
        self.main.fields[0]['access'] |= 0x40
        self.assertRaises(ValueError, self.plan)

    def test_static_read_address_and_stack_slot(self):
        self.reject_changes(self.starts[15]+3, self.starts[15]+11)

    def test_instanceof_type_map_and_target(self):
        self.reject_changes(self.starts[1]+11, self.starts[1]+18, self.calls[1]+1)

    def test_cast_frame_context_and_callee(self):
        self.reject_changes(self.starts[8]+4, self.starts[8]+24, self.calls[8]+1)

    def test_exception_coordinates_and_exit(self):
        self.reject_changes(self.calls[1]+15, self.calls[1]+20, self.calls[8]+28,
                            self.calls[11]+32, self.throw+6)

    def test_field_adapter_and_offset(self):
        self.reject_changes(803, 817, 1056, 1060)

    def test_integer_width_and_result_slot(self):
        self.reject_changes(self.starts[14]-21, self.starts[14]-15)

    def test_array_and_object_reads_use_reference_storage(self):
        for descriptor in ('[D', 'LItem;', '[[I'):
            with self.subTest(descriptor=descriptor):
                self.build(descriptor)
                field, = self.plan()['fields']
                self.assertEqual((field['PC'], field['storage_bytes'], field['reference']), (11, 8, True))
                self.assertEqual(self.check()['maps']['17']['table_RVA'], 1056)

    def test_reference_read_cannot_truncate_or_change_the_result_register(self):
        self.build('[D')
        load = self.starts[14] - 22
        self.assertEqual(self.at(load, 3), bytes.fromhex('488b00'))
        for rex in (0x40, 0x49, 0x4c):
            with self.subTest(rex=rex):
                self.data[load] = rex
                self.assertRaises(ValueError, self.check)

    def test_reference_map_must_keep_width_and_reference_flag(self):
        self.build('LItem;')
        self.reject_changes(1024 + 12, 1024 + 16)
        self.maps[0]['reference'] = False
        self.assertRaises(ValueError, self.plan)

    def test_reference_field_cannot_overlap_scalar_storage(self):
        self.build('[D')
        self.layouts[5]['candidate']['reference_prefix'] = 0
        self.assertRaises(ValueError, self.plan)

    def test_reject_changed_reference_descriptor(self):
        self.build('LItem;')
        self.pool[3]['descriptor'] = '[D'
        self.assertRaises(ValueError, self.plan)

    def test_reference_access_still_rejects_writes_and_scalar_aliases(self):
        self.build('[D')
        field, = self.plan()['fields']
        for changed in (dict(opcode=181), dict(storage_bytes=4), dict(reference=False),
                        dict(field=dict(field['field'], descriptor='J'))):
            with self.subTest(changed=changed):
                self.assertRaises(ValueError, R._field_load, dict(field, **changed))

    def test_missing_position(self):
        self.labels = self.labels.replace('body_L8:', 'body_L6:')
        self.assertRaises(ValueError, self.check)
