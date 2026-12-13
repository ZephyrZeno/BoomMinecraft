"""Fixtures for original pending forwarding constructors and typed exception links."""
from pathlib import Path
import hashlib
import importlib.util
import struct
import unittest


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location('test_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SOURCE = load('original-forwarding-constructor-source')
LINKED = load('forwarding-constructor-linked-source')
REF = 'Lexample/Token;'
DESC = '(Ljava/lang/String;' + REF + 'I)V'


def u2(value):
    return struct.pack('>H', value)


def u4(value):
    return struct.pack('>I', value)


def utf(text):
    return b'\x01' + u2(len(text)) + text.encode('ascii')


def original(name, parent, descriptor, body, *, field=False, target=4, tag=9, flags=25):
    pool = [utf(name), b'\x07' + u2(1), utf(parent), b'\x07' + u2(3), utf('<init>'), utf(descriptor),
            utf('Code'), utf('name'), b'\x08' + u2(8), utf('example/Registry'), b'\x07' + u2(10),
            utf('TOKEN'), utf(REF), b'\x0c' + u2(12) + u2(13), bytes([tag]) + u2(11) + u2(14),
            utf(DESC), b'\x0c' + u2(5) + u2(16), b'\x0a' + u2(target) + u2(17)]
    fields = u2(1) + u2(flags) + u2(12) + u2(13) + u2(0) if field else u2(0)
    code = u2(4) + u2(4) + u4(len(body)) + body + u2(0) + u2(0)
    method = u2(1) + u2(1) + u2(5) + u2(6) + u2(1) + u2(7) + u4(len(code)) + code
    return (b'\xca\xfe\xba\xbe' + u2(0) + u2(65) + u2(len(pool) + 1) + b''.join(pool)
            + u2(33) + u2(2) + u2(4) + u2(0) + fields + method + u2(0))


class Forwarding(unittest.TestCase):
    def setUp(self):
        self.data, self.classes, self.records, self.stops = {}, [], [], []
        self.selection = dict(selected_classes=[], selected_methods={}, selected_function_sha256={})
        self.child = b'\x2a\x12\x09\xb2\x00\x0f\x10\x07\xb7\x00\x12\xb1'
        self.add(1, 'example/Parent', 'java/lang/Object', DESC, b'\xb1')
        self.add(2, 'example/Child', 'example/Parent', '()V', self.child)
        self.add(3, 'example/Another', 'example/Parent', '()V',
                 self.child.replace(b'\x12\x09', b'\x13\x00\x09'))
        self.add(4, 'example/Registry', 'java/lang/Object', '()V', b'\xb1', field=True)
        self.pending = dict(verified=True, diagnostic_only=True, provided_Java_methods=0, rows=self.stops)
        self.directory = dict(records=self.records)
        self.observation = dict(verified=True, actual_build='build', actual_PE='pe', execution='execution',
                                original_Context=dict(kind=20, PC=0, UID=12), first_diagnostic_row=0)
        row = self.stops[1]
        original_frame = dict(UID=12, ClassID=2, origin=self.classes[1]['origin'], name='<init>',
                              descriptor='()V', Code_SHA256=row['original_Code_SHA256'], already_selected_Code=False)
        self.stop = dict(self.observation, diagnostic=None, actual_execution='execution',
                         caller=dict(original=original_frame))
        self.unit = dict(role='original-constructor-pending-stops', object='a.obj', exports=['boom_m12'])

    def add(self, cid, name, parent, desc, body, **opts):
        data = original(name, parent, desc, body, **opts)
        self.data[cid] = data
        mid = 10 + cid
        sha = hashlib.sha256(data).hexdigest()
        digest = hashlib.sha256(body).hexdigest()
        origin = dict(sha256=sha, loader='bootstrap', source_id='jdk:java.base', java_class_major=65)
        self.classes.append(dict(name=name, superclass=parent, id=cid, origin=origin, access=33,
                                 interfaces=[], method_ids=[mid]))
        fields = [dict(index=0, reference=True, access=25, name='TOKEN', descriptor=REF)] if opts.get('field') else []
        self.selection['selected_classes'].append(dict(class_id=cid, source_sha256=sha, fields=fields))
        self.records.append(dict(method=mid, owner=cid, slot=0, descriptor=desc, available=True,
                                 target_emitted=True, source_sha256=sha, code_sha256=digest, parameters=[],
                                 noninstantiable=False))
        self.stops.append(dict(UID=mid, Class=cid, slot=0, descriptor=desc, symbol=f'boom_m{mid}',
                               Java_implementation_supplied=False, original_Class_SHA256=sha,
                               original_Code_SHA256=digest))

    def root(self, text=None):
        if text is None:
            text = SOURCE.BANK.stub(self.stops[1])
        return SOURCE.observed_method(self.stop, self.observation, dict(verified=True, objects=['a.obj']),
                                      self.unit, text, self.pending)

    def batch(self):
        return SOURCE.requests(self.root(), self.classes, self.selection, self.pending, self.directory,
                               lambda cls: self.data[cls['id']])

    def test_share_parent_and_resolve_ldc_w(self):
        result = self.batch()
        self.assertEqual([m['method_id'] for m in result['requests']], [11, 12, 13])
        self.assertEqual([m['call_PC'] for m in result['forwarding']], [8, 9])
        self.assertFalse(result['executed'])

    def test_other_class_shape_is_not_a_forwarder(self):
        self.add(5, 'example/Other', 'example/Parent', '()V', b'\xb1')
        self.assertEqual(len(self.batch()['requests']), 3)

    def test_duplicate_entry_text(self):
        with self.assertRaises(ValueError):
            self.root(SOURCE.BANK.stub(self.stops[1]) * 2)

    def test_wrong_frame(self):
        self.stop['original_Context'] = dict(kind=20, PC=57, UID=12)
        with self.assertRaises(ValueError):
            self.root()

    def test_wrong_executable(self):
        self.unit['object'] = 'b.obj'
        with self.assertRaises(ValueError):
            self.root()

    def test_pending_cannot_shadow_code(self):
        self.selection['selected_function_sha256']['boom_m11_body'] = '0' * 64
        with self.assertRaises(ValueError):
            self.batch()

    def test_class_digest(self):
        self.data[3] += b'\x00'
        with self.assertRaises(ValueError):
            self.batch()

    def test_missing_parent(self):
        self.stops.pop(0)
        with self.assertRaises(ValueError):
            self.batch()

    def test_sibling_calling_itself(self):
        self.add(5, 'example/Recursive', 'example/Parent', '()V', self.child, target=2)
        with self.assertRaises(ValueError):
            self.batch()

    def test_sibling_method_instead_of_field(self):
        self.add(5, 'example/Other', 'example/Parent', '()V', self.child, tag=10)
        with self.assertRaises(ValueError):
            self.batch()

    def test_static_field_mismatch(self):
        self.selection['selected_classes'][3]['fields'][0]['name'] = 'OTHER'
        with self.assertRaises(ValueError):
            self.batch()

    def test_transformed_class(self):
        self.classes[1]['origin']['transformed'] = True
        with self.assertRaises(ValueError):
            self.batch()

    def test_different_code(self):
        self.records[0]['code_sha256'] = '1' * 64
        with self.assertRaises(ValueError):
            self.batch()

    def test_duplicate_nominal_id(self):
        self.records.append(self.records[0])
        with self.assertRaises(ValueError):
            self.batch()

    def linked_fixture(self):
        batch = self.batch()
        parent = batch['requests'][0]
        self.fields = dict(root_cells=2, rows=[
            dict(storage_symbol='boom_s4_0', holder=4, field_index=0, reference=True, access=25,
                 kind=9, width=8, root_index=1, field_id=1025, original_Field64_offset=64,
                 original_Field64_symbol='boom_java_unsafe_field_page1')])
        self.handlers = dict(verified=True, original_handler_order_preserved=True, exports=['boom_handlers11'],
                             methods=[dict(UID=11, Code_SHA256=parent['code_sha256'],
                                           original_Class=dict(sha256=parent['class_sha256']),
                                           handlers=[dict(start=2, end=4, target=6, catch_type_id=8)])])
        self.exports = [f'boom_m{mid}{suffix}' for mid in (11, 12, 13) for suffix in ('', '_body')]
        self.plan = lambda: LINKED.plan(batch, self.directory, [0, 1, 2], self.fields, self.handlers, 9, self.exports)
        m = LINKED.MEMBERS
        self.names = {m.ROOTS: 32, m.COUNT: 64, m.FIELDS: 128, m.CTORS: 256, m.POOL: 640, 'boom_s4_0': 40,
                      'boom_java_unsafe_field_page1': 800, 'boom_t8': 864, 'boom_t9': 880,
                      'boom_runtime_type_map': 896, 'boom_handlers11': 912}
        self.base = 0x140000000
        self.data = bytearray(2048)
        b = self.base

        def put(at, pattern, *values):
            struct.pack_into('<' + pattern, self.data, at, *values)

        put(64, 'Q', 2)
        put(128, '6IQ2IQ', 1025, 4, 0, 9, 8, 1, b + 40, 1, 25, b + 864)
        for i in range(3):
            at, entry, cid = 320 + i * 64, 1024 + 64 * i, i + 1
            self.names.update({f'boom_layout{cid}': entry, f'boom_class{cid}': entry + 8,
                               f'boom_m{cid+10}': entry + 16, f'boom_m{cid+10}_body': entry + 24})
            put(256 + i * 16, '2Q', b + at, 0)
            put(at, '6I4Q2I', 0x564e4943, 1, cid, 0, 0, 0, b + entry, b + entry + 8, b + entry + 16, 0, cid + 10, 0)
        put(640, '3I', 0x54534655, 1, 128)
        put(664, '3Q', b + 128, b + 32, b + 64)
        put(712, '2I', 1, 48)
        put(724, 'I', 2)
        put(912, '4I3Q', 0x45584348, 1, 1, 0, b + 952, b + 896, b + 880)
        put(952, '4IQ', 2, 4, 6, 0, b + 864)

    def at(self, offset, size):
        return self.data[offset:offset + size]

    def initial_zero(self, offset, size):
        return self.at(offset, size) == bytes(size)

    def test_linked_forwarders(self):
        self.linked_fixture()
        result = LINKED.verify_linked(self, self.names, self.plan())
        self.assertEqual(result, dict(classes=0, new_roots=0, constructors=3, static_bindings=1, handlers=1))

    def test_wrong_handler_origin(self):
        self.linked_fixture()
        self.handlers['methods'][0]['UID'] = 12
        with self.assertRaises(ValueError):
            self.plan()

    def test_unprovided_body(self):
        self.linked_fixture()
        self.exports.remove('boom_m12_body')
        with self.assertRaises(ValueError):
            self.plan()

    def test_linked_field_root_alias(self):
        self.linked_fixture()
        self.names['boom_s4_0'] = 32
        struct.pack_into('<Q', self.data, 152, self.base + 32)
        with self.assertRaises(ValueError):
            LINKED.verify_linked(self, self.names, self.plan())

    def test_handler_and_constructor_mutations(self):
        self.linked_fixture()
        model = self.plan()
        for start, count in ((128, 48), (320, 192), (912, 64)):
            for offset in range(start, start + count):
                self.data[offset] ^= 1
                with self.subTest(offset=offset), self.assertRaises(ValueError):
                    LINKED.verify_linked(self, self.names, model)
                self.data[offset] ^= 1


if __name__ == '__main__':
    unittest.main()
