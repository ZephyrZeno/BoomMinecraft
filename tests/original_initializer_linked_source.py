"""Exercise the linkage between initialized classes, static storage and constructors."""
import importlib.util
from pathlib import Path
import struct
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts/original-initializer-linked-source.py'
spec = importlib.util.spec_from_file_location('original_init_linked', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Image:
    base = 0x140000000

    def __init__(self):
        self.data = bytearray(2048)

    def at(self, start, size):
        return self.data[start:start + size]

    def initial_zero(self, start, size):
        return self.at(start, size) == bytes(size)

    def put(self, start, pattern, *values):
        struct.pack_into('<' + pattern, self.data, start, *values)


class LinkedInitializer(unittest.TestCase):
    def setUp(self):
        self.states = [dict(class_id=1, initializer=dict(method=2), fields=[
            dict(index=0, reference=True, declared_storage_bytes=8, access=26),
            dict(index=2, reference=False, declared_storage_bytes=4, access=24)])]
        self.storage = dict(added_class_ids=[1], ordinary_roots_before=2, ordinary_roots_after=4,
                            root_symbols=['boom_s1_0', 'boom_batch_class_failure_root1'])
        self.ctors = dict(records=[dict(method=3, owner=1, available=True, noninstantiable=False,
                                       parameters=[dict(kind=8, type_id=7), dict(kind=4, type_id=8)])])
        self.fields = dict(root_cells=4, rows=[
            dict(storage_symbol='boom_s1_0', field_id=1024, holder=1, field_index=0, access=26, kind=9,
                 width=8, reference=True, root_index=2, original_Field64_symbol='boom_java_unsafe_field_page1',
                 original_Field64_offset=0),
            dict(storage_symbol='boom_s1_2', field_id=1026, holder=1, field_index=2, access=24, kind=5,
                 width=4, reference=False, root_index=0xffffffff, original_Field64_symbol='boom_java_unsafe_field_page1',
                 original_Field64_offset=128)])
        self.exports = ['boom_batch_initialize_1', 'boom_m2_body', 'boom_m3']
        self.names = {M.CLASS_MAP: 32, M.ROOTS: 96, M.COUNT: 136, M.POOL: 256, M.FIELDS: 384, M.CTORS: 512,
                      'boom_s1_0': 112, 'boom_s1_2': 144, 'boom_batch_class_failure_root1': 120,
                      'boom_class1': 160, 'boom_batch_initialize_1': 800, 'boom_m3': 816,
                      'boom_layout1': 832, 'boom_t7': 864, 'boom_java_unsafe_field_page1': 1024}
        self.image = Image()
        b, put = self.image.base, self.image.put
        put(48, '2Q', b + 160, 0)
        put(136, 'Q', 4)
        put(160, '4IQ2I4Q', 0x434c4153, 2, 0, 0, b + 800, 1, 0, 0, 0, 0, b + 120)
        put(256, '3I', 0x54534655, 1, 128)
        put(280, '3Q', b + 384, b + 96, b + 136)
        put(328, '4I', 2, 48, 10, 4)
        put(384, '6IQ2IQ', 1024, 1, 0, 9, 8, 1, b + 112, 2, 26, b + 1024)
        put(432, '6IQ2IQ', 1026, 1, 2, 5, 4, 0, b + 144, 0xffffffff, 24, b + 1152)
        put(512, '2Q', b + 544, 0)
        put(544, '6I4Q2I', 0x564e4943, 1, 1, 2, 0, 0, b + 832, b + 160, b + 816, b + 608, 3, 0)
        put(608, '2IQ2IQ', 8, 7, b + 864, 4, 8, 0)

    def plan(self):
        return M.plan(self.states, self.storage, self.ctors, [0], self.fields, self.exports)

    def check_image(self):
        return M.verify_linked(self.image, self.names, self.plan())

    def test_linked(self):
        self.assertEqual(self.check_image(), dict(classes=1, new_roots=2, static_bindings=2, constructors=1))

    def retained(self):
        state = dict(class_id=1, diagnostic=None, fields=[], dependencies=[2], initializer=None)
        self.names.update(boom_selected_provider_root_spans=672, retained_roots=96)
        self.image.put(672, '2Q', self.image.base + 96, 4)
        return lambda: M.verify_retained_descriptor(self.image, self.names, state,
                                                    span='retained_roots', span_count=2)

    def test_retained_descriptor_uses_registered_failure_cell(self):
        self.assertEqual(self.retained()(), dict(class_id=1, descriptor='boom_class1',
            initializer='boom_batch_initialize_1', root='boom_batch_class_failure_root1', span_index=0,
            span='retained_roots', count=4, offset_cells=3))

    def test_reject_duplicate_and_short_provider_spans(self):
        check = self.retained()
        self.image.put(688, '2Q', self.image.base + 120, 1)
        self.assertRaises(ValueError, check)
        self.image.put(688, '2Q', 0, 0)
        self.image.put(680, 'Q', 3)
        self.assertRaises(ValueError, check)

    def test_reject_changed_map_descriptor_pointer_or_failure_root(self):
        check = self.retained()
        for offset in (48, 56, 120, 160, 176, 184, 216):
            with self.subTest(offset=offset):
                self.image.data[offset] ^= 1
                self.assertRaises(ValueError, check)
                self.image.data[offset] ^= 1
        del self.names['boom_batch_initialize_1']
        self.assertRaises(ValueError, check)

    def dependency_only(self):
        reference = path.with_name('verify-batch-class-state.py')
        loader = importlib.util.spec_from_file_location('reference_class_init', reference)
        state_source = importlib.util.module_from_spec(loader)
        loader.loader.exec_module(state_source)
        self.states[0].update(initializer=None, dependencies=[5, 6])
        for field in self.states[0]['fields']:
            field.update(constant=None)
        self.exports.remove('boom_m2_body')
        self.names.update(boom_class5=768, boom_class6=832)
        return {'boom_batch_initialize_1': state_source.initialization_body(self.states[0])}

    def plan_with_procedures(self, procedures):
        return M.plan(self.states, self.storage, self.ctors, [0], self.fields, self.exports,
                      initializer_procedures=procedures)

    def test_class_without_own_initializer(self):
        model = self.plan_with_procedures(self.dependency_only())
        self.assertEqual(M.verify_linked(self.image, self.names, model)['classes'], 1)

    def test_delegation_needs_actual_procedure(self):
        self.dependency_only()
        with self.assertRaises(ValueError):
            self.plan()
        with self.assertRaises(ValueError):
            self.plan_with_procedures({})

    def test_ordered_dependencies(self):
        procedures = self.dependency_only()
        self.states[0]['dependencies'].reverse()
        with self.assertRaises(ValueError):
            self.plan_with_procedures(procedures)

    def test_diagnostic_is_not_a_class_initializer(self):
        procedures = self.dependency_only()
        self.states[0]['diagnostic'] = 'unavailable'
        with self.assertRaises(ValueError):
            self.plan_with_procedures(procedures)

    def test_delegation_needs_all_class_symbols(self):
        model = self.plan_with_procedures(self.dependency_only())
        del self.names['boom_class5']
        with self.assertRaises(ValueError):
            M.verify_linked(self.image, self.names, model)

    def test_missing_body(self):
        self.exports.remove('boom_m2_body')
        with self.assertRaises(ValueError):
            self.plan()

    def test_wrong_constructor_owner(self):
        self.ctors['records'][0]['owner'] = 2
        with self.assertRaises(ValueError):
            self.plan()

    def test_missing_static_scalar(self):
        self.fields['rows'].pop()
        with self.assertRaises(ValueError):
            self.plan()

    def test_different_field_page(self):
        self.fields['rows'][1]['original_Field64_offset'] = 64
        with self.assertRaises(ValueError):
            self.plan()

    def test_root_order(self):
        self.storage['root_symbols'].reverse()
        with self.assertRaises(ValueError):
            self.plan()

    def test_root_alias(self):
        self.names['boom_batch_class_failure_root1'] = 112
        with self.assertRaises(ValueError):
            self.check_image()

    def test_scalar_must_not_be_a_root(self):
        self.fields['rows'][1]['root_index'] = 3
        with self.assertRaises(ValueError):
            self.plan()

    def test_invalid_pending_or_unaligned_site(self):
        for ptr, pending in [(0, 0), (545, 0), (544, 1)]:
            self.image.put(512, '2Q', self.image.base + ptr, pending)
            with self.subTest(ptr=ptr, pending=pending), self.assertRaises(ValueError):
                self.check_image()

    def test_linked_byte_mutations(self):
        regions = [(48, 16), (112, 16), (136, 16), (160, 64), (256, 12), (280, 24),
                   (328, 8), (340, 4), (384, 96), (520, 8), (544, 96)]
        for start, size in regions:
            for offset in range(start, start + size):
                self.image.data[offset] ^= 1
                with self.subTest(offset=offset), self.assertRaises(ValueError):
                    self.check_image()
                self.image.data[offset] ^= 1


if __name__ == '__main__':
    unittest.main()
