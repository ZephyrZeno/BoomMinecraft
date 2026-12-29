"""Callback allocation and lexical table checks with independent runtime slot and COFF fixtures."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import pack
import unittest


spec = spec_from_file_location('storage_test', Path(__file__).resolve().parents[1] / 'scripts/boom-aot-storage.py')
S = module_from_spec(spec)
spec.loader.exec_module(S)


class AllocationSlots(unittest.TestCase):
    def setUp(self):
        pointers = {str(i): f'pointer_{i}' for i in range(16, 152, 8)}
        pointers.update({'56': 'boom_unsafe_allocate_instance_index', '64': 'boom_layout0', '80': 'boom_class2',
                         '88': 'boom_layout2', '112': 'boom_class3', '120': 'boom_layout3'})
        ids = dict(Unsafe=0, Class=1, InstantiationException=2, IllegalAccessException=3)
        self.base = dict(type_capacity=4, source_epoch=1, namespace_token=2, pointer_fields=pointers, type_IDs=ids,
                         pool_symbol='boom_unsafe_allocate_instance_pool', index=[0, None, 80, 40], normal_runtime_rows=3)
        self.rows = [dict(type_id=i, kind=0, tag_symbol=f'boom_layout{i}', primitive_tag=None, shift=0,
                          reference_prefix=0, payload_bytes=8) for i in (0, 3, 2, 4)]

    def test_offset_matches_runtime_row_not_type_number(self):
        result = S.allocation_model(self.base, self.rows, 5)
        self.assertEqual(result['index'], [0, None, 80, 40, 120])
        self.assertEqual(result['pointer_fields'], self.base['pointer_fields'])
        self.assertEqual(result['normal_runtime_rows'], 4)
        self.assertEqual(self.base['index'], [0, None, 80, 40])

    def test_no_promoting_empty_slot(self):
        self.rows.append(dict(self.rows[-1], type_id=1, tag_symbol='boom_layout1'))
        with self.assertRaises(ValueError):
            S.allocation_model(self.base, self.rows, 5)

    def test_no_reordered_rows(self):
        self.rows[1], self.rows[2] = self.rows[2], self.rows[1]
        with self.assertRaises(ValueError):
            S.allocation_model(self.base, self.rows, 5)

    def test_no_missing_callback_layout(self):
        with self.assertRaises(ValueError):
            S.allocation_model(self.base, self.rows[:-1], 5)

    def test_wrong_layout_target(self):
        self.rows[-1]['tag_symbol'] = 'boom_layout3'
        with self.assertRaises(ValueError):
            S.allocation_model(self.base, self.rows, 5)


class Directory:
    def __init__(self, role, n):
        pool, magic, label, _ = S.LEXICAL[role]
        self.pool = pool
        self.section = dict(id=3)
        self.symbols = {0: (label, 32, 3, 0, 3)}
        header = pack('<4IQQ', int(magic[:-1], 16), 1, n, 32, 0, 0)
        self.rows = bytearray(header + pack('<II3Q', 0, 0xffffffff, 0, 0, 0) * n)
        self.refs = [(16, 1, 8, self.symbols[0]), (40, 1, 8, ('old_reference', 0, 0, 0, 2))]

    def location(self, name, extent):
        if name != self.pool or extent > len(self.rows):
            raise ValueError('Unknown directory')
        return self.section, 0

    def bytes(self, section, pos, size):
        return self.rows[pos:pos + size]

    def data(self, name, pos, size):
        part, base = self.location(name, pos + size)
        return self.bytes(part, base + pos, size)

    def relocations(self, section):
        return iter(self.refs)


class LexicalRows(unittest.TestCase):
    def setUp(self):
        self.role = 'enclosing-method-service'
        self.old = Directory(self.role, 1)
        self.current = Directory(self.role, 2)

    def verify(self):
        return S.check_lexical(self.role, self.old, self.current, 2)

    def test_absent_lexical_owner(self):
        for role in S.LEXICAL:
            result = S.check_lexical(role, Directory(role, 1), Directory(role, 2), 2)
            self.assertEqual(result, dict(rows=2, retained_relocations=1))

    def test_stale_header(self):
        self.current.rows[8] = 1
        with self.assertRaises(ValueError):
            self.verify()

    def test_detached_row_pointer(self):
        self.current.refs.pop(0)
        with self.assertRaises(ValueError):
            self.verify()

    def test_nonzero_directory_addend(self):
        self.current.rows[16] = 1
        with self.assertRaises(ValueError):
            self.verify()

    def test_existing_owner_unchanged(self):
        self.current.rows[36] = 2
        with self.assertRaises(ValueError):
            self.verify()

    def test_unexpected_owner_pointer(self):
        self.current.refs.append((72, 1, 8, ('unexpected', 0, 0, 0, 2)))
        with self.assertRaises(ValueError):
            self.verify()

    def test_changed_original_target(self):
        self.current.refs[-1] = (40, 1, 8, ('substituted', 0, 0, 0, 2))
        with self.assertRaises(ValueError):
            self.verify()
