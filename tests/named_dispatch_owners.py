"""Regression cases for a proxy whose interface table was linked later."""
import copy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import struct
import unittest

path = Path(__file__).resolve().parents[1] / 'scripts' / 'named-dispatch-owners.py'
spec = importlib.util.spec_from_file_location('test_named_dispatch_owners', path)
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)


class Owners(unittest.TestCase):
    def setUp(self):
        self.tables = {str(i): dict(id=i, resolved_method=100+i, rows=[]) for i in (1, 2, 3)}
        self.model = SimpleNamespace(inventory={101, 102})
        self.owners = {'primary': dict(role='primary', object=1, exports=['boom_batch_vtable1']),
                       'later': dict(role='later', object=2, exports=['boom_batch_vtable2'])}

    def test_empty_table_in_second_object(self):
        self.assertEqual(A.group_owners(self.tables, self.owners, [1, 2], self.model),
                         {'primary': ['1'], 'later': ['2']})

    def test_missing_owner_rejected(self):
        del self.owners['later']
        with self.assertRaises(ValueError):
            A.group_owners(self.tables, self.owners, [1, 2], self.model)

    def test_duplicate_symbol_or_object_rejected(self):
        with self.assertRaises(ValueError):
            A.group_owners(self.tables, self.owners, [1, 2, 2], self.model)
        self.owners['primary']['exports'].append('boom_batch_vtable2')
        with self.assertRaises(ValueError):
            A.group_owners(self.tables, self.owners, [1, 2], self.model)

    def test_wrong_id_rejected(self):
        self.tables['2']['id'] = 9
        with self.assertRaises(ValueError):
            A.group_owners(self.tables, self.owners, [1, 2], self.model)


class Linked(unittest.TestCase):
    def setUp(self):
        self.symbols = dict(boom_batch_vtable2=8, boom_batch_vconstraints_call=80, boom_t9=200, boom_m30=300)
        table = dict(id=2, rows=[dict(receiver=12, error=0, target=30)], array_target=None, array_error=13)
        site = dict(label='call', table=2, dispatch=dict(symbolic_owner=9, receiver_constraint=9))
        self.model = dict(tables={'2': table}, sites=dict(call=site), receiver=12)
        self.data = bytearray(96)
        self.image = SimpleNamespace(base=4096, at=lambda a, n: self.data[a:a+n],
                                     virtual_section=lambda a, n: dict(flags=0x20000000 if a == 300 else 0))
        struct.pack_into('<4I2Q2I', self.data, 8, 0x56445350, 1, 1, 0, 4096+48, 0, 13, 0)
        struct.pack_into('<2IQ', self.data, 48, 12, 0, 4096+300)
        struct.pack_into('<QQ', self.data, 80, 4096+200, 4096+200)

    def test_parent_is_distinct_from_new_table(self):
        before = copy.deepcopy(self.model)
        self.assertEqual(A.verify(self.image, self.symbols, self.model, appended=True)['rows'], 1)
        with self.assertRaises(ValueError):
            A.verify(self.image, self.symbols, self.model, appended=False)
        struct.pack_into('<I', self.data, 16, 0)
        self.assertEqual(A.verify(self.image, self.symbols, self.model, appended=False)['rows'], 0)
        self.assertEqual(before, self.model)

    def test_every_linked_byte_matters(self):
        for i in [*range(8, 64), *range(80, 96)]:
            with self.subTest(offset=i):
                self.data[i] ^= 1
                with self.assertRaises(ValueError):
                    A.verify(self.image, self.symbols, self.model, appended=True)
                self.data[i] ^= 1

    def test_data_is_not_a_method_target(self):
        self.image.virtual_section = lambda a, n: dict(flags=0)
        with self.assertRaises(ValueError):
            A.verify(self.image, self.symbols, self.model, appended=True)
