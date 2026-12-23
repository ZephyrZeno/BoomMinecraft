"""Exercise automatic table selection from verified callback declarations."""
from copy import deepcopy
from types import SimpleNamespace
import unittest

from management_library import load


CALLBACK = load('original-callback-receivers')


class Receivers(unittest.TestCase):
    def setUp(self):
        self.records = []
        self.tables = {}
        self.selection = dict(selected_dispatch_tables=self.tables)
        self.facts = {}
        self.methods = {}
        self.resolver = SimpleNamespace(
            proof=dict(per_record=self.facts), cases=[], selection=self.selection,
            types={2: dict(ancestors=[1]), 3: dict(ancestors=[1, 2])}, methods=self.methods)
        self.declare(10, 1, 'hashCode', '()I', 1)
        self.declare(20, 2, 'apply', '(LX;)LY;', 0x401)
        self.declare(21, 2, 'andThen', '(LF;)LF;', 1)
        self.declare(22, 2, 'hidden', '()V', 2)
        self.declare(23, 2, 'identity', '()LF;', 9)
        self.declare(30, 3, 'apply', '(LX;)LY;', 0x401)
        self.tables['11'] = dict(id=11, resolved_method=10, interface=True)
        self.add(7, 2, [20])

    def declare(self, uid, holder, name, desc, access):
        self.methods[uid] = dict(UID=uid, holder=holder, name=name, descriptor=desc, access=access)
        self.tables[str(uid)] = dict(id=uid, resolved_method=uid, interface=holder != 1)

    def add(self, cid, iface, methods):
        plan = dict(interface=dict(class_id=iface), sam_name='apply', sam_descriptor='(LX;)LY;')
        bridge = dict(class_id=cid, name='apply', descriptor='(LX;)LY;')
        self.records.append(dict(type_id=cid, type=dict(ancestors=list(range(1, iface + 1))),
                                 methods=[{}, {}, bridge], object_constructor=dict(class_id=1), contract=plan))
        self.facts[str(cid)] = dict(interface_type_id=iface, SAM_original_UID=methods[-1],
                                    SAM_original_declarations=[self.methods[i].copy() for i in methods])

    def select(self):
        return CALLBACK.required_tables(self.records, self.selection, self.resolver)

    def test_object_and_default_methods(self):
        original = deepcopy(self.selection)
        self.assertEqual(self.select(), {10: [7], 11: [7], 20: [7], 21: [7]})
        self.assertEqual(self.selection, original)

    def test_each_receiver_only_reaches_its_ancestors(self):
        self.add(8, 3, [20, 30])
        self.assertEqual(self.select(), {10: [7, 8], 11: [7, 8], 20: [7, 8], 21: [7, 8], 30: [8]})

    def test_repeated_interface_method(self):
        self.tables['25'] = dict(id=25, resolved_method=20, interface=True)
        result = self.select()
        self.assertEqual(result[25], [7])
        self.assertIsNot(result[20], result[25])

    def test_missing_parent_table(self):
        self.add(8, 3, [20, 30])
        del self.tables['20']
        self.assertRaises(ValueError, self.select)

    def test_duplicate_receiver(self):
        self.records *= 2
        self.assertRaises(ValueError, self.select)

    def test_empty_batch(self):
        self.records.clear()
        self.assertRaises(ValueError, self.select)

    def test_wrong_table_id(self):
        self.tables['21']['id'] = 99
        self.assertRaises(ValueError, self.select)

    def test_wrong_dispatch_kind(self):
        self.tables['20']['interface'] = False
        self.assertRaises(ValueError, self.select)

    def test_replaced_declaring_type(self):
        self.methods[20]['holder'] = 3
        self.assertRaises(ValueError, self.select)

    def test_changed_hierarchy(self):
        self.resolver.types[2]['ancestors'].append(5)
        self.assertRaises(ValueError, self.select)

    def test_wrong_bridge_class(self):
        self.records[0]['methods'][2]['class_id'] = 8
        self.assertRaises(ValueError, self.select)

    def test_wrong_erased_result(self):
        self.records[0]['methods'][2]['descriptor'] = '(LX;)LX;'
        self.assertRaises(ValueError, self.select)

    def test_private_or_static_declaration(self):
        for access in (0x402, 0x409, 1):
            with self.subTest(access=access):
                self.methods[20]['access'] = access
                self.facts['7']['SAM_original_declarations'][0]['access'] = access
                self.assertRaises(ValueError, self.select)

    def test_unrelated_primary_method(self):
        self.facts['7']['SAM_original_UID'] = 30
        self.assertRaises(ValueError, self.select)

    def test_stale_resolution(self):
        self.resolver.cases.append({})
        self.assertRaises(ValueError, CALLBACK.project, None, self.records, self.selection, {}, self.resolver)


if __name__ == '__main__':
    unittest.main()
