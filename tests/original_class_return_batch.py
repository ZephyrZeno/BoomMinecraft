"""Exercise class-return discovery with independent constant pools and shared receivers."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location('returns', Path(__file__).resolve().parents[1] /
                                              'scripts/original-class-return-batch.py')
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)


class Owner:
    def __init__(self, index, literal, body=b'\x12\x01\xb0'):
        self.name, self.access, self.body = f'app/C{index}', 1, body
        self.cp = [None, (7, literal)]
        self.methods = [dict(name='type', descriptor=B.DESCRIPTOR, access=1)]
        self.cls = dict(id=index, access=self.access, name=self.name, method_ids=[10 * index],
                        origin=dict(sha256=str(index) * 64, loader='vanilla-application'))

    def class_name(self, i):
        return self.cp[i][1]

    def symbol(self, i):
        tag, units = self.cp[i]
        if tag != 8:
            raise ValueError('Expected CONSTANT_String')
        return dict(StringUtf16=units)

    def code(self, method):
        return dict(bytes=self.body)


class EnumOwner(Owner):
    def __init__(self, index):
        super().__init__(index, '', bytes.fromhex('2a b20001 a60008 1202 a70005 1203 b0'))
        self.access = self.cls['access'] = 0x4011
        self.cls['origin']['source_id'] = 'fixture.jar'
        self.methods[0]['descriptor'] = B.STRING_DESCRIPTOR
        self.cp = [None, (9, None), (8, [65 + index]), (8, [97 + index])]
        self.field = dict(name='FIRST', owner=self.name, descriptor=f'L{self.name};')
        self.fields = [dict(access=0x4019, name='FIRST', descriptor=self.field['descriptor'])]

    def member(self, index):
        if index != 1:
            raise ValueError('Unexpected field')
        return self.field


class EnumChoiceTests(unittest.TestCase):
    def setUp(self):
        self.owner = EnumOwner(2)

    def choice(self, body=None):
        return B.enum_string_choice(self.owner, dict(bytes=self.owner.body if body is None else body))

    def test_unequal_branch(self):
        result = self.choice()
        self.assertEqual((result['slot'], result['equal_PC']), (0, 7))
        self.assertEqual([(r['PC'], r['utf16']) for r in result['loads']], [(7, [67]), (12, [99])])

    def test_equal_branch_and_wide_constants(self):
        data = bytes.fromhex('2a b20001 a50009 130002 a70006 130003 b0')
        result = self.choice(data)
        self.assertEqual(result['equal_PC'], 13)
        self.assertEqual([r['constant'] for r in result['loads']], [2, 3])

    def test_mixed_width(self):
        data = bytes.fromhex('2a b20001 a60008 1202 a70006 130003 b0')
        self.assertEqual([r['opcode'] for r in self.choice(data)['loads']], [18, 19])

    def test_wrong_branch_or_return(self):
        for at, value in [(4, 159), (6, 7), (6, 9), (9, 168), (11, 4), (14, 172)]:
            data = bytearray(self.owner.body)
            data[at] = value
            with self.subTest(at=at, value=value):
                self.assertIsNone(self.choice(bytes(data)))

    def test_foreign_constant_and_non_enum_field(self):
        self.owner.field['owner'] = 'other/Enum'
        self.assertIsNone(self.choice())
        self.owner.field['owner'] = self.owner.name
        self.owner.fields[0]['access'] = 0x19
        self.assertIsNone(self.choice())

    def test_non_string_constant_or_handler(self):
        self.assertIsNone(B.enum_string_choice(self.owner, dict(bytes=self.owner.body, handlers=[{}])))
        self.owner.cp[3] = (7, 'java/lang/String')
        self.assertIsNone(self.choice())


class ReturnBatch(unittest.TestCase):
    def setUp(self):
        self.owners = {1: Owner(1, 'java/lang/Integer'), 2: Owner(2, 'app/Wide'),
                       3: Owner(3, 'java/lang/Integer', b'\x13\x00\x01\xb0')}
        self.classes = {k: v.cls for k, v in self.owners.items()}
        table = dict(id=6, diagnostic=None, rows=[
            dict(receiver=r, target=t, error=0) for r, t in [(1, 10), (2, 20), (3, 30), (4, 20)]])
        self.selection = dict(selected_methods={}, dispatch_rows_pruned=False, selected_dispatch_tables={'6': table},
            selected_classes=[dict(class_id=k, name=c['name'], source_sha256=c['origin']['sha256'])
                              for k, c in self.classes.items()])
        self.observed = B.CALLS._method(self, self.classes[2], 0, {})[0]

    def raw(self, cls):
        return self.owners[cls['id']]

    def lookup(self, loader, name):
        return next((c for c in self.classes.values() if (c['name'], c['origin']['loader']) == (name, loader)), None)

    def discover(self, **kwargs):
        return B.discover(self, self.selection, self.observed, **kwargs)

    def test_same_bytes_can_mean_different_classes(self):
        before = deepcopy(self.selection)
        batch = self.discover()
        self.assertEqual([(r['UID'], r['opcode'], r['name']) for r in batch['class_returns']],
                         [(20, 18, 'app/Wide'), (10, 18, 'java/lang/Integer'), (30, 19, 'java/lang/Integer')])
        self.assertEqual(self.selection, before)
        self.assertFalse(batch['execution_inferred'])
        self.assertFalse(batch['linked'])
        self.assertFalse(batch['dispatch_rows_pruned'])

    def test_shared_receivers_do_not_duplicate_compiler_requests(self):
        other = deepcopy(self.selection['selected_dispatch_tables']['6'])
        other['id'] = 7
        self.selection['selected_dispatch_tables']['7'] = other
        result = self.discover()
        self.assertEqual(result['retained_tables'], [6, 7])
        self.assertEqual([m['UID'] for m in result['original_method_roots']], [20, 10, 30])

    def test_observed_table_limits_peer_discovery(self):
        first = self.selection['selected_dispatch_tables']['6']
        other = deepcopy(first)
        other['id'] = 7
        self.selection['selected_dispatch_tables']['7'] = other
        first['rows'].pop(2)
        result = self.discover(table_id=6)
        self.assertEqual(result['retained_tables'], [6])
        self.assertEqual([m['UID'] for m in result['original_method_roots']], [20, 10])
        for key in (5, True, '6'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.discover(table_id=key)

    def test_string_return_uses_each_original_constant_pool(self):
        for item, units in zip(self.owners.values(), ([], [0, 65], [0xd83d, 0xde00])):
            item.methods[0]['descriptor'] = B.STRING_DESCRIPTOR
            item.cp[1] = (8, units)
        self.observed = B.CALLS._method(self, self.classes[2], 0, {})[0]
        result = self.discover()
        self.assertNotIn('class_returns', result)
        self.assertEqual([(r['UID'], r['opcode'], r['utf16']) for r in result['string_returns']],
                         [(20, 18, [0, 65]), (10, 18, []), (30, 19, [0xd83d, 0xde00])])
        self.owners[1].cp[1] = (7, 'app/C1')
        self.assertEqual(self.discover()['untouched_targets'], [10])
        self.owners[2].cp[1] = (17, None)
        with self.assertRaises(ValueError):
            self.discover()

    def test_budget_keeps_observed_method_first(self):
        self.assertEqual(self.discover(max_methods=1)['untouched_targets'], [10, 30])
        for budget in (True, 0, -1):
            with self.assertRaises(ValueError):
                self.discover(max_methods=budget)

    def test_selected_and_unavailable_targets_remain_unchanged(self):
        self.selection['selected_methods']['10'] = {}
        self.selection['selected_classes'].pop()
        result = self.discover()
        self.assertEqual(result['already_selected_targets'], [10])
        self.assertEqual(result['untouched_targets'], [30])

    def test_non_literals_and_string_constants_are_not_class_returns(self):
        owner = self.owners[1]
        for data in (b'', b'\x12', b'\x12\x00\xb0', b'\x12\x02\xb0', b'\x12\x01\xac',
                     b'\x12\x01\x00\xb0', b'\x01\xb0'):
            with self.subTest(body=data):
                owner.body = data
                self.assertEqual(self.discover()['untouched_targets'], [10])
        owner.body = b'\x12\x01\xb0'
        owner.cp[1] = (8, 'not a class')
        self.assertEqual(self.discover()['untouched_targets'], [10])
        self.assertIsNone(B.literal(self.owners[2], dict(bytes=owner.body, handlers=[{}])))

    def test_only_same_instance_signature_is_admitted(self):
        for field, value in [('access', 9), ('access', 33), ('name', 'other'), ('descriptor', '(I)Ljava/lang/Class;')]:
            method = self.owners[1].methods[0]
            old, method[field] = method[field], value
            with self.subTest(field=field, value=value):
                self.assertEqual(self.discover()['untouched_targets'], [10])
            method[field] = old

    def test_rejects_bad_origin_or_changed_observation(self):
        for target, key, value in [(self.observed, 'Code_SHA256', 'other'),
                                   (self.selection['selected_classes'][0], 'source_sha256', 'other'),
                                   (self.observed, 'already_selected_Code', True),
                                   (self.selection, 'dispatch_rows_pruned', True)]:
            old, target[key] = target[key], value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.discover()
            target[key] = old

    def test_unrelated_or_erroneous_receivers_do_not_trigger_discovery(self):
        rows = self.selection['selected_dispatch_tables']['6']['rows']
        rows[1]['error'] = 1
        with self.assertRaises(ValueError):
            self.discover()
        rows[:] = [rows[0]]
        with self.assertRaises(ValueError):
            self.discover()


if __name__ == '__main__':
    unittest.main()
