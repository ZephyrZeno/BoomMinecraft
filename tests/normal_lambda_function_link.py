"""Verify unbound Function dispatch coverage and retained capture layouts."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from management_library import load
import normal_lambda_function_instance_runtime as fixtures


LINK = load('normal-lambda-function-link')
R = LINK.RUNTIME


class FunctionLink(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.UnboundFunction()
        self.addCleanup(fixture.doCleanups)
        with patch.object(fixtures, 'L', R):
            fixture.setUp()
        self.plan = fixture.plan
        self.record = dict(fixture.record, type=dict(ancestors=[1, 2, 3]))
        members = self.plan['function_declarations']
        self.tables = {}
        self.methods = {}
        for table, key in enumerate(('apply', 'parent', 'inherited'), 1):
            member = members[key]
            uid = member['method']
            self.methods[uid] = dict(UID=uid, holder=member['class_id'], name=member['name'],
                                     descriptor=member['descriptor'], access=member['access'])
            self.tables[str(table)] = dict(id=table, resolved_method=uid, interface=key != 'inherited')
        self.selection = dict(selected_dispatch_tables=self.tables)

    def required(self, records=None):
        return LINK.required_tables([self.record] if records is None else records, self.selection, self.methods)

    def test_both_interfaces_and_inherited_entry(self):
        self.assertEqual(self.required(), {1: [80], 2: [80], 3: [80]})

    def test_preserve_all_tables_for_a_declaration(self):
        self.tables['9'] = dict(self.tables['1'], id=9)
        self.assertEqual(self.required(), {1: [80], 2: [80], 3: [80], 9: [80]})

    def test_each_selected_receiver_once(self):
        other = dict(self.record, type_id=83)
        self.assertEqual(self.required([other, self.record]), {i: [80, 83] for i in (1, 2, 3)})

    def test_no_duplicate_receiver(self):
        self.assertRaisesRegex(ValueError, 'distinct', self.required, [self.record, self.record])

    def test_missing_parent_table(self):
        self.tables.pop('2')
        self.assertRaisesRegex(ValueError, 'Both Guava', self.required)

    def test_wrong_invocation_kind(self):
        self.tables['1']['interface'] = False
        self.assertRaisesRegex(ValueError, 'erased interface', self.required)

    def test_wrong_erased_signature(self):
        self.methods[self.tables['2']['resolved_method']]['descriptor'] = '(LImpl;)Ljava/lang/Object;'
        self.assertRaisesRegex(ValueError, 'erased interface', self.required)

    def test_changed_table_identity(self):
        self.tables['3']['id'] = 5
        self.assertRaisesRegex(ValueError, 'identity', self.required)

    def test_private_static_and_unrelated_declarations_are_excluded(self):
        for index, (holder, access) in enumerate(((1, 2), (1, 9), (4, 1)), 100):
            self.methods[index] = dict(UID=index, holder=holder, access=access)
            self.tables[str(index)] = dict(id=index, resolved_method=index)
        self.assertEqual(set(self.required()), {1, 2, 3})

    def test_incomplete_append(self):
        changes = [dict(id=i, appended_receiver_types=[80]) for i in (1, 2)]
        self.assertRaisesRegex(ValueError, 'coverage', LINK.verify_coverage, self.required(), changes)

    def test_wrong_receiver(self):
        changes = [dict(id=i, appended_receiver_types=[80]) for i in (1, 2, 3)]
        LINK.verify_coverage(self.required(), changes)
        changes[-1]['appended_receiver_types'] = [81]
        self.assertRaisesRegex(ValueError, 'coverage', LINK.verify_coverage, self.required(), changes)

    def test_duplicate_append(self):
        changes = [dict(id=i, appended_receiver_types=[80]) for i in (1, 2, 3, 1)]
        self.assertRaisesRegex(ValueError, 'Repeated', LINK.verify_coverage, self.required(), changes)

    def test_retained_layout_uses_existing_reader(self):
        previous = dict(contract=dict(rule='normal-lambda-static-exact-primitive-v1'))
        declarations = [dict(name='value', descriptor='I')]
        with patch.object(R.RETAINED, 'checked_layout', return_value=['retained']) as reader:
            self.assertEqual(R.checked_layout(previous, declarations), ['retained'])
            reader.assert_called_once_with(previous, declarations)

    def test_corrupt_function_cannot_use_another_layout(self):
        row = deepcopy(self.record)
        row['contract']['captures'] = ['I']
        with patch.object(R.RETAINED, 'checked_layout', side_effect=AssertionError):
            self.assertRaisesRegex(ValueError, 'unbound', self.required, [row])
