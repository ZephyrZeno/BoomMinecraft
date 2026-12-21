"""Exercise original package-private reader selection and the actual x64 load sequence."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest

import original_int_getter_linked as fixtures


spec = importlib.util.spec_from_file_location(
    'virtual_readers', Path(__file__).resolve().parents[1] / 'scripts/original-virtual-field-readers.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class VirtualReaders(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.FieldGetter()
        evidence = self.f.virtual_reader()
        self.sources = evidence['sources']
        self.sources.raw = lambda cls: self.f.raw
        self.readers = [self.f.method]
        self.table = evidence['table']
        self.site = evidence['site']
        self.selection = dict(dispatch_rows_pruned=False,
                              selected_dispatch_sites={self.site['label']: self.site},
                              selected_dispatch_tables={'17': self.table})
        self.calls = [dict(evidence['call'], PC=1)]

    def project(self):
        return M.project(self.sources, self.selection, self.readers, self.calls, {6: self.f.layout}, self.f.maps)

    def verify(self, plans):
        f = self.f
        return M.verify(f, f.symbols, f.obj, f.labels, self.sources, self.readers, plans)

    def test_shared_table_and_error_rows_preserved(self):
        self.calls.append(dict(self.calls[0], PC=7))
        self.table['rows'].extend([dict(receiver=4, target=28, error=0), dict(receiver=5, target=None, error=14)])
        original = deepcopy(self.selection)
        plans = self.project()
        self.assertEqual(len(plans), 1)
        result, = self.verify(plans)
        self.assertEqual(result['load_RVA'], self.f.load)
        self.assertFalse(result['execution_inferred'])
        self.assertEqual(self.selection, original)

    def test_inherited_row_cannot_replace_a_declaring_receiver(self):
        self.table['rows'][0]['receiver'] = 4
        self.assertRaises(ValueError, self.project)

    def test_ambiguous_receiver_and_invalid_error(self):
        self.table['rows'].append(dict(receiver=6, target=None, error=14))
        self.assertRaises(ValueError, self.project)
        self.table['rows'][-1].update(receiver=5, target=28)
        self.assertRaises(ValueError, self.project)

    def test_duplicate_method_or_call(self):
        self.calls.append(self.calls[0].copy())
        self.assertRaises(ValueError, self.project)
        self.calls.pop()
        self.readers.append(self.readers[0].copy())
        self.assertRaises(ValueError, self.project)

    def test_nonvirtual_call_cannot_grant_package_access(self):
        self.calls[0]['kind'] = 'selected'
        self.assertRaises(ValueError, self.project)

    def test_second_call_on_shared_table_is_checked(self):
        self.calls.append(dict(self.calls[0], PC=7, caller=88))
        self.assertRaises(ValueError, self.project)

    def test_missing_visibility_or_pruned_dispatch(self):
        self.selection['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.project)
        self.selection['dispatch_rows_pruned'] = False
        self.sources.classes[5]['origin']['loader'] = 'other'
        self.assertRaises(ValueError, self.project)

    def test_reject_swapped_or_stale_plan(self):
        plans = self.project()
        self.assertRaises(ValueError, self.verify, [])
        self.assertRaises(ValueError, self.verify, [dict(plans[0], UID=29)])
        plans[0]['plan']['code'] = '0' * 64
        self.assertRaises(ValueError, self.verify, plans)

    def test_reject_changed_machine_load(self):
        plans = self.project()
        self.f.data[self.f.load] ^= 1
        self.assertRaises(ValueError, self.verify, plans)


if __name__ == '__main__':
    unittest.main()
