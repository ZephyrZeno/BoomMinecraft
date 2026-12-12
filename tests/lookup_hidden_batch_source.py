"""Identity allocation for paired diagnostic requests. All data is synthetic."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT/path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


M = load('lookup_paired', 'scripts/lookup-hidden-batch-source.py')
FIX = load('lookup_paired_fixture', 'tests/generated_hidden_batch_source.py')


class PairedIdentities(unittest.TestCase):
    def setUp(self):
        old, local = FIX.fixtures()
        old.update(definition_type_base=97, definition_capacity=1)
        old['all_normal_additions'][0].update(type_id=97, methods=[], layout=dict(fields=[]))
        old['all_named_additions'][0].update(type_id=98, methods=[], fields=[])
        old['all_slots'][0].update(class_id=99, template_index=0, source_sha256='a'*64, methods=[dict(id=199)])
        self.binding = dict(actual_build=local[0]['parent'], namespace=local[0]['old_namespace'],
                            slot_limit=4, template_limit=3)
        for i, row in enumerate(local):
            row.update(definition_type_base=97, native_capacity_binding=copy.deepcopy(self.binding),
                       definition_profile=M.FAMILIES[i][0].PROFILE)
        self.old = old
        self.local = [copy.deepcopy(row) for row in local]

    def combine(self):
        return M._combine(self.old, self.local, self.binding)

    def test_original_retention_and_disjoint_projection(self):
        before = copy.deepcopy((self.old, self.local))
        result, groups, inverse = self.combine()
        self.assertEqual((self.old, self.local), before)
        self.assertTrue(inverse)
        self.assertEqual(groups[0]['slots'], self.local[0]['slots'])
        self.assertEqual([s['type_id'] for s in result['slots']], [100, 101, 102])
        self.assertEqual([s['template_index'] for s in result['slots']], [1, 1, 2])
        self.assertEqual([s['static_field']['id'] for s in result['slots']], [300, 301, 302])
        self.assertEqual([m['id'] for s in result['slots'] for m in s['methods']], list(range(200, 206)))
        self.assertEqual([g['total_definition_root_cells'] for g in groups], [6, 8])
        self.assertEqual([r['count'] for r in result['new_failure_root_spans']], [4, 2])
        self.assertEqual(result['all_named_additions'], self.old['all_named_additions'])
        self.assertEqual(result['all_normal_additions'], self.old['all_normal_additions'])
        self.assertEqual(result['all_slots'], groups[-1]['all_slots'])
        self.assertFalse(result['compiled'] or result['linked'] or result['executed'])

    def test_wrong_order(self):
        self.local.reverse()
        with self.assertRaises(ValueError):
            self.combine()

    def test_mismatched_parent(self):
        self.local[1]['parent']['path'] = 'another build'
        with self.assertRaises(ValueError):
            self.combine()

    def test_capacity_receipt_changed(self):
        self.local[0]['native_capacity_binding']['slot_limit'] += 1
        with self.assertRaises(ValueError):
            self.combine()

    def test_combined_bounds(self):
        for k in ('template_limit', 'slot_limit'):
            with self.subTest(k=k):
                tighter = dict(self.binding)
                tighter[k] -= 1
                for row in self.local:
                    row['native_capacity_binding'] = tighter
                with self.assertRaises(ValueError):
                    M._combine(self.old, self.local, tighter)

    def test_retained_name_modified(self):
        self.local[0]['all_named_additions'][0]['type_id'] += 1
        with self.assertRaises(ValueError):
            self.combine()

    def test_duplicate_source(self):
        self.local[1]['class_file'] = self.local[0]['class_file']
        with self.assertRaises(ValueError):
            self.combine()

    def test_invalid_method_owner(self):
        self.local[1]['slots'][0]['methods'][0]['class_id'] = 0
        with self.assertRaises(ValueError):
            self.combine()


if __name__ == '__main__':
    unittest.main()
