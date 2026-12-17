"""Verify class storage and constructor boundaries across independently compiled batches."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


def load(name):
    spec = spec_from_file_location(name, Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = load('original-initializer-batches')
STATE = load('verify-batch-class-state')


class InitializerBatches(unittest.TestCase):
    def setUp(self):
        self.batches = []
        self.ctors = dict(records=[])
        self.fields = dict(rows=[], root_cells=7)
        for i, cid in enumerate((21, 32)):
            start, uid = 3 + 2 * i, 80 + 2 * i
            field = dict(index=0, reference=True, access=26, declared_storage_bytes=8, constant=None)
            state = dict(class_id=cid, fields=[field], dependencies=[3], initializer=dict(method=uid))
            symbol = f'boom_s{cid}_0'
            storage = dict(ordinary_roots_before=start, ordinary_roots_after=start + 2, added_class_ids=[cid],
                           root_symbols=[symbol, f'boom_batch_class_failure_root{cid}'])
            code = {f'boom_batch_initialize_{cid}': STATE.initialization_body(state),
                    f'boom_m{uid}_body': 'body', f'boom_m{uid + 1}': 'constructor'}
            self.batches.append(dict(states=[state], storage=storage, procedures=code, ready_indices=[i]))
            self.ctors['records'].append(dict(owner=cid, method=uid + 1, available=True, parameters=[]))
            self.fields['rows'].append(dict(holder=cid, field_id=i, field_index=0, storage_symbol=symbol,
                                           access=26, reference=True, width=8, root_index=start,
                                           original_Field64_symbol='boom_java_unsafe_field_page0',
                                           original_Field64_offset=i * 64))
        self.first, self.second = self.batches

    def plan(self):
        return M.plan(self.batches, self.ctors, self.fields)

    def test_one_or_many_batches_preserve_inputs(self):
        before = deepcopy(self.batches)
        plan = self.plan()
        self.assertEqual((3, 7), (plan['start'], plan['end']))
        self.assertEqual([0, 1], [site['index'] for site in plan['constructors']])
        self.assertEqual(before, self.batches)
        self.batches = [self.second]
        self.assertEqual(5, self.plan()['start'])

    def test_constructor_for_prior_class_has_no_new_class_storage(self):
        self.ctors['records'].append(dict(owner=12, method=111, available=True, parameters=[]))
        self.second['procedures']['boom_m111'] = 'constructor'
        self.second['ready_indices'].append(2)
        self.assertEqual(2, len(self.plan()['constructors']))
        del self.second['procedures']['boom_m111']
        with self.assertRaises(ValueError):
            self.plan()

    def test_intermediate_gap_or_overlap(self):
        for value in (4, 6):
            self.second['storage']['ordinary_roots_before'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.plan()

    def test_wrong_boundary_despite_correct_total(self):
        a, b = self.first['storage'], self.second['storage']
        a['root_symbols'].append(b['root_symbols'].pop(0))
        a['ordinary_roots_after'] += 1
        b['ordinary_roots_before'] += 1
        with self.assertRaises(ValueError):
            self.plan()

    def test_repeated_slot(self):
        self.second['ready_indices'].append(1)
        with self.assertRaises(ValueError):
            self.plan()

    def test_repeated_procedure(self):
        self.first['procedures']['boom_m83'] = 'duplicate'
        with self.assertRaises(ValueError):
            self.plan()

    def test_method_from_wrong_batch(self):
        self.first['procedures']['boom_m82_body'] = self.second['procedures'].pop('boom_m82_body')
        with self.assertRaises(ValueError):
            self.plan()

    def test_wrong_initializer_dependency(self):
        self.first['states'][0]['dependencies'] = [5]
        with self.assertRaises(ValueError):
            self.plan()

    def test_retained_reference_alias(self):
        self.fields['rows'].append(dict(holder=9, storage_symbol='boom_s9_9', reference=True, root_index=6))
        with self.assertRaises(ValueError):
            self.plan()

    def test_empty_or_incomplete_tail(self):
        for batches in ([], [self.first]):
            with self.subTest(count=len(batches)), self.assertRaises(ValueError):
                M.plan(batches, self.ctors, self.fields)


if __name__ == '__main__':
    unittest.main()
