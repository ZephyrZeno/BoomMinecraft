"""Regression coverage for retained and newly linked original static storage."""
import importlib.util
from pathlib import Path
import unittest

import original_static_field_admission as fixture


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'original-static-field-chain.py'
spec = importlib.util.spec_from_file_location('static_field_chain', SCRIPT)
chain = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chain)


class LinkedChain(unittest.TestCase):
    def setUp(self):
        source = fixture.Admission()
        source.setUp()
        self.image, self.symbols, proof = source.linked()
        self.symbols.update(boom_batch_class_failure_root1=560, boom_batch_class_failure_root2=576)
        self.previous = {chain.COUNT: 7, 'boom_selected_provider_root_cell_count': 10}
        self.counters = {**self.previous, chain.COUNT: 9}
        self.batches = []
        for (_, storage), part in zip(source.batches, (slice(0, 1), slice(1, None))):
            fields = dict(additions=proof['additions'][part], records=proof['records'][part],
                          root_cells=storage['ordinary_roots_after'])
            self.batches.append((storage, fields))

    def verify(self):
        return chain.verify_linked(self.image, self.symbols, self.batches,
                                   previous_counters=self.previous, counters=self.counters)

    def test_earlier_and_current_rows_share_the_final_directory(self):
        self.assertEqual(self.verify(), dict(verified=True, bindings=3, root_cells=9, total_bindings=4))
        self.assertEqual(self.batches[0][1]['root_cells'], 7)
        self.assertEqual(len(self.batches[0][1]['additions']), 1)

    def test_no_gap_or_duplicate_class(self):
        self.batches[1][0]['ordinary_roots_before'] += 1
        self.assertRaises(ValueError, self.verify)
        self.batches[1][0]['ordinary_roots_before'] -= 1
        self.batches[1][0]['added_class_ids'].append(1)
        self.assertRaises(ValueError, self.verify)

    def test_old_reference_cannot_move(self):
        self.symbols['boom_s1_1'] = 568
        self.assertRaises(ValueError, self.verify)

    def test_scalar_pointer_checked_again(self):
        self.image.data[256 + 48 * 2 + 24] ^= 1
        self.assertRaises(ValueError, self.verify)

    def test_failure_cell_address_and_initial_value(self):
        self.symbols['boom_batch_class_failure_root1'] = 576
        self.assertRaises(ValueError, self.verify)
        self.symbols['boom_batch_class_failure_root1'] = 560
        self.image.data[576] = 1
        self.assertRaises(ValueError, self.verify)

    def test_field_records_cannot_move_between_batches(self):
        self.batches[0][1]['records'].append(self.batches[1][1]['records'].pop(0))
        self.assertRaises(ValueError, self.verify)

    def test_field_record_must_match_its_row_even_if_image_matches_record(self):
        self.batches[0][1]['records'][0]['values'][0] = 2
        self.image.data[1024 + 64] = 2
        self.assertRaises(ValueError, self.verify)

    def test_only_current_batch_can_grow_parent_root_count(self):
        self.previous[chain.COUNT] = 5
        self.assertRaises(ValueError, self.verify)
        self.previous[chain.COUNT] = 7
        self.counters['boom_selected_provider_root_cell_count'] += 1
        self.assertRaises(ValueError, self.verify)
