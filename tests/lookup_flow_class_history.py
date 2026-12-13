"""Reconstruct original calls through an ordinary class update and later relinks."""
from pathlib import Path
from copy import deepcopy
import importlib.util
import unittest
from unittest.mock import patch

import lookup_flow_history_source as fixture


path = Path(__file__).resolve().parents[1] / 'scripts' / 'lookup-flow-class-history.py'
spec = importlib.util.spec_from_file_location('class_history', path)
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)
ref = fixture.ref


class ClassHistoryTests(unittest.TestCase):
    def setUp(self):
        self.io = fixture.HistoryTests()
        self.io.setUp()
        db = self.io.data
        before = db['ns1']
        db['pe'] = dict(verified=True, actual_build=ref('image1'), namespace=ref('ns1'))
        db['anchor'] = dict(db['pe'], linked=True, actual_PE=ref('pe'), inputs_before_after_equal=True)
        db['normal'] = dict(parent=ref('anchor'), old_namespace=ref('ns1'), slots=[],
                            new_HCD_slots=0, new_normal_additions=[9], all_normal_additions=[8, 9],
                            all_slots=deepcopy(before['all_slots']), templates=[0], all_named_additions=[7])
        db['installed'] = dict(db['image1'], namespace=ref('normal'), parent=ref('image1'))
        db['again'] = dict(db['installed'], parent=ref('installed'))
        db['image2']['parent'] = ref('again')
        db['ns2'].update(all_normal_additions=[8, 9], parent=ref('again'), old_namespace=ref('normal'),
                         native_capacity_binding=dict(actual_build=ref('again'), namespace=ref('normal')))
        self.db = db

    def collect(self):
        return H.inventory(self.io, ref('relink'), self.io.refs, ref('ns0'))

    def test_records_all_images_and_no_spurious_calls(self):
        before = deepcopy(self.db)
        result = self.collect()
        self.assertEqual(self.db, before)
        self.assertEqual(result['labels'], ['call1', 'call2'])
        self.assertEqual([b['images'] for b in result['batches']],
                         [[ref('relink'), ref('image2')], [ref('image1')]])
        self.assertEqual(result['ordinary'][0]['images'], [ref('again'), ref('installed')])
        for name in ('anchor', 'normal', 'pe', 'installed', 'again'):
            self.assertIn(ref(name), result['inputs'])

    def test_unchanged_namespace_history(self):
        plain = fixture.HistoryTests()
        plain.setUp()
        result = H.inventory(plain, ref('relink'), plain.refs, ref('ns0'))
        self.assertEqual(result, dict(plain.inventory(), ordinary=[]))

    def test_wrong_image_or_unlinked_anchor(self):
        for key, edit in [('pe', dict(actual_build=ref('image0'))), ('pe', dict(verified=False)),
                          ('pe', dict(namespace=ref('normal'))), ('anchor', dict(linked=False)),
                          ('anchor', dict(inputs_before_after_equal=False)),
                          ('image1', dict(diagnostic_only=True)), ('again', dict(diagnostic_only=True))]:
            with self.subTest(key=key, edit=edit), patch.dict(self.db[key], edit), self.assertRaises(ValueError):
                self.collect()

    def test_no_hidden_class_or_changed_prefix_in_ordinary_step(self):
        for edit in (dict(new_HCD_slots=1), dict(slots=[{'type_id': 99}]), dict(all_slots=[]),
                     dict(all_normal_additions=[9]), dict(new_normal_additions=[]),
                     dict(all_named_additions=[]), dict(templates=[3])):
            with self.subTest(edit=edit), patch.dict(self.db['normal'], edit), self.assertRaises(ValueError):
                self.collect()

    def test_reject_missing_or_reordered_reviews(self):
        first, last = self.io.refs
        for self.io.refs in ([first], [last], [last, first], [first, last, first], []):
            with self.assertRaises(ValueError):
                self.collect()

    def test_reject_duplicate_call_across_boundary(self):
        site = self.db['code2']['slots'][0]['call_sites'][0]
        with patch.dict(site, label='call1'), self.assertRaises(ValueError):
            self.collect()

    def test_reject_reused_receiver_across_boundary(self):
        slot = self.db['code2']['slots'][0]
        slot['definition']['runtime_type_id'] = slot['call_sites'][0]['caller_type_id'] = 11
        self.db['ns2']['slots'][0]['type_id'] = 11
        with self.assertRaises(ValueError):
            self.collect()

    def test_reject_cycle_and_crossed_install(self):
        for edit in (dict(parent=ref('again')), dict(parent=ref('image0'))):
            with patch.dict(self.db['installed'], edit), self.assertRaises(ValueError):
                self.collect()


if __name__ == '__main__':
    unittest.main()
