"""Synthetic histories exercise the generation boundaries independently of native execution."""
from pathlib import Path
from unittest.mock import patch
import importlib.util
import unittest


path = Path(__file__).resolve().parents[1]/'scripts/lookup-flow-history-source.py'
spec = importlib.util.spec_from_file_location('test_flow_history', path)
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)


def ref(name):
    return dict(digest=dict(sha256=name))


class HistoryTests(unittest.TestCase):
    def read(self, key):
        return self.data[key['digest']['sha256']]

    def setUp(self):
        self.data = {}
        self.table = dict(source_epoch=1, namespace_token=42, canonical_type_ids={'Object': 100})
        slots = [dict(type_id=i) for i in (11, 12)]
        for i in range(3):
            name, parent = f'ns{i}', f'image{i-1}'
            self.data[f'image{i}'] = dict(verified=True, Original_Game_Main_call_preserved=True,
                                         namespace=ref(name), parent=ref(parent))
            self.data[name] = dict(parent=ref(parent), old_namespace=ref(f'ns{i-1}'),
                                   templates=list(range(i)), slots=slots[i-1:i], all_slots=slots[:i],
                                   all_named_additions=[7], all_normal_additions=[8],
                                   native_capacity_binding=dict(actual_build=ref(parent), namespace=ref(f'ns{i-1}')))
            if not i:
                continue
            site = dict(caller_type_id=i+10, label=f'call{i}')
            slot = dict(definition=dict(runtime_type_id=i+10), call_sites=[site])
            self.data[f'code{i}'] = dict(slots=[slot])
            group = dict(carrier=ref(f'code{i}'), group=dict(template_index=i-1))
            self.data[f'proof{i}'] = dict(verified=True, raw_MHSI=True, complete_BSGN=False,
                all_original_CP_and_PC_occurrences_checked=True, groups=[group], requests=[site],
                namespace=ref(name), inputs=[], new_BSPC=ref('table'))
        self.data['table'] = self.table
        self.data['relink'] = dict(self.data['image2'], parent=ref('image2'))
        self.refs = [ref('proof2'), ref('proof1')]

    def inventory(self):
        return H.inventory(self, ref('relink'), self.refs, ref('ns0'))

    def test_relink_does_not_count_as_new_batch(self):
        result = self.inventory()
        self.assertEqual(result['base_build'], ref('image0'))
        self.assertEqual(result['labels'], ['call1', 'call2'])
        self.assertEqual(result['batches'][0]['images'], [ref('relink'), ref('image2')])

    def test_missing_duplicate_or_out_of_order(self):
        newest, oldest = self.refs
        for self.refs in ([], [newest], [oldest], [newest, newest], [oldest, newest]):
            with self.assertRaises(ValueError):
                self.inventory()

    def test_diagnostic_and_cycles_are_rejected(self):
        for edit in (dict(parent=ref('relink')), dict(diagnostic_only=True),
                     dict(namespace=ref('ns1')), dict(Original_Game_Main_call_preserved=False)):
            with patch.dict(self.data['relink'], edit), self.assertRaises(ValueError):
                self.inventory()

    def test_reject_previous_identity_changes(self):
        for edit in (dict(all_slots=[]), dict(all_named_additions=[]), dict(all_normal_additions=[]),
                     dict(templates=[99, 1]), dict(old_namespace=ref('ns0'))):
            with patch.dict(self.data['ns2'], edit), self.assertRaises(ValueError):
                self.inventory()

    def test_reject_changed_owner_and_reused_label(self):
        slot = self.data['code2']['slots'][0]
        for edit in (dict(label='call1'), dict(caller_type_id=11)):
            with patch.dict(slot['call_sites'][0], edit), self.assertRaises(ValueError):
                self.inventory()

    def test_linked_records_have_distinct_addresses(self):
        history = self.inventory()
        rows = [[dict(label='call2', caller=12, RVA=300)], [dict(label='call1', caller=11, RVA=400)]]
        with patch.object(H.LINK, 'verify', side_effect=rows):
            self.assertEqual(H.verify(self, None, {}, history, self.table), rows[0]+rows[1])
        rows[1][0]['RVA'] = 300
        with patch.object(H.LINK, 'verify', side_effect=rows), self.assertRaises(ValueError):
            H.verify(self, None, {}, history, self.table)

    def test_canonical_table_must_still_match(self):
        for key in self.table:
            with self.assertRaises(ValueError):
                H.verify(self, None, {}, self.inventory(), dict(self.table, **{key: None}))


if __name__ == '__main__':
    unittest.main()
