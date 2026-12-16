"""Tests for emitted and previously linked call sites sharing a receiver inventory."""
from copy import deepcopy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import original_call_path_linked as fixtures


spec = importlib.util.spec_from_file_location(
    'expanded_paths', Path(__file__).resolve().parents[1] / 'scripts/original-expanded-call-path.py')
X = importlib.util.module_from_spec(spec)
spec.loader.exec_module(X)


class ExpandedPath(unittest.TestCase):
    def setUp(self):
        f = self.fixture = fixtures.CallPath()
        f.setUp()
        self.retained = f.expanded()
        f.selection['selected_dispatch_sites'][f.iface]['dispatch']['resolved_owner'] = 4
        self.rows = [dict(receiver=12, target=57, error=0)]
        self.inputs = [dict(path='controller.class', digest='a')]
        self.proof = dict(verified=True, complete_cached_data_replay=True,
                          linked_receiver_check_required=True, receiver_pruning=False,
                          writable_data=False, Code_emitted=False,
                          sites=[f.label, f.iface], tables=['25'], new_tables=1,
                          retained_tables=[self.retained], retained_sites=[f.label],
                          new_interface_rows={'25': deepcopy(self.rows)}, generated_receiver_count=3)

    def project(self):
        f = self.fixture
        sources = SimpleNamespace(lookup=lambda *_: dict(id=8))
        with patch.object(X.EXPANDED, 'receivers', return_value=[12]), \
                patch.object(X.EXPANDED, 'extension', return_value=self.retained['extension_rows']), \
                patch.object(X.EXPANDED, 'interface_extension', return_value=(self.rows, self.inputs)):
            return X.project(sources, f.selection, f.incoming, f.outgoing, self.proof, {}, {})

    def test_mixed_path_and_repeated_positions(self):
        before = deepcopy(self.fixture.selection)
        plan = self.project()
        self.assertEqual([0, 6, 15], [r['PC'] for r in plan['calls']])
        self.assertEqual([False, True, True], [r['incoming'] for r in plan['calls']])
        self.assertEqual(plan['generated_rows']['25'], self.rows)
        self.assertEqual(len(plan['tables']['24']['rows']), 4)
        self.assertTrue({'boom_m47', 'boom_m57'} <= set(plan['symbols']))
        self.assertEqual(before, self.fixture.selection)
        self.assertFalse(plan['linked'] or plan['execution_inferred'])

    def test_older_adapter_can_have_an_extra_receiver(self):
        # Table 25 was linked in a previous batch, so its rows are absent from the new fragments.
        self.proof.update(sites=[self.fixture.label], tables=[], new_tables=0,
                          new_interface_rows={}, generated_receiver_count=2)
        plan = self.project()
        self.assertEqual(plan['tables']['25']['rows'][-1]['target'], 57)
        self.assertIn('boom_m57', plan['symbols'])

    def test_wrong_proxy_target(self):
        self.rows[0]['target'] += 1
        self.assertRaises(ValueError, self.project)

    def test_missing_emitted_interface_call(self):
        self.fixture.outgoing.pop(0)
        self.assertRaises(ValueError, self.project)

    def test_duplicate_site(self):
        self.proof['sites'].append(self.fixture.label)
        self.assertRaises(ValueError, self.project)

    def test_table_claimed_twice(self):
        self.proof.update(tables=['24', '25'], new_tables=2)
        self.assertRaises(ValueError, self.project)

    def test_wrong_retained_adapter(self):
        self.proof['retained_sites'] = [self.fixture.iface]
        self.assertRaises(ValueError, self.project)

    def test_changed_retained_assembly(self):
        self.retained['complete_runtime_table_Source_SHA256'] = '0' * 64
        self.assertRaises(ValueError, self.project)

    def test_receiver_must_follow_original_rows(self):
        self.rows[0]['receiver'] = 9
        self.proof['new_interface_rows']['25'] = deepcopy(self.rows)
        self.assertRaises(ValueError, self.project)

    def test_mismatched_generated_count(self):
        self.proof['generated_receiver_count'] -= 1
        self.assertRaises(ValueError, self.project)

    def test_receiver_input_cannot_change(self):
        self.inputs.append(dict(path='controller.class', digest='b'))
        self.assertRaises(ValueError, self.project)

    def test_reject_partial_or_mutable_dispatch(self):
        for key in ('verified', 'complete_cached_data_replay', 'linked_receiver_check_required',
                    'receiver_pruning', 'writable_data', 'Code_emitted'):
            with self.subTest(key=key), patch.dict(self.proof, {key: not self.proof[key]}):
                self.assertRaises(ValueError, self.project)
