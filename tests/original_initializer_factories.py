"""Initializer selection must retain the exact original dynamic caller."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'initializer_factory_test_api', Path(__file__).resolve().parents[1] / 'scripts/original-initializer-factories.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class InitializerFactories(unittest.TestCase):
    def setUp(self):
        label = 'boom_batch_call_12_42_186'
        self.member = dict(class_id=12, name='open', descriptor='()V', source_sha256='a' * 64, code_sha256='b' * 64)
        self.binding = dict(kind='invokedynamic', protocol=F.PROTOCOL, caller_class=12, caller_method=17, constant=42,
                            implemented=False, descriptor='(Lp/A;)Lp/F;', resolved_method=None, label=label, opcode=186)
        self.row = dict(kind='invokedynamic', binding=self.binding, symbol=label, class_id=12, source_sha256='a' * 64)
        self.frontiers = dict(new_rows=[self.row, dict(symbol='other')], lazy_targets=['boom_m21'])
        self.selection = dict(selected_methods={'17': self.member})
        self.delta = dict(new_method_ids=[17], new_diagnostic_symbols=['other', label],
                          source_map_additions=deepcopy(self.selection))
        self.projection = dict(exports=['boom_m17'], imports=[label])
        self.plan = dict(binding_label=label, host=dict(class_id=12, origin=dict(sha256='a' * 64)),
                         factory_descriptor=self.binding['descriptor'], constant=42, implementation_member=dict(method=19))
        self.calls = [dict(method=17, name='open', descriptor='()V', code_sha256='b' * 64, pc=pc) for pc in (4, 15)]

    def requests(self):
        return F.requests(self.frontiers, self.delta, self.projection, self.selection)

    def propose(self):
        proposal = dict(records=[dict(type_id=31, contract=self.plan)])
        with patch.object(F.M, 'propose', return_value=proposal) as emit, \
                patch.object(F.M, 'verify_contract', return_value=True) as verify, \
                patch.object(F.M, 'instructions', return_value=self.calls):
            result = F.propose(None, {}, self.selection, self.frontiers, self.delta, self.projection, {}, None, prefix={})
            self.assertEqual(emit.call_args.args[3], [(12, 42)])
            verify.assert_called_once_with(None, self.plan)
        return result

    def test_pending_factory_does_not_consume_unrelated_diagnostics(self):
        result = self.propose()
        self.assertEqual(result['bindings'], [dict(symbol=self.binding['label'], caller=17, PCs=[4, 15],
                                                   implementation=19, type_id=31)])
        self.assertEqual(result['remaining_diagnostics'], ['other'])
        self.assertEqual(result['lazy_targets'], ['boom_m21'])
        self.assertFalse(result['linked'] or result['executed'] or result['full_game_ready'])

    def test_other_bootstrap_stays_pending(self):
        self.binding['protocol'] = F.PROTOCOL.replace('metafactory', 'altMetafactory')
        self.assertEqual(self.requests(), ([], [self.binding['label'], 'other']))

    def test_repeated_symbol(self):
        self.frontiers['new_rows'].append(self.row)
        with self.assertRaises(ValueError):
            self.requests()

    def test_lost_diagnostic(self):
        self.frontiers['new_rows'].pop()
        with self.assertRaises(ValueError):
            self.requests()

    def test_mismatched_original_method(self):
        for key in ('class_id', 'source_sha256', 'code_sha256', 'descriptor', 'name'):
            with self.subTest(key=key), patch.dict(self.member, {key: 'different'}), self.assertRaises(ValueError):
                self.requests()

    def test_not_a_new_caller(self):
        self.delta['new_method_ids'] = []
        with self.assertRaises(ValueError):
            self.requests()

    def test_unbound_or_already_supplied_import(self):
        with patch.dict(self.projection, imports=[]), self.assertRaises(ValueError):
            self.requests()
        self.projection['exports'].append(self.binding['label'])
        with self.assertRaises(ValueError):
            self.requests()

    def test_inconsistent_constant_or_binding(self):
        for key, bad in [('constant', True), ('constant', 0), ('constant', 65535), ('constant', 43),
                         ('caller_class', 1), ('caller_method', 19), ('implemented', True), ('resolved_method', 19),
                         ('label', 'other'), ('kind', 'interface'), ('opcode', 182)]:
            with self.subTest(key=key, bad=bad), patch.dict(self.binding, {key: bad}), self.assertRaises(ValueError):
                self.requests()

    def test_reject_cross_site_or_wrong_descriptor(self):
        for key, bad in [('binding_label', 'other'), ('factory_descriptor', '()V'), ('constant', 41),
                         ('host', dict(class_id=12, origin=dict(sha256='c' * 64)))]:
            with self.subTest(key=key), patch.dict(self.plan, {key: bad}), self.assertRaises(ValueError):
                self.propose()

    def test_unrelated_instruction(self):
        self.calls = [dict(self.calls[0], method=18)]
        with self.assertRaises(ValueError):
            self.propose()

    def test_second_occurrence_with_different_code(self):
        self.calls[1]['code_sha256'] = 'e' * 64
        with self.assertRaises(ValueError):
            self.propose()


if __name__ == '__main__':
    unittest.main()
