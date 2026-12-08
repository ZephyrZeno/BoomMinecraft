"""Opaque native/ABI frontier preservation and no false closure."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('frontier_contract_tests',ROOT/'scripts/original-provider-frontier-contracts-source.py')
A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A)


class ContractFrontierTests(unittest.TestCase):
    def test_signature_polymorphic_frontier_is_preserved_without_method_invention(self):
        row=dict(kind='signature_polymorphic_native',symbol='boom_batch_call_1_2_182',binding=dict(descriptor='(I)J'))
        frontier=[dict(rows=[row],lazy_targets=[])];before=copy.deepcopy(frontier)
        out=A.discover(frontier,dict(selected_methods={},selected_function_sha256={}),[],lambda row:b'',current_symbols={row['symbol']})
        self.assertEqual(out['pending_other_frontiers'],[row]);self.assertEqual(frontier,before)
        self.assertEqual(out['original_method_roots'],[]);self.assertFalse(out['opaque_contract_execution_admitted'])
        self.assertFalse(out['dependency_closure_complete']);self.assertFalse(out['runtime_admission_complete'])
    def test_unknown_explicit_contract_is_retained_conservatively(self):
        row=dict(kind='future_contract',symbol='future_symbol',reason='Unimplemented source contract')
        out=A.discover([dict(rows=[row],lazy_targets=[])],dict(selected_methods={},selected_function_sha256={}),[],lambda row:b'',current_symbols=set())
        self.assertEqual(out['pending_other_frontiers'],[row]);self.assertFalse(out['full_game_ready'])
    def test_missing_contract_identity_is_rejected(self):
        for row in [dict(kind='',symbol='x'),dict(kind='signature_polymorphic_native',symbol='')]:
            with self.assertRaises(ValueError):A.discover([dict(rows=[row],lazy_targets=[])],dict(selected_methods={},selected_function_sha256={}),[],lambda row:b'',current_symbols=set())


if __name__=='__main__':unittest.main()
