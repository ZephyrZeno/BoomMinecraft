"""One target can have several original native call sites; none is discarded."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('frontier_callsite_tests',ROOT/'scripts/original-provider-frontier-call-sites-source.py')
A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A)


class CallSiteTests(unittest.TestCase):
    def setUp(self):
        self.rows=[]
        for caller in [3,4]:
            self.rows.append(dict(kind='method',symbol='boom_m10',class_id=0,source_sha256='1'*64,reason='native declaration',
                method=dict(id=10,name='native',descriptor='()V'),binding=dict(label='boom_m10',kind='native_declaration',
                    caller_class=caller,caller_method=20+caller,constant=caller,opcode=184,resolved_method=10,descriptor='()V',implemented=False)))
        self.selection=dict(selected_methods={},selected_function_sha256={})
        self.classes=[dict(id=0,method_ids=[10],origin=dict(loader='bootstrap'))]
    def discover(self):
        return A.discover([dict(rows=[r],lazy_targets=[])for r in self.rows],self.selection,self.classes,lambda row:b'',current_symbols={'boom_m10'})
    def test_both_original_callers_preserved_with_single_target(self):
        before=copy.deepcopy(self.rows);result=self.discover()
        self.assertEqual(result['currently_provided_methods'],[10]);self.assertEqual(self.rows,before)
        self.assertEqual(result['original_method_frontier_call_sites'],[dict(symbol='boom_m10',original_rows=self.rows)])
        self.assertFalse(result['runtime_admission_complete'])
    def test_conflicting_target_declaration_still_fails(self):
        self.rows[1]['method']['descriptor']='(I)V'
        with self.assertRaises(ValueError):self.discover()
    def test_wrong_resolved_method_or_implementation_claim_is_rejected(self):
        for key,value in [('resolved_method',11),('implemented',True),('descriptor','(I)V')]:
            saved=copy.deepcopy(self.rows);self.rows[1]['binding'][key]=value
            with self.assertRaises(ValueError):self.discover()
            self.rows=saved
    def test_identical_record_does_not_multiply_source_callers(self):
        self.rows.append(copy.deepcopy(self.rows[0]));out=self.discover()
        self.assertEqual(len(out['original_method_frontier_call_sites'][0]['original_rows']),2)
    def test_identical_uncompiled_Java_frontier_needs_no_native_binding(self):
        self.rows=[dict(kind='method',symbol='boom_m10',reason='Original Java dependency missing')]*2
        out=self.discover()
        self.assertEqual(len(out['original_method_frontier_call_sites'][0]['original_rows']),1)


if __name__=='__main__':unittest.main()
