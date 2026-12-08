"""Frontier classification, original identity and false-closure regressions."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


A=load('frontier_test_API',ROOT/'scripts/original-provider-frontier-source.py')
F=load('frontier_raw_fixture',ROOT/'tests/named_generated_class_namespace_source.py')


class FrontierTests(unittest.TestCase):
    def setUp(self):
        self.blob=F.class_bytes('p/Owner','java/lang/Object',33,methods=[('run',9),('other',9)])
        sha=hashlib.sha256(self.blob).hexdigest()
        self.classes=[dict(id=0,name='p/Owner',access=33,superclass='java/lang/Object',interfaces=[],method_ids=[10,11],
            origin=dict(loader='bootstrap',source_id='jdk:java.base',sha256=sha))]
        self.frontiers=[dict(rows=[dict(symbol='boom_batch_call_0_7_186',kind='invokedynamic')],lazy_targets=['boom_m10','boom_m11'])]
        self.selection=dict(selected_methods={},selected_function_sha256={});self.known=set()
    def discover(self):return A.discover(self.frontiers,self.selection,self.classes,lambda row:self.blob,current_symbols=self.known)

    def test_all_unpruned_original_roots_and_contracts_are_retained(self):
        before=copy.deepcopy(self.frontiers);out=self.discover();self.assertEqual(self.frontiers,before)
        self.assertEqual([r['UID']for r in out['original_method_roots']],[10,11])
        self.assertEqual([r['declared_slot']for r in out['original_method_roots']],[0,1])
        self.assertEqual(len(out['pending_contracts']),1);self.assertFalse(out['dependency_closure_complete'])

    def test_existing_selection_requires_entry_and_body(self):
        self.selection['selected_methods']['10']=dict(class_id=0)
        self.selection['selected_function_sha256']['boom_m10']='1'*64
        with self.assertRaises(ValueError):self.discover()
        self.selection['selected_function_sha256']['boom_m10_body']='2'*64
        out=self.discover();self.assertEqual(out['already_Source_selected'],[10]);self.assertEqual([r['UID']for r in out['original_method_roots']],[11])

    def test_real_external_method_does_not_admit_indy_contract(self):
        self.known={'boom_m10','boom_m11','boom_batch_call_0_7_186'}
        out=self.discover();self.assertTrue(out['original_Java_root_fixed_point'])
        self.assertEqual(out['currently_provided_methods'],[10,11]);self.assertEqual(len(out['pending_contracts']),1)
        self.assertFalse(out['runtime_admission_complete']);self.assertFalse(out['dependency_closure_complete'])

    def test_missing_or_duplicate_method_ownership_is_rejected(self):
        self.frontiers[0]['lazy_targets'].append('boom_m99')
        with self.assertRaises(ValueError):self.discover()
        self.frontiers[0]['lazy_targets'].pop();self.classes[0]['method_ids']=[10,10]
        with self.assertRaises(ValueError):self.discover()

    def test_conflicting_contract_or_unknown_kind_is_rejected(self):
        self.frontiers.append(dict(rows=[dict(symbol='boom_batch_call_0_7_186',kind='invokedynamic',changed=True)],lazy_targets=[]))
        with self.assertRaises(ValueError):self.discover()
        self.frontiers.pop();self.frontiers[0]['rows'][0]['kind']='unknown'
        with self.assertRaises(ValueError):self.discover()

    def test_changed_raw_class_or_catalogue_is_rejected(self):
        self.classes[0]['origin']['sha256']='0'*64
        with self.assertRaises(ValueError):self.discover()
        self.classes[0]['origin']['sha256']=hashlib.sha256(self.blob).hexdigest();self.classes[0]['access']=49
        with self.assertRaises(ValueError):self.discover()

    def test_duplicate_lazy_list_and_generated_origin_are_rejected(self):
        self.frontiers[0]['lazy_targets'].append('boom_m10')
        with self.assertRaises(ValueError):self.discover()
        self.frontiers[0]['lazy_targets'].pop();self.classes[0]['origin']['generated']=True
        with self.assertRaises(ValueError):self.discover()

    def test_empty_java_frontier_still_does_not_claim_game_success(self):
        self.frontiers=[dict(rows=[],lazy_targets=[])]
        out=self.discover();self.assertTrue(out['original_Java_root_fixed_point']);self.assertFalse(out['full_game_ready'])

    def test_native_and_abstract_declarations_stay_outside_Java_roots(self):
        native_fixture=load('frontier_native_fixture',ROOT/'tests/generated_virtual_dispatch_source.py')
        self.blob=native_fixture.class_bytes('p/Owner','java/lang/Object',33,[('native',0x109),('abstract',0x401)])
        self.classes[0]['origin']['sha256']=hashlib.sha256(self.blob).hexdigest()
        out=self.discover()
        self.assertEqual(out['original_method_roots'],[])
        self.assertEqual([(r['UID'],r['native'],r['abstract'])for r in out['pending_native_or_abstract']],[(10,True,False),(11,False,True)])
        self.assertFalse(out['dependency_closure_complete'])

    def test_false_selected_owner_or_incomplete_body_digest_is_rejected(self):
        self.selection['selected_methods']['10']=dict(class_id=4)
        self.selection['selected_function_sha256'].update(boom_m10='1'*64,boom_m10_body='2'*64)
        with self.assertRaises(ValueError):self.discover()
        self.selection['selected_methods']['10']['class_id']=0
        self.selection['selected_function_sha256']['boom_m10_body']='incorrect'
        with self.assertRaises(ValueError):self.discover()


if __name__=='__main__':unittest.main()
