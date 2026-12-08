"""Portable tests for reference CAS mode contracts and unchanged slot shapes."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('cas_source_test',ROOT/'scripts/varhandle-reference-cas-source.py');S=importlib.util.module_from_spec(s);s.loader.exec_module(S)

class ReferenceCASSourceTests(unittest.TestCase):
    def setUp(self):self.abi=json.loads(S.ABI_FILE.read_text('utf8'))
    def test_original_five_modes(self):
        rows=S.operation_contracts(self.abi)
        self.assertEqual([(r['name'],r['id'])for r in rows],list(S.OPERATIONS.items()))
    def test_reference_shape(self):
        for descriptor in ['(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)Z','([I[[B[Ljava/lang/String;)Z']:
            self.assertEqual(len(S.reference_parameters(descriptor)),3)
    def test_other_shapes_stay_deferred(self):
        for descriptor in ['(Ljava/lang/Object;II)Z','(Ljava/lang/Object;Ljava/lang/Object;)Z','(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V','(Ljava/lang/Object;Ljava/lang/Object;Q)Z','(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;I)Z']:
            self.assertIsNone(S.reference_parameters(descriptor))
    def test_duplicate_or_missing_operations(self):
        for rows in [[],self.abi['operations']+[self.abi['operations'][0]],[self.abi['operations'][0]]*2]:
            with self.assertRaises(ValueError):S.operation_contracts(dict(self.abi,operations=rows))
    def test_wrong_operation_identity(self):
        for key,value in [('id',6),('name','getAndSet'),('owner','java/lang/Object'),('opcode',184),('native_descriptor','([Ljava/lang/Object;)I'),('coordinates','two_reference_arguments'),('return_descriptor','I')]:
            abi=copy.deepcopy(self.abi);abi['operations'][2][key]=value
            with self.assertRaises(ValueError):S.operation_contracts(abi)
    def test_wrong_family_target(self):
        for key,value in [('owner','java/lang/invoke/VarHandleReferences$FieldStaticReadWrite'),('method','compareAndSet'),('descriptor','(Ljava/lang/invoke/VarHandle;Ljava/lang/Object;II)Z'),('fields',dict(exact='exact',receiver_class='receiverType',field_class='other'))]:
            abi=copy.deepcopy(self.abi);abi['operations'][2]['active_families'][0][key]=value
            with self.assertRaises(ValueError):S.operation_contracts(abi)
    def test_one_family_per_mode(self):
        for count in [0,2]:
            abi=copy.deepcopy(self.abi);abi['operations'][2]['active_families']*=count
            with self.assertRaises(ValueError):S.operation_contracts(abi)
    def test_legacy_operation_subset(self):
        abi=dict(self.abi,operations=self.abi['operations'][:1]);self.assertEqual(S.operation_contracts(abi)[0]['id'],1)
    def test_source_render_uses_all_dispatch_rows(self):
        model=dict(symbols=dict(heap_cell='heap',runtime_map='rtyp',class_pool='jcls',WMT_class='wmt',WMT_layout='wmt_layout',WMT_ctor='wmt_ctor',Throwable_type='throwable'),sites=[],dispatch=[])
        for mode in range(1,6):
            model['sites'].append(dict(label='site'+str(mode),index=mode-1,caller_class=1,constant=mode,opcode=182,operation=mode,argument_type_ids=[2,3,3]))
            model['dispatch'].append(dict(operation=mode,runtime_class=4,target='target'+str(mode),layout='layout',exact_field_address='exact',receiver_class_field_address='receiver',field_class_field_address='field'))
        emitted=S.render(model,fragment='; test kernel')
        self.assertIn(' DWORD 5,32,64,0',emitted['varhandle-reference-cas-service'])
        for mode in range(1,6):
            self.assertIn('EXTERN target'+str(mode)+':PROC',emitted['varhandle-reference-cas-service'])
            self.assertIn(' QWORD target'+str(mode)+',layout,exact,receiver,field',emitted['varhandle-reference-cas-service'])
            self.assertIn('sites+'+str((mode-1)*32),emitted['varhandle-reference-cas-sites'])

if __name__=='__main__':unittest.main()
