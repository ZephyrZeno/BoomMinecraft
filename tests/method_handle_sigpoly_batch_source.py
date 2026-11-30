"""Batch wrapper/source-prefix guards using small original Classfile fixtures."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT=next(p for p in Path(__file__).resolve().parents if (p/'Cargo.toml').is_file())

def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

API=load('sigpoly_batch_source_API',Path(__file__).resolve().parents[1]/'scripts/method-handle-sigpoly-call-source.py')
FIX=load('sigpoly_batch_original_Class_fixtures',ROOT/'tests/method_handle_sigpoly_call_source.py')

def site(name,ident,descriptor=None):
    desc=descriptor or('(Ljava/lang/Object;Ljava/lang/invoke/MemberName;)V'if name.startswith('linkTo')else'()Ljava/lang/String;')
    f=FIX.Fixture(name,desc);f.caller['id']=ident;f.selected['90']['class_id']=ident
    return f.project()

def contract():
    return dict(schema='MHFE160_MHSI64_native_invoke_frontend_v1',pool_symbol='fixture_pool',field_vector_symbol='fixture_fmaps',
        pool=dict(bytes=160,abi=1,magic=0x4546484d),request=dict(bytes=64,magic=0x4953484d),
        FMAP_symbols=['fixture_field_'+str(i)for i in range(5)],required_symbols=dict(MHRM='fixture_mhrm',MHCT='fixture_mhct',
            BSPC='fixture_bspc',InitMap16='fixture_init',MethodType_factory='fixture_mt',WrongMethodType_factory='fixture_wmt'),
        original_types=dict(MethodHandle=14,LambdaForm=15,MethodType=16,MemberName=2,Class_array=17),
        callbacks=dict(MethodType_factory=dict(UID=101),WrongMethodType_factory=dict(UID=102)))

class BatchSourceTests(unittest.TestCase):
    def models(self):
        return[site('invokeExact',40),site('invokeBasic',41),site('linkToStatic',42),site('linkToSpecial',43)]
    def test_mixed_modes_keep_each_complete_original_body(self):
        models=self.models();text,imports,inverse=API.batch_wrapper_assembly(models,pool_symbol='fixture_pool')
        self.assertEqual(inverse['wrapper_count'],4);self.assertTrue(inverse['all_original_bodies_byte_exact'])
        self.assertEqual(text.count('.code\n'),1);self.assertTrue(text.endswith('END\n'))
        for model,entry in zip(models,inverse['per_wrapper_source_inverses']):
            original,names=API.wrapper_assembly(model,pool_symbol='fixture_pool');head,_,body=original.partition('.code\n')
            self.assertEqual(entry['label'],model['label']);self.assertEqual(entry['complete_original_header'],head)
            self.assertIn(body[:-4],text);self.assertTrue(set(names)<=set(imports))
        self.assertEqual(text.count('EXTERN fixture_pool:BYTE\n'),1)
        self.assertEqual(text.count('EXTERN boom_mhn_invoke_exact_external:PROC\n'),1)
        self.assertEqual(text.count('EXTERN boom_mhn_intrinsic_signature_invoke:PROC\n'),1)
    def test_empty_batch_rejected(self):
        with self.assertRaises(ValueError):API.batch_wrapper_assembly([],pool_symbol='fixture_pool')
    def test_duplicate_cp_label_rejected(self):
        a=site('invokeExact',40)
        with self.assertRaises(ValueError):API.batch_wrapper_assembly([a,copy.deepcopy(a)],pool_symbol='fixture_pool')
    def test_conflicting_external_kinds_rejected(self):
        a=site('invokeExact',40);b=site('invokeBasic',41);a['handler']='fixture_pool'
        with self.assertRaises(ValueError):API.batch_wrapper_assembly([a,b],pool_symbol='fixture_pool')
    def test_invalid_pool_symbol_rejected(self):
        with self.assertRaises(ValueError):API.batch_wrapper_assembly([site('invokeExact',40)],pool_symbol='p\nPUBLIC injected')
    def test_unimplemented_intrinsic_wrapper_stays_rejected(self):
        a=site('linkToVirtual',40)
        with self.assertRaises(ValueError):API.batch_wrapper_assembly([a],pool_symbol='fixture_pool')
    def test_original_data_prefix_and_pool_are_reused(self):
        models=self.models();c=contract();old,oi=API.data_assembly(models[:2],c);new,ni=API.data_assembly(models,c)
        self.assertTrue(new.startswith(old[:-4]));self.assertEqual(oi,ni)
        self.assertEqual(new.count('fixture_pool DWORD '),1)
        self.assertEqual(new.count('fixture_fmaps LABEL QWORD'),1)
    def test_data_rejects_cross_epoch_batch(self):
        models=self.models();models[-1]['source_epoch']+=1
        with self.assertRaises(ValueError):API.data_assembly(models,contract())
    def test_data_rejects_duplicate_labels(self):
        a=site('invokeExact',40)
        with self.assertRaises(ValueError):API.data_assembly([a,copy.deepcopy(a)],contract())

if __name__=='__main__':unittest.main()
