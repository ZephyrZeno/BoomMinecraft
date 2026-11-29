"""Small semantic source-delta and output-boundary regression fixtures.

The tests import the sibling installed source API. They select no original
Java, read no large selection, and run no assembler, linker or VM.
"""
import copy
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

PACKAGE=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('original_source_delta_fixture_API',PACKAGE/'scripts/original-source-delta.py')
API=importlib.util.module_from_spec(spec)
spec.loader.exec_module(API)


def selection():
    result=dict(batch='fixed-batch',plan='fixed-plan',source_input_fingerprint='fixed-inputs',
        source_classes_sha256='a'*64,batch_ir_identity=dict(compiler='fixed-self-backend'),
        source_batch_summary_sha256='b'*64,runtime_provider_packs=[],runtime_frame_overlay=None,
        objects=['unchanged-base.obj'],source_frame_abi=3,selected_provider_native_root_spans=[],
        selected_classes=[dict(class_id=1,fields=[dict(name='oldRef',reference=True)])],
        unprovided_diagnostic_symbols=['boom_batch_initialize_2','boom_m2'])
    for key in API.MAPS:result[key]={}
    result['selected_methods']={'1':dict(class_id=1,name='oldMethod',descriptor='()V',code_sha256='c'*64)}
    result['selected_function_sha256']={'boom_m1':'d'*64}
    result['selected_Class_literals']={'old-null-literal':None}
    result['selected_runtime_provider_natives']={'100':dict(method=100,operation=1,provided=True)}
    result['selected_dispatch_tables']={'1':dict(rows=[dict(receiver=1,target=1,error=0)])}
    return result


class OriginalSourceDeltaTests(unittest.TestCase):
    def setUp(self):
        self.old=selection();self.new=copy.deepcopy(self.old)
        self.new['selected_classes'].append(dict(class_id=2,fields=[dict(name='newRef',reference=True),dict(name='scalar',reference=False)]))
        self.new['selected_methods']['2']=dict(class_id=2,name='newMethod',descriptor='()V',code_sha256='e'*64)
        self.new['selected_function_sha256']['boom_m2']='f'*64
        self.new['unprovided_diagnostic_symbols']=[]

    def reject(self,change,reason):
        change(self.new)
        with self.assertRaisesRegex(ValueError,reason):API.source_difference(self.old,self.new)

    def test_additions_preserve_old_facts_and_derive_roots(self):
        result=API.source_difference(self.old,self.new)
        self.assertEqual(result['new_method_ids'],[2])
        self.assertEqual(result['new_original_function_sha256'],{'boom_m2':'f'*64})
        self.assertEqual([r['class_id'] for r in result['new_Class_states']],[2])
        self.assertEqual((result['ordinary_root_cells_before'],result['ordinary_root_cells_after']),(2,4))
        self.assertEqual(result['removed_diagnostic_symbols'],['boom_batch_initialize_2','boom_m2'])
        self.assertFalse(result['new_full_Source_verification_claimed'])
        self.assertFalse(result['complete_runtime_graph'])

    def test_original_Class_change_is_rejected(self):
        self.reject(lambda x:x['selected_classes'][0]['fields'][0].update(reference=False),'old original Class state')

    def test_original_Class_removal_is_rejected(self):
        self.reject(lambda x:x['selected_classes'].pop(0),'old original Class state')

    def test_duplicate_Class_is_rejected(self):
        self.reject(lambda x:x['selected_classes'].append(copy.deepcopy(x['selected_classes'][0])),'Duplicate selected Class')

    def test_original_Code_change_is_rejected(self):
        self.reject(lambda x:x['selected_methods']['1'].update(code_sha256='changed'),'Old source-map fact changed: selected_methods')

    def test_original_method_removal_is_rejected(self):
        self.reject(lambda x:x['selected_methods'].pop('1'),'Old source-map fact changed: selected_methods')

    def test_original_function_change_is_rejected(self):
        self.reject(lambda x:x['selected_function_sha256'].update(boom_m1='changed'),'Old source-map fact changed: selected_function_sha256')

    def test_original_native_map_change_is_rejected(self):
        self.reject(lambda x:x['selected_runtime_provider_natives']['100'].update(provided=False),'Old source-map fact changed: selected_runtime_provider_natives')

    def test_original_native_map_removal_is_rejected(self):
        self.reject(lambda x:x['selected_runtime_provider_natives'].pop('100'),'Old source-map fact changed: selected_runtime_provider_natives')

    def test_null_valued_old_key_must_remain_present(self):
        self.reject(lambda x:x['selected_Class_literals'].pop('old-null-literal'),'Old source-map fact changed: selected_Class_literals')

    def test_old_dispatch_receiver_or_target_cannot_change(self):
        self.reject(lambda x:x['selected_dispatch_tables']['1']['rows'][0].update(target=99),'Old source-map fact changed: selected_dispatch_tables')

    def test_each_original_identity_change_is_rejected(self):
        for key in API.IDENTITIES:
            with self.subTest(identity=key):
                current=copy.deepcopy(self.new);current[key]=dict(changed_identity=key)
                with self.assertRaisesRegex(ValueError,'Original identity changed: '+key):
                    API.source_difference(self.old,current)

    def test_identity_missing_from_one_or_both_sides_is_rejected(self):
        for key in API.IDENTITIES:
            for both in (False,True):
                with self.subTest(identity=key,missing_both=both):
                    old,current=copy.deepcopy(self.old),copy.deepcopy(self.new);current.pop(key)
                    if both:old.pop(key)
                    with self.assertRaisesRegex(ValueError,'Missing original identity: '+key):
                        API.source_difference(old,current)

    def test_incomplete_or_non_dictionary_selections_are_rejected(self):
        for value in (None,[],{},'selection'):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):API.source_difference(value,self.new)
                with self.assertRaises(ValueError):API.source_difference(self.old,value)

    def test_required_selection_containers_have_checked_shapes(self):
        for key,value in (('selected_classes',{}),('selected_methods',[]),('selected_function_sha256',[])):
            with self.subTest(field=key):
                self.reject(lambda x:x.update({key:value}),'Complete original selection dictionaries')

    def test_non_dictionary_source_map_is_rejected(self):
        self.reject(lambda x:x.update(selected_Class_literals=[]),'Expected original source map')

    def test_output_must_be_fresh_and_below_ignored_project_roots(self):
        with tempfile.TemporaryDirectory(dir=API.ROOT/'.boom',prefix='source-delta-test-') as value:
            root=Path(value)
            self.assertEqual(API.fresh_output(root/'new-output'),(root/'new-output').absolute())
            self.assertFalse((root/'new-output').exists())
            with self.assertRaisesRegex(ValueError,'Fresh ignored output'):API.fresh_output(root)
        for path in (API.ROOT/'scripts/forbidden-replay',API.ROOT.parent/'forbidden-replay'):
            with self.subTest(path=path):
                with self.assertRaisesRegex(ValueError,'ignored project artifacts'):API.fresh_output(path)

    def test_output_junction_cannot_escape_project_artifact_roots(self):
        with tempfile.TemporaryDirectory(dir=API.ROOT/'.boom',prefix='source-delta-junction-test-') as value:
            link=Path(value)/'alias'
            if os.name=='nt':
                result=subprocess.run(['cmd','/d','/c','mklink','/J',str(link),str(API.ROOT.parent)],
                    capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW)
                self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
                remove=lambda:os.rmdir(link)
            else:
                link.symlink_to(API.ROOT.parent,target_is_directory=True);remove=link.unlink
            try:
                with self.assertRaisesRegex(ValueError,'Fresh ignored output'):API.fresh_output(link/'new-output')
            finally:remove()


if __name__=='__main__':unittest.main()
