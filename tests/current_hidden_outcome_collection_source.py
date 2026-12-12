"""Keep strict capture behavior while isolating concurrent file metadata."""
from pathlib import Path
import copy,importlib.util,unittest
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('outcome_collection_source',ROOT/'scripts/collect-current-hidden-outcomes.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)

class Collection(unittest.TestCase):
    def source(self):
        return "from pathlib import Path\nROOT=H.parents[1]\nfor name,ref in inputs:(project/name).hardlink_to(P.checked(ref))\nP.save(out/'plan.json',plan);watch=PostStore(plan,abi,observation)"+M.G.GUARD+'\n'
    def test_default_ordinals(self):self.assertEqual(M.observation_indices(4),[0,1,2,3])
    def test_retained_observation_is_excluded_from_continuation(self):
        remaining=[index for index in range(16)if index!=2]
        self.assertEqual(M.observation_indices(15,remaining),remaining);self.assertNotIn(2,remaining)
    def test_invalid_plans_rejected(self):
        for count,indices in [(2,[0,0]),(2,[0]),(1,[-1]),(1,[32]),(1,[True]),(0,[]),(33,list(range(33)))]:
            with self.subTest(count=count,indices=indices):
                with self.assertRaises(ValueError):M.observation_indices(count,indices)
    def test_full_capture_source_inverse(self):
        source=self.source()
        text,proof=M.project_capture_driver(source);inverse=text
        for edit in reversed(proof['file_materialization_edits']):inverse=inverse.replace(edit['after'],edit['before'],1)
        inverse=inverse.replace(proof['root']['after'],proof['root']['before'],1)
        self.assertEqual(inverse,source)
        self.assertEqual(M.G.capture_guard_line(text),M.G.capture_guard_line(source)+1)
        self.assertTrue(proof['original_capture_and_readonly_guards_unchanged'])
    def test_source_changes_outside_known_projection_rejected(self):
        source=self.source()
        for original,replacement in [('from pathlib import Path','from pathlib import PurePath'),('hardlink_to','another_copy')]:
            with self.assertRaises(ValueError):M.project_capture_driver(source.replace(original,replacement))

    def parent(self,summary=False):
        def ref(name):return dict(path=name,digest=dict(size=1,sha256=name))
        build,pe,exe,entry,execution=(ref(name)for name in('build','pe','exe','entry','execution'))
        c=dict(current_entry=entry,actual_parent_ref=build,current_PE=pe,build=dict(EXE=exe))
        report=dict(verified=True,actual_PE=pe,execution=execution)
        if summary:report.update(actual_build=build,process_exit=70)
        run=dict(verified=True,actual_build=build,actual_PE=pe,EXE=exe,owned_PID=123,
                 Native_executed=True,natural_termination=True,timed_out=False,
                 input_artifacts_verified_before_and_after=True,process_exit=70)
        values={'entry':report,'execution':run}
        return SimpleNamespace(read=lambda ref:copy.deepcopy(values[ref['path']])),c,values,execution

    def test_complete_entry_report_uses_its_actual_execution(self):
        io,c,values,execution=self.parent()
        self.assertNotIn('process_exit',values['entry'])
        self.assertEqual(M.parent_native_exit(io,c),(70,execution))

    def test_flat_entry_summary_must_agree_with_execution(self):
        io,c,values,execution=self.parent(summary=True)
        self.assertEqual(M.parent_native_exit(io,c),(70,execution))
        values['entry']['process_exit']=0
        with self.assertRaises(ValueError):M.parent_native_exit(io,c)

    def test_parent_execution_cannot_be_relabelled_to_another_image(self):
        for key in('actual_build','actual_PE','EXE'):
            with self.subTest(key=key):
                io,c,values,_=self.parent()
                values['execution'][key]=dict(path='other',digest={})
                with self.assertRaises(ValueError):M.parent_native_exit(io,c)

    def test_parent_native_process_and_completion_guards_remain_required(self):
        changes={'verified':False,'owned_PID':True,'Native_executed':False,
                 'natural_termination':False,'timed_out':True,
                 'input_artifacts_verified_before_and_after':False,'process_exit':86}
        for key,value in changes.items():
            with self.subTest(key=key):
                io,c,values,_=self.parent();values['execution'][key]=value
                with self.assertRaises(ValueError):M.parent_native_exit(io,c)

    def test_missing_or_cross_image_entry_authority_is_rejected(self):
        for key,value in [('verified',False),('actual_PE',{}),('execution',None),('actual_build',{})]:
            with self.subTest(key=key):
                io,c,values,_=self.parent(summary=True);values['entry'][key]=value
                with self.assertRaises(ValueError):M.parent_native_exit(io,c)

    def test_zero_exit_is_bound_without_claiming_full_game_startup(self):
        io,c,values,execution=self.parent();values['execution']['process_exit']=0
        self.assertEqual(M.parent_native_exit(io,c),(0,execution))

if __name__=='__main__':unittest.main()
