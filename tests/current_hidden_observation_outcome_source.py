"""Reject real capture failures instead of hiding them as missing requests."""
from pathlib import Path
import copy,importlib.util,unittest
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('outcome_gate',ROOT/'scripts/current-hidden-observation-outcome-source.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)

class Outcomes(unittest.TestCase):
    def values(self):
        worker=ROOT/'.boom/test-outcome/capture.py';source="# source\nP.save(out/'plan.json',plan);watch=PostStore(plan,abi,observation)"+M.GUARD+'\n'
        owner=dict(pid=123,created_by_this_tool=True,debug_only_this_process=True,target_kind=20,executable=dict(digest=dict(size=10,sha256='a'*64)))
        execution=dict(owned_pid=123,requested_target_kind=20,exit_event_seen=True,timed_out=False,error=None,exit_code=70,
            first_target_kind_captured=False,first_target_kind_persisted=False,actual_target_kind=None,code_or_data_written=False,
            Context_kind_or_Java_fields_written=False,only_debug_register_state_changed=True,no_software_breakpoints=True,warnings=[])
        return dict(worker=worker,source=source,stderr=f'Traceback (most recent call last):\n  File "{worker}", line 2, in <module>\n    source\nAssertionError\n',
                    worker_exit=1,execution=execution,owner=owner,expected_exit=70,expected_executable_digest=copy.deepcopy(owner['executable']['digest']),capture_outputs_present=False)
    def test_natural_miss_has_only_an_accounting_scope(self):
        value=M.natural_miss(**self.values());self.assertEqual(value['kind'],'natural_exit_without_requested_capture');self.assertTrue(value['no_Classfile_or_source_qualification_inferred']);self.assertFalse(value['underlying_cause_proven'])
    def test_execution_invariants_are_required(self):
        changes={'owned_pid':999,'exit_event_seen':False,'timed_out':True,'error':'ReadProcessMemory failed','exit_code':0xC0000005,
          'first_target_kind_captured':True,'first_target_kind_persisted':True,'actual_target_kind':20,'code_or_data_written':True,
          'Context_kind_or_Java_fields_written':True,'only_debug_register_state_changed':False,'no_software_breakpoints':False,'warnings':['cleanup failure']}
        for key,value in changes.items():
            with self.subTest(key=key):
                args=self.values();args['execution'][key]=value
                with self.assertRaises(ValueError):M.natural_miss(**args)
    def test_process_ownership_and_image_are_required(self):
        for key,value in [('created_by_this_tool',False),('debug_only_this_process',False),('pid',0),('target_kind',7)]:
            with self.subTest(key=key):
                args=self.values();args['owner'][key]=value
                with self.assertRaises(ValueError):M.natural_miss(**args)
        args=self.values();args['expected_executable_digest']['sha256']='b'*64
        with self.assertRaises(ValueError):M.natural_miss(**args)
    def test_capture_data_or_other_exit_rejected(self):
        for key,value in [('worker_exit',0),('capture_outputs_present',True),('expected_exit',7)]:
            args=self.values();args[key]=value
            with self.assertRaises(ValueError):M.natural_miss(**args)
    def test_another_frame_or_exception_rejected(self):
        for before,after in [('line 2','line 1'),('capture.py','another.py'),('AssertionError','ValueError'),('in <module>','in capture')]:
            args=self.values();args['stderr']=args['stderr'].replace(before,after)
            with self.assertRaises(ValueError):M.natural_miss(**args)
    def test_original_guard_must_be_complete_and_unique(self):
        for transform in [lambda text:text.replace('watch.captured is not None','True'),lambda text:text+text,lambda text:text.replace('P.save','other.save')]:
            args=self.values();args['source']=transform(args['source'])
            with self.assertRaises(ValueError):M.natural_miss(**args)
    def test_clean_exit_is_not_game_acceptance(self):
        args=self.values();args['expected_exit']=args['execution']['exit_code']=0
        value=M.natural_miss(**args);self.assertTrue(value['no_method_execution_or_game_completion_inferred'])

if __name__=='__main__':unittest.main()
