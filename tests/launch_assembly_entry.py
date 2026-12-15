"""Startup ordering and failure behavior with real resource fixtures and a mock child."""
from pathlib import Path
import importlib.util
import json
import os
import struct
import subprocess
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result)
    return result
F=load('entry_resource_fixtures',ROOT/'tests/stage_jdk_runtime_resources.py')
A=load('entry_startup_API',ROOT/'scripts/launch-assembly-entry.py')

class Child:
    pid=123456
    def __init__(self,timeout=False):self.timeout=timeout;self.killed=False
    def wait(self,timeout):
        if self.timeout and not self.killed:raise subprocess.TimeoutExpired('fixture',timeout)
        return -1 if self.killed else 70
    def kill(self):self.killed=True
    def poll(self):return -1 if self.killed else None

class Startup(unittest.TestCase):
    def setUp(self):
        self.f=F.Fixture()
        self.image=self.f.root/'image';self.image.mkdir()
        (self.image/'entry.exe').write_bytes(b'MZ-opaque-fixture-not-a-game')
        (self.image/'boom-runtime.dll').write_bytes(b'opaque-fixture-runtime')
        b=json.loads(Path(self.f.build_ref['path']).read_bytes())
        b.update(EXE=A.R.artifact(self.image/'entry.exe'),runtime_copy=A.R.artifact(self.image/'boom-runtime.dll'),full_game_ready=False)
        self.f.build_ref=F.save(Path(self.f.build_ref['path']),b)
        self.pe=F.save(self.f.meta/'pe.json',dict(verified=True,actual_build=self.f.build_ref,EXE=b['EXE'],complete_named_relocation_closure=True))
    def tearDown(self):self.f.cleanup()
    def run_entry(self,**kwargs):
        return A.launch(self.f.build_ref,self.pe,self.f.ver_ref,self.f.output('launch'),development_prefix=True,**kwargs)
    def assert_absent(self):
        self.assertFalse(self.f.output('launch').exists())
        self.assertTrue(all(not (self.f.home/r).exists()for r in A.R.RESOURCES))
    def test_resources_are_verified_before_owned_hidden_child_starts(self):
        child=Child()
        def create(command,**kwargs):
            self.assertEqual(command,[str(self.image/'entry.exe')])
            self.assertTrue((self.f.output('launch')/'resources/receipt.json').is_file())
            for relative in A.R.RESOURCES:self.assertEqual((self.f.home/relative).read_bytes(),self.f.data[relative])
            self.assertEqual(kwargs['creationflags'],subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
            self.assertEqual(kwargs['cwd'],self.f.output('launch')/'run')
            return child
        with mock.patch.object(A.subprocess,'Popen',side_effect=create)as started:
            result=self.run_entry()
        self.assertEqual(started.call_count,1)
        self.assertTrue(result['natural_termination'])
        self.assertEqual(result['process_exit'],70)
        self.assertIsNone(result['entry_progress'])
        self.assertFalse(result['native_report_semantics_validated'])
        self.assertFalse(result['full_game_ready'])
        self.assertTrue(result['preparation_completed_before_process_creation'])
    def launch_with_reports(self, main=(1, 1, 0), *, returned=False, patch=None):
        budget = 128 << 20
        pe = A.R.load(self.pe)
        pe.update(heap=dict(budget=budget), server_argv=dict(argc=1))
        self.pe = F.save(Path(self.pe['path']), pe)
        status = bytearray(576)
        struct.pack_into('<II', status, 0, 0x52454D56, 14)
        struct.pack_into('<4I', status, 12, 20, 0, 7, 0)
        for offset in (296, 560):
            struct.pack_into('<4I', status, offset, 0 if returned else 20, 0, 7, 0)
        struct.pack_into('<II', status, 76, 1, 70)
        struct.pack_into('<6I', status, 272, 1, 1, 1, 0, 1, 2)
        struct.pack_into('<4I', status, 512, 1, 1, 2, 4)
        struct.pack_into('<4I', status, 544, *main, 1)
        if patch:
            patch(status)
        heap = struct.pack('<4I6Q12I', 0x50454842, 1, 112, budget,
                           (budget - 128) // 5 * 4 & ~15, 0, 0, 0, 0, 0,
                           20, 0, 7, 0, *main, 0, 0, 70, 0, 0)

        def create(command, **kwargs):
            (kwargs['cwd'] / 'vm-entry-status.bin').write_bytes(status)
            (kwargs['cwd'] / 'entry-heap.bin').write_bytes(heap)
            return Child()

        with mock.patch.object(A.subprocess, 'Popen', side_effect=create):
            result = self.run_entry()
        self.assertEqual(result['process_exit'], 70)
        self.assertFalse(result['full_game_ready'])
        return result

    def test_exit_70_inside_main(self):
        result = self.launch_with_reports()
        self.assertIsNone(result['entry_progress_error'])
        progress = result['entry_progress']
        self.assertEqual(progress['System_stages'], [1, 1, 1])
        self.assertTrue(progress['main_called'])
        self.assertFalse(progress['main_returned'])

    def test_exit_70_before_main(self):
        progress = self.launch_with_reports((0, 0, 0))['entry_progress']
        self.assertFalse(progress['main_called'])
        self.assertEqual(progress['main_context']['UID'], 7)

    def test_reference_processing_does_not_prove_system_completion(self):
        def partial(status):
            struct.pack_into('<3I', status, 320, 1, 1, 1)
            struct.pack_into('<I', status, 280, 0)
            status[512:] = bytes(64)

        progress = self.launch_with_reports((0, 0, 0), patch=partial)['entry_progress']
        self.assertEqual(progress['System_stages'], [1, 0, 0])
        self.assertIsNone(progress['main_context'])

    def test_main_can_return_before_a_worker_error(self):
        progress = self.launch_with_reports((1, 1, 1), returned=True)['entry_progress']
        self.assertTrue(progress['main_returned'])
        self.assertEqual(progress['main_context']['kind'], 0)
        self.assertEqual(progress['process_context']['kind'], 20)
        self.assertFalse(progress['full_game_ready'])

    def test_mismatched_snapshots_preserve_only_the_exit_record(self):
        result = self.launch_with_reports(patch=lambda data: struct.pack_into('<I', data, 20, 8))
        self.assertIsNone(result['entry_progress'])
        self.assertIn('disagree', result['entry_progress_error'])

    def test_development_acknowledgement_is_required_before_any_mutation(self):
        with mock.patch.object(A.subprocess,'Popen')as started:
            with self.assertRaisesRegex(ValueError,'development-prefix'):
                A.launch(self.f.build_ref,self.pe,self.f.ver_ref,self.f.output('launch'))
        started.assert_not_called();self.assert_absent()
    def test_observation_temp_requires_existing_directory_inside_build_area(self):
        for invalid in (ROOT, self.f.root / 'missing', self.image / 'entry.exe'):
            with self.subTest(path=invalid), self.assertRaises(ValueError):
                A.child_environment(invalid)
        with mock.patch.dict(os.environ, TEMP='parent', TMP='parent', TMPDIR='parent'):
            child = A.child_environment(self.image)
            self.assertEqual({child[k] for k in ('TEMP', 'TMP', 'TMPDIR')}, {str(self.image)})
            self.assertEqual(os.environ['TEMP'], 'parent')
    def test_child_temp_uses_the_launch_directory_without_changing_the_parent(self):
        output=self.f.output('launch')
        run=output/'run'
        keys=('TMP','TEMP','TMPDIR')
        inherited={key:'unrelated-'+key for key in keys}
        def create(command,**kwargs):
            self.assertEqual({key:os.environ[key] for key in keys},inherited)
            self.assertEqual({kwargs['env'][key] for key in keys},{str(run)})
            self.assertEqual(kwargs['env']['BOOM_TEST_KEEP'],'preserved')
            self.assertTrue((run/'stdout.log').is_file())
            self.assertTrue((run/'stderr.log').is_file())
            intent=json.loads((output/'intent.json').read_bytes())
            self.assertEqual(intent['temporary_directory'],str(run))
            self.assertNotIn('BOOM_TEST_KEEP',json.dumps(intent))
            return Child()
        with mock.patch.dict(os.environ,**inherited,BOOM_TEST_KEEP='preserved'), \
                mock.patch.object(A.subprocess,'Popen',side_effect=create):
            result=self.run_entry()
            self.assertEqual({key:os.environ[key] for key in keys},inherited)
        self.assertEqual(result['temporary_directory'],str(run))
        self.assertNotIn('BOOM_TEST_KEEP',json.dumps(result))
    def test_child_temp_is_private_even_with_no_parent_temp_variables(self):
        with mock.patch.dict(os.environ),mock.patch.object(A.subprocess,'Popen',return_value=Child())as started:
            for key in ('TMP','TEMP','TMPDIR'):os.environ.pop(key,None)
            result=self.run_entry()
            for key in ('TMP','TEMP','TMPDIR'):
                self.assertNotIn(key,os.environ)
                self.assertEqual(started.call_args.kwargs['env'][key],str(self.f.output('launch')/'run'))
        self.assertEqual(json.loads((self.f.output('launch')/'execution.json').read_bytes()),result)
    def test_resource_conflict_stops_before_process_creation(self):
        target=self.f.home/A.R.RESOURCES[1];target.write_bytes(b'preexisting-different')
        with mock.patch.object(A.subprocess,'Popen')as started:
            with self.assertRaisesRegex(ValueError,'different runtime resource'):self.run_entry()
        started.assert_not_called()
        self.assertEqual(target.read_bytes(),b'preexisting-different')
        self.assertFalse((self.f.home/A.R.RESOURCES[0]).exists())
        self.assertFalse(self.f.output('launch').exists())
    def test_unbound_PE_stops_before_resource_preparation(self):
        v=json.loads(Path(self.pe['path']).read_bytes());v['actual_build']=A.R.artifact(self.image/'entry.exe')
        self.pe=F.save(Path(self.pe['path']),v)
        with mock.patch.object(A.subprocess,'Popen')as started:
            with self.assertRaisesRegex(ValueError,'PE/build bindings differ'):self.run_entry()
        started.assert_not_called();self.assert_absent()
    def test_timeout_terminates_only_the_owned_child_and_records_it(self):
        child=Child(timeout=True)
        with mock.patch.object(A.subprocess,'Popen',return_value=child):result=self.run_entry(timeout=1)
        self.assertTrue(child.killed)
        self.assertTrue(result['timed_out'])
        self.assertFalse(result['natural_termination'])
        self.assertEqual(result['owned_PID'],child.pid)
        self.assertFalse(result['full_game_ready'])
    def test_changed_runtime_after_child_exit_has_no_success_receipt(self):
        child=Child()
        def wait(timeout):
            (self.image/'boom-runtime.dll').write_bytes(b'changed-runtime')
            return 70
        child.wait=wait
        with mock.patch.object(A.subprocess,'Popen',return_value=child):
            with self.assertRaisesRegex(ValueError,'Artifact digest changed'):self.run_entry()
        self.assertFalse((self.f.output('launch')/'execution.json').exists())
    def test_invalid_timeout_stops_before_any_mutation(self):
        for value in (0,3601,True):
            with self.assertRaisesRegex(ValueError,'Timeout'):self.run_entry(timeout=value)
        self.assert_absent()
    def test_failed_owned_process_receipt_stops_its_child(self):
        child=Child();original=A.R.write_json
        def fail_owned(path,value):
            if Path(path).name=='owned-process.json':raise OSError('fixture receipt write failed')
            return original(path,value)
        with mock.patch.object(A.subprocess,'Popen',return_value=child),mock.patch.object(A.R,'write_json',side_effect=fail_owned):
            with self.assertRaisesRegex(OSError,'receipt write failed'):self.run_entry()
        self.assertTrue(child.killed)
        self.assertFalse((self.f.output('launch')/'execution.json').exists())

if __name__=='__main__':unittest.main(verbosity=2)
