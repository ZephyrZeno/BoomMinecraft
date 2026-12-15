"""Round-trip the ordinary entry fixture and an independent observation on disk."""
from pathlib import Path
import struct
import unittest

import launch_assembly_entry as startup


C = startup.load('processor_entry_check', startup.ROOT / 'scripts/processor-entry-comparison.py')
save = startup.F.save
artifact = C.R.artifact


class ProcessorEntry(unittest.TestCase):
    def setUp(self):
        fixture = startup.Startup()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        self.normal = fixture.launch_with_reports()
        self.run = Path(self.normal['temporary_directory'])
        self.folder = fixture.f.root / 'independent'
        self.project = self.folder / 'project'
        self.obs = self.folder / 'observation'
        self.project.mkdir(parents=True)
        self.obs.mkdir()
        for name, data in {
            C.QUERY.REPORT_FILE: struct.pack('<24I', 0x51504e4a, 2, 96, 3, *([0] * 20)),
            C.SYMBOL.L.REPORT_FILE: struct.pack('<24I', 0x424c4e4a, 1, 96, 64,
                                              *([0] * 15), 1, 0, 0, 0, 0),
            C.SYMBOL.REPORT_FILE: struct.pack('<16I', 0x4d59534a, 1, 64, 64, *([0] * 12)),
        }.items():
            (self.run / name).write_bytes(data)
            self.normal['reports'].append(artifact(self.run / name))
        for name in C.NAMES:
            (self.project / name).write_bytes((self.run / name).read_bytes())
        self.plan = dict(project=str(self.project), temporary_directory=str(self.project))
        for key, source, dest in [('executable', 'entry.exe', 'boom-vm-entry.exe'),
                                  ('runtime', 'boom-runtime.dll', 'boom-runtime.dll')]:
            (self.project / dest).write_bytes((fixture.image / source).read_bytes())
            self.plan[key] = artifact(self.project / dest)
        self.execution = dict(owned_pid=42, exit_code=70, exit_event_seen=True, timed_out=False,
                              error=None, code_or_data_written=False, Context_kind_or_Java_fields_written=False)
        self.owner = dict(pid=42, executable=self.plan['executable'], created_by_this_tool=True,
                          debug_only_this_process=True)
        self.record = dict(verified=True, actual_build=fixture.f.build_ref, actual_PE=fixture.pe, exit_code=70)

    def compare(self):
        save(self.obs / 'owned-process.json', self.owner)
        self.record['execution'] = save(self.obs / 'execution.json', self.execution)
        return C.compare(save(self.run.parent / 'execution.json', self.normal),
                         save(self.folder / 'plan.json', self.plan),
                         save(self.folder / 'verification.json', self.record))

    def test_same_reports_never_prove_game_readiness(self):
        result = self.compare()
        self.assertTrue(result['same_startup_reports'])
        self.assertFalse(result['full_game_ready'])
        self.assertEqual(result['differences'], [])

    def test_same_exit_with_different_symbol_activity(self):
        path = self.project / C.SYMBOL.REPORT_FILE
        report = bytearray(path.read_bytes())
        struct.pack_into('<II', report, 16, 1, 1)
        path.write_bytes(report)
        result = self.compare()
        self.assertFalse(result['same_startup_reports'])
        self.assertEqual(result['differences'], [path.name])

    def test_generated_class_observation_binds_its_final_report(self):
        del self.record['exit_code']
        self.record['final_VM_report'] = artifact(self.project / 'vm-entry-status.bin')
        self.assertTrue(self.compare()['same_startup_reports'])
        self.record['final_VM_report'] = artifact(self.run / 'vm-entry-status.bin')
        with self.assertRaisesRegex(ValueError, 'Different final VM report'):
            self.compare()

    def test_mismatched_execution_exit(self):
        self.execution['exit_code'] = self.record['exit_code'] = 86
        with self.assertRaisesRegex(ValueError, 'Process exit differs'):
            self.compare()

    def test_reject_shared_temp_and_modified_process(self):
        self.plan['temporary_directory'] = str(self.run)
        with self.assertRaisesRegex(ValueError, 'private temporary'):
            self.compare()
        self.plan['temporary_directory'] = str(self.project)
        self.execution['code_or_data_written'] = True
        with self.assertRaisesRegex(ValueError, 'unmodified'):
            self.compare()

    def test_reject_different_executable(self):
        path = self.project / 'boom-vm-entry.exe'
        path.write_bytes(b'another fixture')
        self.owner['executable'] = self.plan['executable'] = artifact(path)
        with self.assertRaisesRegex(ValueError, 'Different observed executable'):
            self.compare()

    def test_reject_missing_duplicate_and_foreign_reports(self):
        ref = self.normal['reports'].pop()
        with self.assertRaisesRegex(ValueError, 'Missing processor'):
            self.compare()
        self.normal['reports'].extend([ref, ref])
        with self.assertRaisesRegex(ValueError, 'Ambiguous'):
            self.compare()
        self.normal['reports'].pop()
        self.normal['reports'][-1] = artifact(self.project / Path(ref['path']).name)
        with self.assertRaisesRegex(ValueError, 'foreign'):
            self.compare()


if __name__ == '__main__':
    unittest.main()
