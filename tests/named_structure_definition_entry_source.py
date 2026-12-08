import importlib.util
from pathlib import Path
import unittest


path = Path(__file__).with_name('named_structure_definition_entry.py')
spec = importlib.util.spec_from_file_location('named_structure_entry_fixture', path)
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)


class EntryProjectionTests(unittest.TestCase):
    def setUp(self):
        self.original = 'option casemap:none\n.code\n call boom_vm_call_game_main\n test eax,eax\n ret\nEND\n'

    def test_exact_whole_inverse_and_saved_original_return(self):
        text, proof = T.project_entry(self.original)
        self.assertEqual(text.replace(proof['after'], proof['before'], 1).replace(proof['imports'], '', 1), self.original)
        self.assertTrue(proof['original_game_return_preserved'])
        self.assertFalse(proof['original_Context_writes'])
        self.assertEqual(proof['definition_helper_calls'], 0)
        self.assertEqual(text.count('call boom_vm_call_game_main'), 1)

    def test_wrong_entry_and_duplicate_calls_fail(self):
        with self.assertRaises(ValueError): T.project_entry(self.original.replace('test eax,eax', 'test rax,rax'))
        with self.assertRaises(ValueError): T.project_entry(self.original.replace(' ret\n', ' call boom_vm_call_game_main\n test eax,eax\n ret\n'))

    def test_read_only_observer_calls_only_report_file_APIs(self):
        rows = [dict(class_id=i, name_id=n) for i, n in zip([116048, 5222, 4761, 4770], [53589, 32435, 32200, 32201])]
        text = T.assembly(rows)
        calls = [line.strip() for line in text.splitlines() if line.strip().startswith('call ')]
        self.assertEqual(calls, ['call CreateFileW', 'call WriteFile', 'call CloseHandle'])
        self.assertIn('mov DWORD PTR [rbx+8],192', text)
        self.assertIn('mov rax,QWORD PTR [r10+116048*8]', text)
        self.assertNotIn('mov DWORD PTR [r10', text)
        self.assertNotIn('mov QWORD PTR [r10', text)

    def test_other_Class_inventory_fails(self):
        with self.assertRaises(ValueError): T.assembly([dict(class_id=1, name_id=2)])


if __name__ == '__main__':
    unittest.main()
