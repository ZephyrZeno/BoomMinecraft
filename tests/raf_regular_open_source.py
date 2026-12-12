"""Check the reversible regular-open change against the full Context32 kernel."""
from pathlib import Path
import importlib.util
import unittest


path = Path(__file__).resolve().parents[1]/'scripts/raf-regular-open-source.py'
spec = importlib.util.spec_from_file_location('test_raf_regular_source', path)
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class OpenTests(unittest.TestCase):
    def setUp(self):
        self.raw = F.C.KERNEL.read_text('utf8')
        self.kernel, self.context = F.C.project(self.raw)
        self.old = 'option casemap:none\n'+self.kernel+'\nEND\n'

    def test_two_reversible_steps(self):
        invoked = F.project(self.old)
        self.assertEqual(F.restore(invoked), self.old)
        self.assertEqual(F.C.restore(F.restore(invoked), self.context),
                         self.old.replace(self.kernel, self.raw))
        self.assertEqual(invoked.count(' call boom_raf_open_regular\n'), 1)
        self.assertEqual(invoked.count(' cmp QWORD PTR [rbx+16],0\n'),
                         self.old.count(' cmp QWORD PTR [rbx+16],0\n'))

    def test_reject_stale_or_duplicated_provider(self):
        for source in (self.old.replace(self.kernel, self.raw), self.kernel+self.old,
                       F.project(self.old), self.old[:-4]):
            with self.assertRaises(ValueError):
                F.project(source)

    def test_require_exact_mode_and_open(self):
        for old, new in F.EDITS:
            with self.assertRaises(ValueError):
                F.project(self.old.replace(old, old+' nop\n'))
            with self.assertRaises(ValueError):
                F.restore(F.project(self.old).replace(new, old))

    def test_require_preserved_pending_guard(self):
        changed = F.project(self.old).replace('cmp QWORD PTR [rbx+16],0', 'cmp QWORD PTR [rbx+24],0', 1)
        with self.assertRaises(ValueError):
            F.restore(changed)

    def test_require_exact_disposition_and_flags(self):
        for line in ('mov eax,4', 'mov edx,0C0000000h', 'or r8d,080000000h', 'mov r8d,3'):
            with self.assertRaises(ValueError):
                F.restore(F.project(self.old).replace(line, 'nop'))


if __name__ == '__main__':
    unittest.main()
