"""Source replay and exact PROC deltas for fulfilled diagnostic entries."""
import importlib.util
from pathlib import Path
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts/original-stop-retirement-checks.py'
spec = importlib.util.spec_from_file_location('original_stop_checks', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def ordinary(name, row):
    return (f'PUBLIC {name}\n{name} PROC\n lea rdx,boom_diagnostic_row{row}\n'
            f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{name} ENDP\n')


class Retirement(unittest.TestCase):
    def setUp(self):
        self.names = ['boom_m12', 'boom_m13', 'boom_m14']
        self.rows = [dict(symbol='boom_m' + str(i), UID=i, Java_implementation_supplied=False)
                     for i in (12, 13)]
        self.model = dict(verified=True, diagnostic_only=True, provided_Java_methods=0, rows=self.rows)
        old = ('option casemap:none\n' + M.CTOR.HELPER.read_text('utf8') + '\n' +
               ''.join(map(M.CTOR.stub, self.rows)) + 'END\n')
        new, proof = M.CTOR.retire(old, self.model, self.names[:1])
        self.ctors = dict(role=M.CTOR_BANK, before=old, after=new, proof=proof, parent_model=self.model,
                          remaining_rows=self.rows[1:], code_exports=['boom_m12', 'boom_m14'])
        self.first, self.second = ordinary('boom_m12', 2), ordinary('boom_m13', 3)
        old = self.first + self.second + 'END\n'
        new, proof = M.ORDINARY.retire(old, self.names[:1], factories=set(), allowed_missing=set())
        self.normal = dict(role=M.ORDINARY_BANK, before=old, after=new, proof=proof, code_exports=['boom_m12'])
        self.previous = dict(boom_m12=self.first, boom_m13=self.second)
        self.current = dict(boom_m13=self.second)

    def test_missing_constructor_placeholder_is_not_a_removal(self):
        self.assertEqual(M.qualify(**self.ctors)['removed'], ['boom_m12'])

    def test_exact_ordinary_delta(self):
        self.assertEqual(self.procedures(), {'boom_m12'})

    def test_no_proof_by_inverse_alone(self):
        for case in (self.ctors, self.normal):
            proof = dict(case['proof'], retired=[])
            with self.assertRaises(ValueError):
                M.qualify(**dict(case, proof=proof))

    def test_changed_retained_source(self):
        for case in (self.ctors, self.normal):
            with self.assertRaises(ValueError):
                M.qualify(**dict(case, after=case['after'].replace('boom_m13', 'boom_m15')))

    def test_stale_constructor_model(self):
        with self.assertRaises(ValueError):
            M.qualify(**dict(self.ctors, remaining_rows=[]))

    def test_inconsistent_exports(self):
        for case in (self.ctors, self.normal):
            for exports in ([], ['boom_m14'], ['boom_m12_body'], self.names, ['boom_m12'] * 2):
                with self.subTest(role=case['role'], exports=exports), self.assertRaises(ValueError):
                    M.qualify(**dict(case, code_exports=exports))

    def procedures(self, **changes):
        data = {key: self.normal[key] for key in ('role', 'before', 'after')}
        data.update(previous=self.previous, current=self.current)
        return M.verify_procedures(M.qualify(**self.normal), **dict(data, **changes))

    def test_wrong_assembler_inputs(self):
        for change in (dict(role=M.CTOR_BANK), dict(before=''), dict(after='')):
            with self.assertRaises(ValueError):
                self.procedures(**change)

    def test_other_procedure_changes(self):
        for current in ({}, self.previous, dict(boom_m13='modified'), dict(self.current, boom_m15='extra')):
            with self.assertRaises(ValueError):
                self.procedures(current=current)


if __name__ == '__main__':
    unittest.main()
