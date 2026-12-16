"""Metadata appended by named-class writers must survive exactly one stack pass."""
from types import SimpleNamespace
import unittest

import java_stack_budget as fixtures


M = fixtures.load('retained-stack-metadata')


class Metadata(unittest.TestCase):
    def setUp(self):
        self.header = b'.const\n DWORD 5\n.code\n'
        self.change = b'.const\n DWORD 6\n QWORD OFFSET extra\n.code\n'
        self.before = self.header + fixtures.METHOD
        self.guarded, self.policy = M.SOURCE.project(self.before, 1)
        self.updated = self.guarded.replace(self.header, self.change)

    def test_multiple_procedures_and_line_endings(self):
        for nl in (b'\n', b'\r\n'):
            with self.subTest(nl=nl):
                code = fixtures.METHOD + fixtures.LAMBDA
                old = (self.header + code).replace(b'\n', nl)
                new = (self.change + code).replace(b'\n', nl)
                guarded, policy = M.SOURCE.project(old, 2)
                updated, expected = M.SOURCE.project(new, 2)
                raw, measured = M.project(old, guarded, updated, policy)
                self.assertEqual((raw, measured), (new, expected))
                self.assertNotIn(M.SOURCE.HELPER, raw)
                self.assertEqual(M.SOURCE.project(raw, 2), (updated, expected))

    def test_reject_wrong_source_or_policy(self):
        for code, policy in [(self.before + b'\n', self.policy),
                             (self.before, dict(self.policy, fast_depth=12))]:
            with self.subTest(policy=policy), self.assertRaisesRegex(ValueError, 'projection'):
                M.project(code, self.guarded, self.updated, policy)

    def test_reject_modified_code_and_missing_or_extra_declaration(self):
        for candidate in (self.updated.replace(b'call boom_trace_enter', b'nop'),
                          self.updated.replace(M.SOURCE.DECLARATION, b''),
                          M.SOURCE.DECLARATION + b'\n' + self.updated,
                          b'new_entry PROC\n ret\nnew_entry ENDP\n' + self.updated,
                          self.guarded):
            with self.subTest(candidate=candidate[:40]), self.assertRaises(ValueError):
                M.project(self.before, self.guarded, candidate, self.policy)

    def configure(self):
        batch = fixtures.Batch()
        batch.setUp()
        self.files = {'original': batch.method, 'linked': b'linked', 'raw.asm': self.before,
                      'linked.asm': self.guarded, 'new.asm': self.updated, 'repeat.asm': self.updated}
        plan = M.STACK.assemble(['original'], self.files.__getitem__, lambda i, r: self.before, batch.pair)
        self.files[plan['objects'][0]] = self.files['linked']
        self.owner = dict(role='methods', raw_object='original', raw_assembly='raw.asm',
                          object=plan['objects'][0], assembly='linked.asm')
        self.plan = dict(plan, raw_objects=['original'], verified=True)
        self.candidate = dict(role='methods', previous=self.owner['object'], original_assembly='linked.asm',
                              assembly='new.asm', canonical_assembly='repeat.asm', complete_COFF_equal=True)

    def checked(self, ref):
        return SimpleNamespace(read_bytes=lambda: self.files[ref])

    def test_recover_raw_slot(self):
        self.configure()
        raw, record = M.recover(self, self.owner, self.candidate, self.plan)
        self.assertEqual(raw, self.change + fixtures.METHOD)
        self.assertEqual(record['previous'], 'original')
        self.assertEqual(record['index'], 0)
        self.assertEqual(record['old_policy'], self.policy)
        self.assertEqual(record['policy']['sites'], 1)

    def test_reject_wrong_predecessor_or_role(self):
        self.configure()
        for key, value in [('role', 'other'), ('previous', 'original'), ('complete_COFF_equal', False),
                           ('original_assembly', 'raw.asm')]:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'predecessor'):
                M.recover(self, self.owner, dict(self.candidate, **{key: value}), self.plan)

    def test_reject_different_pair_or_wrong_inventory(self):
        self.configure()
        self.files['repeat.asm'] += b'\n'
        with self.assertRaisesRegex(ValueError, 'Paired'):
            M.recover(self, self.owner, self.candidate, self.plan)
        self.files['original'] = fixtures.Batch.obj(b'\x90')
        with self.assertRaisesRegex(ValueError, 'method count'):
            M.recover(self, self.owner, self.candidate, self.plan)


if __name__ == '__main__':
    unittest.main()
