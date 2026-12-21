"""Guard restoration and lexical metadata boundaries for generated Java classes."""
from hashlib import sha256
import unittest

from java_stack_budget import METHOD, LAMBDA
from management_library import load

A = load('member-assembly-inputs')


class MemberAssemblyTests(unittest.TestCase):
    def setUp(self):
        self.raw = b'.const\n DWORD 1\n.code\n' + METHOD + LAMBDA
        self.before, self.policy = A.STACK.project(self.raw, 2)
        self.after = self.before.replace(b' DWORD 1\n', b' DWORD 2,3\n')

    def test_rebase_data_and_keep_both_registers(self):
        data, policy = A.before_guards(self.raw, self.before, self.after, self.policy)
        self.assertEqual(data, self.raw.replace(b' DWORD 1\n', b' DWORD 2,3\n'))
        self.assertEqual(A.STACK.project(data, 2), (self.after, policy))
        self.assertEqual(policy['registers'], dict(rcx=1, rbx=1))

    def test_preserve_procedure_before_first_frame(self):
        original = b'.const\n DWORD 7\n.code\nf PROC\n ret\nf ENDP\n' + METHOD
        before, policy = A.STACK.project(original, 1)
        after = before.replace(b'DWORD 7', b'DWORD 9')
        data, _ = A.before_guards(original, before, after, policy)
        self.assertEqual(data, original.replace(b'DWORD 7', b'DWORD 9'))
        self.assertRaises(ValueError, A.before_guards, original, before,
                          after.replace(b'f PROC\n ret', b'f PROC\n nop\n ret'), policy)

    def test_reject_body_changes_and_new_procedures(self):
        for after in (self.before, self.after + b'\n', self.after.replace(b'push rbx', b'push rcx'),
                      b'injected PROC\n ret\ninjected ENDP\n' + self.after):
            self.assertRaises(ValueError, A.before_guards, self.raw, self.before, after, self.policy)

    def test_incorrect_policy_or_old_source(self):
        self.assertRaises(ValueError, A.before_guards, self.raw + b'\n', self.before, self.after, self.policy)
        self.assertRaises(ValueError, A.before_guards, self.raw, self.before, self.after,
                          dict(self.policy, projected_sha256='0' * 64))

    @staticmethod
    def fixture(role):
        name, magic, label, empty = A.LEXICAL[role]
        header = f'{name} DWORD {magic},1,9,32\n{label} LABEL BYTE\n'.encode()
        end = b'.code\nEND\n'
        prefix = header.replace(b',9,', b',11,') + empty * 9
        expected = prefix + empty * 2 + end
        receipt = dict(plan=dict(role=role, exact_complete_source_inverse=True), rows=2,
                       append_offset=len(prefix), length=len(expected), sha256=sha256(expected).hexdigest())
        ns = dict(old_type_capacity=9, type_capacity=11,
                  new_normal_additions=[dict(type_id=9), dict(type_id=10)])
        return header + empty * 9 + end, ns, receipt, expected

    def test_both_lexical_layouts_and_header_growth(self):
        for role in A.LEXICAL:
            old, ns, receipt, expected = self.fixture(role)
            self.assertEqual(A.lexical(role, old, ns, receipt), expected)

    def test_lexical_range_and_receipt_are_binding(self):
        for role in A.LEXICAL:
            old, ns, receipt, _ = self.fixture(role)
            for invalid in (dict(receipt, append_offset=1), dict(receipt, length=1),
                            dict(receipt, sha256='0' * 64), dict(receipt, rows=3)):
                self.assertRaises(ValueError, A.lexical, role, old, ns, invalid)
            ns['new_normal_additions'].reverse()
            self.assertRaises(ValueError, A.lexical, role, old, ns, receipt)

    def test_unknown_layout_rejected(self):
        self.assertRaises(ValueError, A.materialize, 'class', b'', {})
