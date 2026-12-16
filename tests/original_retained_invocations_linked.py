"""Check calls that share adapters, native declarations and retained receiver tables."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'retained_links', Path(__file__).resolve().parents[1] / 'scripts/original-retained-invocations-linked.py')
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)


class NativeCalls(unittest.TestCase):
    def setUp(self):
        body = bytes.fromhex('2ab6000657 2bb6000657 b1')
        descriptor = '()Ljava/lang/Class;'
        ref = dict(kind='native_declaration', caller_method=5, caller_class=2, opcode=182,
                   constant=6, descriptor=descriptor, resolved_method=23, label='boom_m23')
        self.method = dict(UID=5, Class=2, Code_hex=body.hex(), Code_SHA256=sha256(body).hexdigest(),
                           emitted_PCs=[0, 1, 4, 5, 6, 9, 10], bindings=[ref, ref.copy()])
        self.decl = dict(UID=23, ClassID=4, Class='java/lang/Object', name='getClass',
                         access=0x111, descriptor=descriptor, Code_SHA256=None)
        self.edges = [dict(kind='native', caller=5, PC=pc, opcode=182, constant=6, target=23,
                           defining_class=4, member=dict(owner='java/lang/Object', name='getClass',
                                                          descriptor=descriptor, interface=False))
                      for pc in (1, 6)]
        self.provided = {'boom_m23'}

    def check(self):
        return L.native_calls([self.method], self.edges, {23: self.decl}, self.provided)

    def test_two_uses_of_one_methodref(self):
        self.assertEqual(self.check(), [dict(caller=5, PC=pc, end_PC=pc+3, label='boom_m23')
                                        for pc in (1, 6)])

    def test_reject_nonfinal_or_non_native_target(self):
        for flags in (0x101, 0x119, 0x511, 0x11, 0x110):
            with self.subTest(flags=flags), patch.dict(self.decl, access=flags), self.assertRaises(ValueError):
                self.check()

    def test_reject_declaration_mismatch(self):
        for key, value in [('Class', 'other'), ('ClassID', 6), ('UID', 6), ('name', 'copy'),
                           ('descriptor', '()V'), ('Code_SHA256', 'x')]:
            with self.subTest(key=key), patch.dict(self.decl, {key: value}), self.assertRaises(ValueError):
                self.check()

    def test_reject_missing_or_surplus_binding(self):
        for n in (1, 3):
            refs = [self.method['bindings'][0]] * n
            with self.subTest(n=n), patch.dict(self.method, bindings=refs), self.assertRaises(ValueError):
                self.check()

    def test_reject_moved_or_retargeted_binding(self):
        for key, value in [('caller_method', 6), ('caller_class', 3), ('label', 'boom_m25'),
                           ('constant', 9), ('opcode', 183), ('resolved_method', 25)]:
            with self.subTest(key=key), patch.dict(self.method['bindings'][1], {key: value}), self.assertRaises(ValueError):
                self.check()

    def test_reject_duplicate_position_or_wrong_operand(self):
        for key, value in [('PC', 1), ('PC', 7), ('opcode', 184), ('constant', 3)]:
            with self.subTest(key=key), patch.dict(self.edges[1], {key: value}), self.assertRaises(ValueError):
                self.check()

    def test_reject_stale_method_or_incomplete_pc_sequence(self):
        for key, value in [('Code_SHA256', '0'*64), ('emitted_PCs', [0, 1, 4, 5, 6, 10])]:
            with self.subTest(key=key), patch.dict(self.method, {key: value}), self.assertRaises(ValueError):
                self.check()

    def test_declaration_is_insufficient_without_provider(self):
        self.provided.clear()
        self.assertRaises(ValueError, self.check)


class RetainedTables(unittest.TestCase):
    def setUp(self):
        self.error = dict(receiver=8, target=None, error=2)
        self.table = dict(rows=[dict(receiver=1, target=40, error=0), dict(receiver=3, target=40, error=0),
                                dict(receiver=6, target=41, error=0), self.error.copy()])
        self.groups = {'40': [1, 3], '41': [6]}

    def test_preserve_errors_and_overrides(self):
        for groups in (self.groups, {int(k): v for k, v in self.groups.items()}):
            L.check_receivers(self.table, groups, [self.error])

    def test_reject_omitted_override_or_erroneous_row(self):
        for groups, errors in [({'40': [1, 3]}, [self.error]), (self.groups, []),
                               (self.groups, [dict(self.error, error=3)])]:
            self.assertRaises(ValueError, L.check_receivers, self.table, groups, errors)

    def test_reject_duplicate_or_unresolved_receiver(self):
        for change in [dict(receiver=3), dict(error=4), dict(target=None)]:
            table = deepcopy(self.table)
            table['rows'][2].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                L.check_receivers(table, self.groups, [self.error])

    def test_reject_ambiguous_group_key(self):
        self.groups[40] = self.groups['40']
        self.assertRaises(ValueError, L.check_receivers, self.table, self.groups, [self.error])


if __name__ == '__main__':
    unittest.main()
