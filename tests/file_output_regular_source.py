"""Offline checks for the private open wrapper and both file providers."""
import importlib.util
from pathlib import Path
import unittest

import windows_file_list_source as listings


spec = importlib.util.spec_from_file_location(
    'regular_output_source', Path(__file__).resolve().parents[1] / 'scripts/file-output-regular-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class RegularOutputTests(unittest.TestCase):
    def setUp(self):
        self.raw = listings.Wrapper()
        self.raw.body = bytes.fromhex('b80001 3e 2a 2b 1c b60002 b1')
        self.raw.target.update(owner=F.W.OWNER, name='open0', descriptor=F.DESC)
        self.method = dict(name='open', descriptor=F.DESC, access=2)
        self.proof = dict(verified=True, native=dict(self.raw.target, method=17, class_id=8,
                                                   access=258, operation=2, diagnostic_row=41))

    def test_private_wrapper(self):
        site, _ = F.call_site(self.raw, self.method)
        self.assertEqual(site, dict(PC=7, CP=2, opcode=182))
        for change in (dict(name='open0'), dict(descriptor='(I)V'), dict(access=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                F.call_site(self.raw, dict(self.method, **change))

    def test_append_argument_cannot_be_replaced_with_a_constant(self):
        self.raw.body = self.raw.body.replace(b'\x1c', b'\x03')
        with self.assertRaises(ValueError):
            F.call_site(self.raw, self.method)

    def test_wrong_member_blocked(self):
        for change in (dict(name='open'), dict(owner=F.W.FD), dict(interface=True), dict(descriptor='()V')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                raw = listings.Wrapper()
                raw.body = self.raw.body
                raw.target = dict(self.raw.target, **change)
                F.call_site(raw, self.method)

    def test_only_open_diagnostic_replaced(self):
        f = listings.FileListSourceTests()
        f.setUp()
        f.selection['selected_runtime_provider_natives'] = {'1': {'operation': 0}, '2': {'operation': 1}}
        sel, remaining, retired, delta = F.install(f.selection, f.stop + f.other, self.proof, {})
        self.assertEqual(remaining, f.other)
        self.assertEqual(F.Z.restore(remaining, retired), f.stop + f.other)
        self.assertEqual(delta['removed_diagnostic_symbols'], ['boom_m17'])
        self.assertEqual([x['operation'] for x in sel['selected_runtime_provider_natives'].values()], [0, 1, 2])
        with self.assertRaises(ValueError):
            F.install(sel, remaining, self.proof, {})

    def test_projection_preserves_the_standard_path(self):
        original = 'option casemap:none\n' + F.STANDARD.read_text('utf8') + '\nEND\n'
        output = F.project_output(original, self.proof)
        for op in ('call GetStdHandle', 'call WriteFile', 'call boom_file_output_write_owned',
                   'call boom_file_output_open_owned', 'PUBLIC boom_m17_native'):
            self.assertEqual(output.count(op), 1)
        with self.assertRaises(ValueError):
            F.project_output(output, self.proof)
        with self.assertRaises(ValueError):
            F.project_output(original.replace(' jne fos_std_unsupported', ' jmp fos_std_unsupported'), self.proof)

    def test_wrong_operation_blocked(self):
        for change in (dict(owner='x'), dict(name='open'), dict(operation=0), dict(access=257)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                F.validate_native(dict(self.proof, native=dict(self.proof['native'], **change)))

    def test_reject_missing_or_ambiguous_anchors(self):
        for previous in ('', 'start\nstart\n', 'start\nafter\n'):
            with self.subTest(previous=previous), self.assertRaises(ValueError):
                F.apply_edits(previous, [('start\n', 'after\n')])
        with self.assertRaises(ValueError):
            F.project_shared('option casemap:none\nEND\n')


if __name__ == '__main__':
    unittest.main()
