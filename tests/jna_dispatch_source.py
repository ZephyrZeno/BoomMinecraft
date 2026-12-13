"""Offline checks for JNA's on-load bindings and original Win64 ABI query sites."""
import copy
import importlib.util
from pathlib import Path
import unittest

import windows_file_list_source as listings


spec = importlib.util.spec_from_file_location(
    'test_jna_dispatch_source', Path(__file__).resolve().parents[1] / 'scripts/jna-dispatch-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class Initializer:
    def __init__(self):
        self.members = {2+i: dict(owner=F.OWNER, name=name, descriptor=desc, interface=False)
                        for i, (name, desc) in enumerate(F.ABI)}
        self.body = bytes.fromhex('13 00 01 b8 00 02')
        for i, (name, _) in enumerate(F.SIZES):
            self.members[10+i] = dict(owner=F.OWNER, name=name, descriptor='I')
            self.body += bytes([3+i, 184, 0, 3, 179, 0, 10+i])
        self.body += b'\xb1'

    def symbol(self, index):
        return {'StringUtf16': list(map(ord, '7.0.0'))} if index == 1 else None

    def member(self, index):
        return self.members[index]


class DispatchTests(unittest.TestCase):
    def setUp(self):
        self.raw = Initializer()
        entries = [dict(method=17+i, diagnostic_row=41+i, owner=F.OWNER, name=name,
                        descriptor=desc, access=266, operation=i, class_id=8,
                        loader='vanilla-application', source_id=F.JAR)
                   for i, (name, desc) in enumerate(F.ABI)]
        self.proof = dict(verified=True, caller=8, entries=entries,
                          mirrors=[dict(primitive=i if i < 9 else None) for i in range(21)],
                          methods=list(range(32)), fields=list(range(8)),
                          release=dict(sha256=F.DLL_SHA, size=254464, member=F.PAYLOAD,
                                       version='7.0.0', sizes=[8, 4, 2, 8, 1, 8]))

    def test_all_six_size_fields_and_version(self):
        calls = F.abi_sites(self.raw, self.raw.body, '7.0.0')
        self.assertEqual(calls['getNativeVersion'], [dict(PC=3, CP=2, opcode=184)])
        self.assertEqual([op['PC'] for op in calls['sizeof']], list(range(7, 49, 7)))
        self.assertEqual(F.validate(self.proof), self.proof['entries'])

    def test_mismatched_version_descriptor_or_target(self):
        for index, changes in [(2, dict(descriptor='()I')), (3, dict(interface=True)),
                               (10, dict(name='LONG_SIZE')), (14, dict(owner='other/Native'))]:
            raw = Initializer()
            raw.members[index].update(changes)
            with self.subTest(index=index), self.assertRaises(ValueError):
                F.abi_sites(raw, raw.body, '7.0.0')
        with self.assertRaises(ValueError):
            F.abi_sites(self.raw, self.raw.body, '5.1.0')

    def test_out_of_order_missing_or_extra_size_queries(self):
        code = self.raw.body
        for body in (code[:6] + b'\x04' + code[7:], code[:-8] + b'\xb1', code[:-1] + code[-8:]):
            with self.subTest(body=body), self.assertRaises(ValueError):
                F.abi_sites(self.raw, body, '7.0.0')

    def test_mismatched_release_or_incomplete_bindings(self):
        for key, value in [('sha256', '0'*64), ('size', 254463), ('version', '5.1.0'),
                           ('member', 'jnidispatch.dll'), ('sizes', [8, 8, 4, 8, 1, 16])]:
            proof = copy.deepcopy(self.proof)
            proof['release'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                F.validate(proof)
        for key in ('mirrors', 'methods', 'fields'):
            proof = copy.deepcopy(self.proof)
            proof[key].pop()
            with self.subTest(key=key), self.assertRaises(ValueError):
                F.validate(proof)
        self.proof['mirrors'][0]['primitive'] = None
        with self.assertRaises(ValueError):
            F.validate(self.proof)

    def test_wrong_loader_method_or_diagnostic(self):
        for key, value in [('loader', 'bootstrap'), ('method', 17), ('access', 258),
                           ('diagnostic_row', 41), ('class_id', 9), ('source_id', 'other.jar'),
                           ('owner', 'other/Native'), ('operation', 0), ('descriptor', '()I')]:
            proof = copy.deepcopy(self.proof)
            proof['entries'][1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                F.validate(proof)

    def test_install_preserves_prior_services_and_restores_diagnostics(self):
        fixture = listings.FileListSourceTests()
        fixture.setUp()
        sel = fixture.selection
        sel['selected_runtime_provider_natives']['6'] = dict(family='existing')
        body = fixture.stop + fixture.other
        updated, after, retired, delta = F.install(sel, body, self.proof, {'path': 'qualified'})
        self.assertEqual(F.Z.restore(after, retired), body)
        self.assertEqual(updated['unprovided_diagnostic_symbols'], [])
        self.assertEqual(updated['selected_runtime_provider_natives']['6'], dict(family='existing'))
        self.assertEqual(delta['removed_diagnostic_symbols'], ['boom_m17', 'boom_m18'])
        self.assertEqual(set(sel['selected_runtime_provider_natives']), {'6'})
        for bad in (fixture.stop, body.replace('row42', 'row43'), body+fixture.stop):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                F.install(sel, bad, self.proof, {})


if __name__ == '__main__':
    unittest.main()
