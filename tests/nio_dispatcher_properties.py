"""Check Win64 file dispatcher property selection and generated native targets."""
from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from management_library import load


D = load('nio-dispatcher-properties')


class DispatcherProperties(unittest.TestCase):
    def setUp(self):
        self.code = bytes(15) + bytes.fromhex('b80001 b30002 b80003 b30004 b1')
        self.refs = [None]
        self.fields = [dict(name='other', descriptor='I', access=26, constant_value=0)] * 4
        self.methods = []
        for i, (name, kind, field) in enumerate(D.PROPERTIES):
            self.refs.append(dict(owner=D.OWNER, name=name, descriptor='()' + kind, interface=False))
            self.refs.append(dict(owner=D.OWNER, name=field, descriptor=kind))
            self.fields.append(dict(name=field, descriptor=kind, access=26, constant_value=None))
            self.methods.append(dict(method=42 + i, class_id=30, class_sha256='a' * 64,
                                     loader='bootstrap', source_id='jdk:java.base', owner=D.OWNER,
                                     name=name, descriptor='()' + kind, access=264, caller=49, PC=15 + 6 * i,
                                     constant=1 + 2 * i, diagnostic_row=200 + i, field=field, field_index=4 + i,
                                     service=D.SERVICE, operation=i))
        self.raw = SimpleNamespace(member=self.refs.__getitem__, fields=self.fields)
        self.proof = dict(verified=True, methods=self.methods)

    def test_field_indices_and_call_sites(self):
        self.assertEqual(D.initializer(self.raw, self.code), [(15, 1, 4), (21, 3, 5)])
        self.assertTrue({'boom_s30_4', 'boom_s30_5', 'boom_m49_body'} <= D.symbols(self.proof))

    def test_calls_match_their_declared_field(self):
        self.refs[2], self.refs[4] = self.refs[4], self.refs[2]
        self.assertRaises(ValueError, D.initializer, self.raw, self.code)

    def test_require_static_nonconstant_field(self):
        for change in [dict(constant_value=0), dict(access=18), dict(descriptor='I')]:
            with patch.dict(self.fields[4], change), self.assertRaises(ValueError):
                D.initializer(self.raw, self.code)

    def test_reject_incomplete_sequence(self):
        for code in [self.code[18:], self.code[:-1], self.code.replace(b'\xb8', b'\xb6')]:
            self.assertRaises(ValueError, D.initializer, self.raw, code)

    def test_distinct_slots_and_methods(self):
        for key in ('method', 'constant', 'diagnostic_row', 'field_index', 'PC'):
            with patch.dict(self.methods[1], {key: self.methods[0][key]}), self.assertRaises(ValueError):
                D.checked(self.proof)

    def test_wrong_owner_or_source(self):
        for key, value in [('class_id', 6), ('owner', 'Other'), ('class_sha256', 'b' * 64),
                           ('source_id', 'user'), ('loader', 'application')]:
            with patch.dict(self.methods[0], {key: value}), self.assertRaises(ValueError):
                D.checked(self.proof)

    def test_wrong_service_or_native_abi(self):
        for key, value in [('operation', 1), ('descriptor', '()I'), ('access', 8), ('service', 'other')]:
            with patch.dict(self.methods[0], {key: value}), self.assertRaises(ValueError):
                D.adapter_unit(self.proof)

    def test_win64_query_and_adapters(self):
        prior = deepcopy(self.proof)
        asm = D.adapter_unit(self.proof)
        self.assertEqual(prior, self.proof)
        self.assertEqual(asm.count('call GetSystemInfo'), 1)
        self.assertEqual(asm.count('call boom_class_ensure32'), 2)
        for i in range(2):
            self.assertIn(f'mov r9d,{i}\n jmp {D.SERVICE}', asm)
