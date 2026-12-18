"""Reject wrong IOUtil calls, file layout and Win64 service assignments."""
from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from management_library import load


LINK = load('nio-io-util-linked')
B = LINK.B


class NioInitialization(unittest.TestCase):
    def setUp(self):
        # Keep the real PCs of the tail after the JDK 21 library-loading prologue.
        self.code = bytes(34) + bytes.fromhex('b80001 b80002 b30003 b80004 b30005 b1')
        self.refs = [None] + [dict(owner=B.OWNER, name=n, descriptor=d) for n, d in (
            ('initIDs', '()V'), ('iovMax', '()I'), ('IOV_MAX', 'I'),
            ('writevMax', '()J'), ('WRITEV_MAX', 'J'))]
        self.raw = SimpleNamespace(member=self.refs.__getitem__, fields=[
            dict(name=n, descriptor=d, access=24) for n, d in [('IOV_MAX', 'I'), ('WRITEV_MAX', 'J')]])
        self.methods = [dict(method=48 + i, owner=B.OWNER, name=n, descriptor=d, operation=op,
                             service=service, PC=pc, diagnostic_row=70 + i, constant=cp, access=264,
                             caller=47, class_id=7, loader='bootstrap', source_id='jdk:java.base',
                             class_sha256='f' * 64)
                        for i, ((n, d, service, op), (pc, cp)) in enumerate(zip(
                            B.METHODS, [(34, 1), (37, 2), (43, 4)], strict=True))]
        self.fields = [dict(name=n, descriptor=d, width=w, offset=off)
                       for (n, d, _, w, _), off in zip(B.FIELDS, [32, 24, 37], strict=True)]
        self.proof = dict(verified=True, methods=self.methods, descriptor=dict(class_id=5, fields=self.fields))

    def test_calls_and_stores(self):
        self.assertEqual(B.initializer(self.raw, self.code), [(34, 1), (37, 2), (43, 4)])

    def test_wrong_member(self):
        for index, change in [(1, {'name': 'other'}), (2, {'descriptor': '()J'}),
                              (4, {'interface': True}), (5, {'owner': 'some/Other'})]:
            with patch.dict(self.refs[index], change), self.assertRaises(ValueError):
                B.initializer(self.raw, self.code)

    def test_wrong_static_store(self):
        with patch.dict(self.raw.fields[0], access=8), self.assertRaises(ValueError):
            B.initializer(self.raw, self.code)
        for code in [self.code.replace(b'\xb3', b'\xb5'), self.code[37:], self.code[:-1]]:
            self.assertRaises(ValueError, B.initializer, self.raw, code)

    def test_assembly_service_selection(self):
        before = deepcopy(self.proof)
        asm = B.adapter_unit(self.proof)
        self.assertEqual(before, self.proof)
        self.assertEqual(asm.count('call boom_class_ensure32'), 3)
        self.assertIn('mov r9d,2\n jmp ' + B.REGISTER, asm)
        self.assertEqual(asm.count('jmp ' + B.LIMITS), 2)
        self.assertTrue({'boom_s7_0', 'boom_s7_1', 'boom_m47_body', 'boom_layout5'} <= LINK.symbols(self.proof))

    def test_misrouted_service(self):
        for key, value in [('operation', 0), ('service', B.LIMITS), ('name', 'writevMax'),
                           ('access', 0x100), ('descriptor', '()I')]:
            with patch.dict(self.methods[0], {key: value}), self.assertRaises(ValueError):
                B.adapter_unit(self.proof)

    def test_aliased_or_missing_declarations(self):
        for field in ('method', 'diagnostic_row', 'PC', 'constant'):
            with patch.dict(self.methods[0], {field: self.methods[1][field]}), self.assertRaises(ValueError):
                B.checked(self.proof)
        self.methods.pop()
        self.assertRaises(ValueError, B.checked, self.proof)

    def test_descriptor_bounds_and_width(self):
        for key, value in [('offset', 24), ('offset', 2**32), ('offset', 33), ('offset', -4), ('width', 8)]:
            with patch.dict(self.fields[0], {key: value}), self.assertRaises(ValueError):
                B.checked(self.proof)

    def test_caller_and_source_identity(self):
        for key, value in [('class_id', 8), ('class_sha256', '0' * 64), ('caller', 56),
                           ('source_id', 'other'), ('loader', 'application')]:
            with patch.dict(self.methods[1], {key: value}), self.assertRaises(ValueError):
                LINK.symbols(self.proof)
