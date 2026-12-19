"""Thread.holdsLock source identity, diagnostic retirement and Win64 routing."""
from hashlib import sha256
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from management_library import load


T = load('thread-holds-lock-source')


def original(name, cid, uid):
    blob = name.encode()
    origin = dict(loader='bootstrap', source_id='jdk:java.base', java_class_major=65,
                  sha256=sha256(blob).hexdigest())
    return dict(name=name, id=cid, access=33, method_ids=[uid], origin=origin), blob


class HoldsLockSource(unittest.TestCase):
    def setUp(self):
        self.declaration = original(T.OWNER, 30, 42)
        self.caller = original('sample/Caller', 31, 49)
        self.method = dict(name=T.NAME, descriptor=T.DESC, access=0x109)
        self.member = dict(owner=T.OWNER, name=T.NAME, descriptor=T.DESC, interface=False)
        self.native = SimpleNamespace(name=T.OWNER, access=33, methods=[self.method], code=lambda _: None)
        self.bytecode = bytes.fromhex('2a b80066 57 2a b80066 ac')
        self.host = SimpleNamespace(name='sample/Caller', access=33, methods=[{}],
                                    member=lambda cp: self.member if cp == 102 else None,
                                    code=lambda _: dict(bytes=self.bytecode))
        self.binding = dict(label='boom_m42', kind='native_declaration', caller_class=31, caller_method=49,
                            constant=102, opcode=184, resolved_method=42, descriptor=T.DESC, implemented=False)
        self.request = dict(kind='method', symbol='boom_m42', class_id=30, binding=self.binding,
                            source_sha256=self.declaration[0]['origin']['sha256'],
                            method=dict(id=42, name=T.NAME, descriptor=T.DESC, code_sha256=None,
                                        stage='declaration', assembly_emitted=False, assembly_unit=None))
        self.selection = dict.fromkeys(T.A.IDENTITIES, 'stable')
        self.selection.update(unprovided_diagnostic_symbols=['boom_m42', 'boom_m43'],
                              selected_methods={}, selected_classes=[], selected_function_sha256={},
                              selected_runtime_provider_natives={})
        self.trace = 'boom_trace_method42 DWORD 42,32\n QWORD OFFSET boom_t30\n DWORD 0,30\n QWORD 0\n'
        self.diag = ('boom_diagnostic_row200 DWORD 200,2,30,42,29,184\n'
                     'PUBLIC boom_m42\nboom_m42 PROC\n lea rdx,boom_diagnostic_row200\n'
                     ' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\nboom_m42 ENDP\n')

    def qualify(self):
        with patch.object(T.I, 'Source', side_effect=[self.native, self.host]):
            return T.qualify(self.declaration, self.caller, self.request, self.selection, self.trace, self.diag)

    def test_local_constant_pool_and_multiple_calls(self):
        proof = self.qualify()
        self.assertEqual((proof['constant'], proof['diagnostic_constant']), (102, 29))
        self.assertEqual(proof['PCs'], [1, 6])
        self.assertFalse(proof['execution_inferred'])

    def test_native_must_be_original_static_declaration(self):
        for change in [dict(access=0x101), dict(name='other'), dict(descriptor='()Z')]:
            with patch.dict(self.method, change), self.assertRaises(ValueError):
                self.qualify()
        self.native.code = lambda _: dict(bytes=b'\xb1')
        self.assertRaises(ValueError, self.qualify)

    def test_class_origins_are_locked(self):
        for key in ('source_id', 'loader', 'java_class_major'):
            with patch.dict(self.declaration[0]['origin'], {key: 'different'}), self.assertRaises(ValueError):
                self.qualify()
        for cls, _ in (self.declaration, self.caller):
            for change in [dict(generated=True), dict(sha256='0' * 64)]:
                with patch.dict(cls['origin'], change), self.assertRaises(ValueError):
                    self.qualify()

    def test_require_invokestatic_at_caller(self):
        for key, value in [('constant', 29), ('opcode', 182), ('caller_class', 30), ('caller_method', 42),
                           ('resolved_method', 43), ('implemented', True)]:
            with patch.dict(self.binding, {key: value}), self.assertRaises(ValueError):
                self.qualify()
        for key, value in [('owner', 'Other'), ('descriptor', '(I)Z'), ('interface', True)]:
            with patch.dict(self.member, {key: value}), self.assertRaises(ValueError):
                self.qualify()
        self.bytecode = bytes.fromhex('2a b8001d ac')
        self.assertRaises(ValueError, self.qualify)

    def test_unique_trace_and_diagnostic(self):
        for changed in ['', self.diag * 2, self.diag.replace('30,42', '30,43'), self.diag.replace('184', '182')]:
            with patch.object(self, 'diag', changed), self.assertRaises(ValueError):
                self.qualify()
        for changed in ['', self.trace * 2, self.trace.replace(',32', ',64')]:
            with patch.object(self, 'trace', changed), self.assertRaises(ValueError):
                self.qualify()

    def test_cannot_override_selected_method_or_provider(self):
        for key in ('selected_runtime_provider_natives', 'selected_methods'):
            with patch.dict(self.selection[key], {'42': {}}), self.assertRaises(ValueError):
                self.qualify()

    def test_only_requested_stub_is_retired(self):
        proof = self.qualify()
        current, text, undo, delta = T.install(self.selection, self.diag, proof, 'receipt')
        self.assertEqual(current['unprovided_diagnostic_symbols'], ['boom_m43'])
        self.assertEqual(self.selection['unprovided_diagnostic_symbols'], ['boom_m42', 'boom_m43'])
        self.assertEqual(T.Z.restore(text, undo), self.diag)
        self.assertEqual(delta['new_method_ids'], [])
        self.assertEqual(current['selected_runtime_provider_natives']['42']['qualified_Source'], 'receipt')
        self.assertRaises(ValueError, T.install, current, text, proof, 'receipt')
        self.assertRaises(ValueError, T.install, self.selection, self.diag, dict(proof, diagnostic_row=201), 'x')

    def test_adapter_rejects_different_monitor_contract(self):
        proof = self.qualify()
        for key, value in [('operation', 1), ('monitor_abi', 2), ('platform_threads_only', False),
                           ('service', 'other'), ('constant', 65536), ('PCs', [5, 5]), ('caller', 42)]:
            with patch.dict(proof, {key: value}), self.assertRaises(ValueError):
                T.adapter_unit(proof)
        self.assertTrue({'boom_m42', 'boom_m42_native', 'boom_class30', 'boom_trace_method42',
                         'GetCurrentThreadId', T.POOL, T.SERVICE} <= T.symbols(proof))
        self.assertIn('call boom_m42_native', T.adapter_unit(proof))
        self.assertRaises(ValueError, T.verify, None, {}, proof)
