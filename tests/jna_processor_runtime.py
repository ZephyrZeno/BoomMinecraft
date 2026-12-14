"""Release bindings, assembly projection and quiescent processor reports."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest

import jna_processor_query_source as query


spec = importlib.util.spec_from_file_location(
    'last_error', Path(__file__).resolve().parents[1] / 'scripts/jna-last-error-source.py')
E = importlib.util.module_from_spec(spec)
spec.loader.exec_module(E)
K, Q = E.K, E.K.Q


class ProcessorRuntime(unittest.TestCase):
    def setUp(self):
        fixture = query.ProcessorQuery()
        fixture.setUp()
        self.prior = fixture.prior
        calls = []
        for cp, pc, name, descriptor in ((3, 38, Q.API, Q.SIGNATURE), (4, 49, 'GetLastError', '()I')):
            calls.append(dict(label=f'boom_batch_call_22_{cp}_185', target=cp+10, table=cp, PC=pc, opcode=185,
                              constant=cp, member=dict(owner=E.F.KERNEL32, name=name, descriptor=descriptor, interface=True)))
        self.binding = dict(verified=True, original_native_binding_retained=True, native=self.prior['entries'][0],
                            samples=[fixture.calls, deepcopy(fixture.calls)], request=fixture.calls[-1],
                            memory=dict(class_id=7, address=8, size=16, class_sha256='a'*64),
                            helper=dict(name=Q.METHOD, descriptor=Q.DESCRIPTOR, class_id=22),
                            retry=dict(retry=16, success=73, query=38, get_last_error=49, error=122), calls=calls)
        row = dict(method=92, owner=E.J.OWNER, loader='vanilla-application', source_id=E.J.JAR, class_id=89,
                   name='getLastError', descriptor='()I', access=265, operation=11, diagnostic_row=31)
        self.error = dict(verified=True, original_declaration=True, jar=dict(digest=dict(sha256=E.J.JAR_SHA)),
                          entries=[row], callers=[dict(UID=93+i, PC=0, constant=3, opcode=184, member=E.MEMBER,
                          descriptor=d, name='invoke', class_id=35,
                          code_sha256=sha256(bytes.fromhex('b80003b80004b0')).hexdigest())
                          for i, d in enumerate(E.DESCRIPTORS)])

    def test_requires_both_calls_and_independent_agreement(self):
        self.assertEqual(K.validate(self.binding, self.prior), 7)
        for path, value in [(('memory', 'class_id'), 6), (('memory', 'address'), 0), (('retry', 'error'), 0),
                            (('calls', 0, 'table'), 4), (('calls', 1, 'member', 'descriptor'), '()J'),
                            (('samples', 1, 3, 'relation'), 0), (('calls', 0, 'opcode'), 184)]:
            changed = deepcopy(self.binding)
            cursor = changed
            for key in path[:-1]:
                cursor = cursor[key]
            cursor[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                K.validate(changed, self.prior)

    def test_projection_keeps_version_and_reader_checks(self):
        layout = self.prior['layout']
        owner = 'option casemap:none\nEXTERN GetLastError:PROC\n call jsym_wait\n mov jsl_stopping,1\n jmp jsl_drain_done\n'
        owner += ''.join(f'JII_{k} TEXTEQU <boom_layout{v}>\n' for k, v in layout['classes'].items())
        owner += ''.join(f'JII_{k} EQU {v}\n' for k, v in layout['offsets'].items())
        owner += f"JII_ARGS TEXTEQU <boom_t{layout['args']}>\n" + E.F.KERNEL.read_text('utf8') + 'END\n'
        base = K.project(owner, self.binding, self.prior)
        code = E.project(base, self.error)
        for target in ['VerifyVersionInfoW', Q.API, 'jpq_drain', 'jsym_wait']:
            self.assertEqual(code.count(f' call {target}\n'), 1)
        self.assertIn(' inc jsl_busy\n JPQ_DISPATCH\n', code)
        self.assertIn('jpq_direct_reads DWORD 0', code)
        self.assertIn('boom_m92_native PROC', code)
        self.assertRaises(ValueError, E.project, code, self.error)
        self.assertRaises(ValueError, K.project, base, self.binding, self.prior)
        for anchor in ('JII_BYTES EQU 16', ' call jsym_wait\n', ' mov jsl_stopping,1\n', ' inc jsl_busy\n'):
            self.assertRaises(ValueError, K.project, owner.replace(anchor, ''), self.binding, self.prior)

    def test_only_the_expected_native_is_replaced(self):
        before = dict(selected_methods={}, selected_runtime_provider_natives={'90': self.binding['native']},
                      unprovided_diagnostic_symbols=['boom_m92', 'boom_m97'])
        retired = dict(verified=True, retired=[dict(symbol='boom_m92', row=31)])
        after = E.install(before, self.error, 'reference', retired)
        self.assertEqual(after['unprovided_diagnostic_symbols'], ['boom_m97'])
        self.assertEqual(after['selected_runtime_provider_natives']['90'], self.binding['native'])
        self.assertNotIn('92', before['selected_runtime_provider_natives'])
        self.assertRaises(ValueError, E.install, after, self.error, 'reference', retired)
        for key, value in [('descriptor', '()J'), ('operation', 10), ('access', 264), ('diagnostic_row', 2)]:
            altered = deepcopy(self.error)
            altered['entries'][0][key] = value
            self.assertRaises(ValueError, E.install, before, altered, 'ref', retired)
        self.error['callers'][0]['PC'] = 33
        self.assertRaises(ValueError, E.validate, self.error)

    def test_versioned_report_and_repeated_getter(self):
        words = [0x51504e4a, 2, 96, 3, 4, 4, 0, 0, 0, 1, 1, 1, 0, 2, 1, 64, 64, 64, 1, 0, 122, 1, 1, 2]
        report = E.decode(struct.pack('<24I', *words))
        self.assertEqual((report['success'], report['direct_reads'], report['required']), (1, 2, 64))
        for index, value in [(0, 0), (1, 1), (4, 5), (9, 0), (10, 2), (11, 0), (15, 1), (17, 65),
                             (19, 122), (21, 0), (22, 2), (23, 3)]:
            changed = words.copy()
            changed[index] = value
            with self.subTest(index=index), self.assertRaises(ValueError):
                E.decode(struct.pack('<24I', *changed))
        self.assertRaises(ValueError, E.decode, b'')
        self.assertRaises(ValueError, K.decode, struct.pack('<24I', *words))

    def test_small_buffer_must_update_length(self):
        words = [0x51504e4a, 1, 96, 2, 1, 1, 0, 0, 0, 1, 0, 1, 0, 0, 1, 32, 1, 32, 0, 122, 0, 1, 1, 0]
        self.assertEqual(K.decode(struct.pack('<24I', *words))['last_output'], 32)
        for index, value in [(15, 1), (17, 1), (19, 0), (20, 122), (23, 1)]:
            changed = words.copy()
            changed[index] = value
            self.assertRaises(ValueError, K.decode, struct.pack('<24I', *changed))
