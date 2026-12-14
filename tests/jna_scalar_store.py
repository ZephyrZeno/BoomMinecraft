"""Scalar binding evidence, Java wrapper imports and retained receiver stops."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest

from original_ready_batch import B, stop


spec = importlib.util.spec_from_file_location('linked_stores', Path(__file__).resolve().parents[1] /
                                              'scripts/jna-scalar-store-linked.py')
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
F = L.F


class ScalarBinding(unittest.TestCase):
    def setUp(self):
        self.proof = dict(verified=True, class_id=9, pointer_id=7, class_sha256='d', pointer_sha256='a',
                          actual_parent='build', actual_PE='pe', entries=[], calls=[])
        self.machine = dict(verified=True, actual_build='build', actual_PE='pe', complete_COFF_equal=True,
                            units=[], available_imports=['known'], absent_imports=['site'], diagnostic_imports=[])
        self.methods = []
        for i, (suffix, char, size, _) in enumerate(F.TYPES, 1):
            name, desc = 'set' + suffix, f'(L{F.POINTER};JJ{char})V'
            self.proof['entries'].append(dict(method=i, class_id=9, owner=F.J.OWNER, name=name, descriptor=desc,
                access=264, class_sha256='d', loader='vanilla-application', source_id=F.J.JAR, operation=i, width=size))
            edge = dict(PC=7, opcode=184, constant=42, target=i, caller=100+i, defining_class=9, kind='native',
                        member=dict(owner=F.J.OWNER, name=name, descriptor=desc, interface=False))
            signature = f'(J{char})V'
            self.proof['calls'].append(dict(edge=edge, class_id=7, descriptor=signature, Code_SHA256='c'))
            self.methods.append(dict(UID=100+i, Class=7, Class_SHA256='a', Code_SHA256='c',
                                     descriptor=signature, name=name))
            self.machine['units'].append(dict(UID=100+i, imports=[f'boom_m{i}']))
            self.machine['absent_imports'].append(f'boom_m{i}')
        self.selected = dict(selected_runtime_provider_natives=F.providers(self.proof, 'receipt'))
        self.source = F.project(self.proof)
        self.unit = dict(role='JNA-scalar-store', complete_COFF_equal=True, object='obj',
                         assembly=dict(digest=dict(sha256=sha256(self.source.encode()).hexdigest())),
                         exports=[F.SERVICE, F.REPORT] + [f'boom_m{i}' + suffix for i in range(1, 8)
                                                         for suffix in ('', '_native')])

    def resolve(self):
        return L.resolve(self.machine, self.methods, self.source, self.selected, self.proof, 'receipt', self.unit)

    def test_partial_resolution_keeps_dispatch_unresolved(self):
        before = deepcopy(self.machine)
        result = self.resolve()
        self.assertEqual(self.machine, before)
        self.assertFalse(result['all_imports_resolved'])
        self.assertEqual(result['absent_imports'], ['site'])
        self.assertEqual(result['available_imports'], sorted(['known'] + [f'boom_m{i}' for i in range(1, 8)]))

    def test_native_abi_is_fixed(self):
        for k, v in [('width', 4), ('operation', 5), ('descriptor', '(JJ)V'), ('owner', F.POINTER),
                     ('class_id', 7), ('access', 265), ('method', 101)]:
            bad = deepcopy(self.proof)
            bad['entries'][0][k] = v
            with self.subTest(field=k), self.assertRaises(ValueError):
                F.project(bad)

    def test_original_wrapper_signature_and_pc(self):
        for field, v in [('opcode', 182), ('PC', 5), ('target', 5), ('constant', 0), ('kind', 'selected')]:
            bad = deepcopy(self.proof)
            bad['calls'][0]['edge'][field] = v
            with self.subTest(field=field), self.assertRaises(ValueError):
                F.validate(bad)

    def test_requires_prior_binary_and_verified_object(self):
        for target, key, value in [(self.machine, 'actual_build', 'stale'), (self.machine, 'actual_PE', 'other'),
                                   (self.unit, 'complete_COFF_equal', False), (self.unit, 'exports', []),
                                   (self.methods[1], 'Code_SHA256', 'other'), (self.machine, 'diagnostic_imports', ['x']),
                                   (self.selected, 'selected_runtime_provider_natives', {}),
                                   (self.machine, 'available_imports', ['boom_m2'])]:
            old, target[key] = target[key], value
            with self.subTest(field=key), self.assertRaises(ValueError):
                self.resolve()
            target[key] = old

    def test_rejects_foreign_caller(self):
        self.machine['units'][0]['imports'].append('boom_m3')
        with self.assertRaisesRegex(ValueError, 'wrapper object'):
            self.resolve()

    def test_rejects_stale_assembly(self):
        self.source += '\n'
        with self.assertRaisesRegex(ValueError, 'object'):
            self.resolve()

    def test_counts_follow_the_abi(self):
        data = struct.pack('<16I', 0x53534e4a, 1, 64, 7, *range(1, 9), 0, 0, 0, 0)
        self.assertEqual(F.decode(data), dict(completed=dict(setByte=1, setShort=2, setChar=3, setInt=4, setLong=5,
                                                            setFloat=6, setDouble=7), rejected=8))
        for invalid in (data[1:], data + b'x', bytes(64), data[:-1] + b'x'):
            with self.assertRaises(ValueError):
                F.decode(invalid)

    def test_shutdown_report_cannot_duplicate(self):
        template = (' lea rcx,jil_report_name\n lea rdx,boom_jna_invoke_long_report\n mov r8d,64\n'
                    ' call WriteFile\n cmp eax,64\n call boom_main_jimage_write_report\nEND\n')
        output = F.project_entry(template)
        self.assertEqual(output.count(' call WriteFile\n'), 2)
        self.assertIn(' lea rdx,' + F.REPORT, output)
        for bad in (output, template.replace('64', '32'), template + template):
            with self.assertRaises(ValueError):
                F.project_entry(bad)


class RetainedDiagnostics(unittest.TestCase):
    def setUp(self):
        self.methods = [dict(UID=8, Class=2, name='x', descriptor='()V')]
        tables = {'6': dict(id=6, diagnostic=None, rows=[dict(receiver=3, target=8, error=0)])}
        self.selection = dict(selected_methods={'8': dict(class_id=2, name='x', descriptor='()V')},
                              selected_dispatch_tables=tables)
        self.delta = dict(removed_diagnostic_symbols=[], source_map_additions={})
        self.machine = dict(actual_build='build', diagnostic_replacements_required=['boom_m8'])
        self.incoming = dict(verified=True, actual_parent='build', execution_inferred=False, tables=deepcopy(tables),
                             targets=[dict(receiver=3, table=6, target=8)])
        self.bank = stop(8) + 'boom_diagnostic_row8 DWORD 8,1,2,8,0,0\n'

    def check_stops(self):
        return B._retained_replacements(self.selection, self.delta, self.machine,
                                        self.methods, self.bank, self.incoming)

    def test_retained_override(self):
        self.assertEqual(self.check_stops(), ['boom_m8'])

    def test_identity_must_match_exactly_once(self):
        old = self.bank
        for v in (old.replace('8,1,2', '8,2,2'), old.replace('8,1,2', '8,1,3'), old + old,
                  old + old.splitlines(True)[-1], stop(8), old.replace(' lea rdx', ' nop\n lea rdx')):
            self.bank = v
            with self.assertRaises(ValueError):
                self.check_stops()

    def test_reject_new_table(self):
        self.delta['source_map_additions']['selected_dispatch_tables'] = self.incoming['tables']
        with self.assertRaises(ValueError):
            self.check_stops()

    def test_wrong_receiver_or_source(self):
        for target, field, value in [(self.incoming, 'actual_parent', 'old'), (self.incoming, 'targets', []),
                                     (self.incoming, 'execution_inferred', True),
                                     (self.incoming['targets'][0], 'receiver', 4),
                                     (self.methods[0], 'descriptor', '(J)V'),
                                     (self.incoming['tables']['6'], 'diagnostic', 12)]:
            old, target[field] = target[field], value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check_stops()
            target[field] = old


if __name__ == '__main__':
    unittest.main()
