"""Check the native ABI and the path from Memory bounds checks to Pointer imports."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('jna-array-transfer')
L = load('jna-scalar-store-linked')


class ArrayBinding(unittest.TestCase):
    def setUp(self):
        self.proof = dict(verified=True, class_id=9, pointer_id=7, class_sha256='d', pointer_sha256='a',
                          actual_parent='build', actual_PE='pe', entries=[], calls=[])
        self.machine = dict(verified=True, actual_build='build', actual_PE='pe', complete_COFF_equal=True,
                            units=[], available_imports=['known'], absent_imports=[], diagnostic_imports=[])
        self.methods = []
        self.intake = dict(original_method_roots=[], calls=[])
        for i, (name, tail, size, _) in enumerate(F.SIGNATURES, 1):
            desc = f'(Lcom/sun/jna/Pointer;JJ{tail})V'
            signature = f'(J{tail})V'
            self.proof['entries'].append(dict(method=i, class_id=9, owner=F.J.OWNER, name=name, descriptor=desc,
                access=264, class_sha256='d', loader='vanilla-application', source_id=F.J.JAR, operation=i, width=size))
            edge = dict(PC=11, opcode=184, constant=42, target=i, caller=100+i, defining_class=9, kind='native',
                        member=dict(owner=F.J.OWNER, name=name, descriptor=desc, interface=False))
            self.proof['calls'].append(dict(edge=edge, class_id=7, descriptor=signature, Code_SHA256='c'))
            self.methods.append(dict(UID=100+i, Class=7, Class_SHA256='a', Code_SHA256='c',
                                     descriptor=signature, name=name))
            self.machine['units'].append(dict(UID=100+i, imports=[f'boom_m{i}']))
            self.machine['absent_imports'].append(f'boom_m{i}')
            self.intake['original_method_roots'].append(dict(Class=F.MEMORY, name=name, descriptor=signature,
                UID=200+i, Code_SHA256='wrapper', origin=dict(loader='vanilla-application', source_id=F.J.JAR)))
            self.intake['calls'].extend([
                dict(caller=200+i, opcode=182, kind='virtual-dispatch', PC=9,
                     member=dict(owner=F.MEMORY, name='boundsCheck', descriptor='(JJ)V', interface=False)),
                dict(caller=200+i, opcode=183, kind='original-code', PC=17, target=100+i,
                     direct_superclass=7, defining_class=7,
                     member=dict(owner=F.STORE.POINTER, name=name, descriptor=signature, interface=False))])
        self.proof['wrappers'] = F.wrappers(self.proof, self.intake)
        self.selected = dict(selected_runtime_provider_natives=F.providers(self.proof, 'receipt'))
        self.source = F.project(self.proof)
        self.unit = dict(role=F.ROLE, complete_COFF_equal=True, object='obj',
                         assembly=dict(digest=dict(sha256=sha256(self.source.encode()).hexdigest())),
                         exports=[F.SERVICE, F.REPORT] + [f'boom_m{i}' + suffix for i in range(1, 15)
                                                         for suffix in ('', '_native')])

    def resolve(self):
        return L.resolve(self.machine, self.methods, self.source, self.selected, self.proof,
                         'receipt', self.unit, provider=F)

    def test_overloads_follow_windows_widths(self):
        self.assertEqual([(n, t, w) for n, t, w, _ in F.SIGNATURES],
                         [(op, '[' + letter + 'II', width) for op in ('read', 'write')
                          for letter, width in zip('BSCIJFD', [1, 2, 2, 4, 8, 4, 8])])
        self.assertIn('EXTERN boom_heap_contains:PROC', self.source)
        self.assertIn('EXTERN boom_heap_ptr:QWORD', self.source)
        self.assertEqual(self.source.count('PUBLIC boom_m'), 14)

    def test_preserves_original_imports(self):
        before = deepcopy(self.machine)
        result = self.resolve()
        self.assertEqual(before, self.machine)
        self.assertTrue(result['all_imports_resolved'])
        self.assertEqual(result['array_transfer_object'], 'obj')
        self.assertEqual(result['available_imports'], sorted(['known'] + before['absent_imports']))
        self.machine['absent_imports'].append('another_import')
        self.assertEqual(self.resolve()['absent_imports'], ['another_import'])

    def test_rejects_mismatched_native_overload(self):
        for k, v in [('name', 'write'), ('width', 4), ('operation', 2), ('method', 101),
                     ('descriptor', '(Lcom/sun/jna/Pointer;JJ[Ljava/lang/Object;II)V')]:
            bad = deepcopy(self.proof)
            bad['entries'][0][k] = v
            with self.subTest(field=k), self.assertRaises(ValueError):
                F.project(bad)

    def test_rejects_modified_pointer_invocation(self):
        for key, value in [('PC', 7), ('opcode', 183), ('target', 2), ('kind', 'virtual-dispatch')]:
            bad = deepcopy(self.proof)
            bad['calls'][0]['edge'][key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                F.validate(bad)

    def test_requires_original_memory_class(self):
        for key, value in [('source_id', 'other'), ('loader', 'other')]:
            bad = deepcopy(self.intake)
            bad['original_method_roots'][0]['origin'][key] = value
            with self.assertRaises(ValueError):
                F.wrappers(self.proof, bad)

    def test_requires_earlier_bounds_check_and_direct_pointer_call(self):
        for index, key, value in [(0, 'PC', 17), (0, 'opcode', 183), (0, 'kind', 'original-code'),
                                  (1, 'target', 102), (1, 'direct_superclass', 9), (1, 'opcode', 182)]:
            bad = deepcopy(self.intake)
            bad['calls'][index][key] = value
            with self.subTest(index=index, field=key), self.assertRaises(ValueError):
                F.wrappers(self.proof, bad)
        self.intake['calls'].pop(0)
        with self.assertRaises(ValueError):
            F.wrappers(self.proof, self.intake)

    def test_rejects_aliased_or_reordered_wrappers(self):
        for k, v in [('UID', 202), ('pointer_method', 102), ('bounds_PC', -1), ('call_PC', 9)]:
            bad = deepcopy(self.proof)
            bad['wrappers'][0][k] = v
            with self.subTest(field=k), self.assertRaises(ValueError):
                F.validate(bad)

    def test_rejects_stale_or_incomplete_bindings(self):
        for target, key, value in [(self.machine, 'actual_PE', 'stale'), (self.unit, 'role', L.F.ROLE),
                                   (self.unit, 'complete_COFF_equal', False), (self.unit, 'exports', []),
                                   (self.methods[3], 'Code_SHA256', 'other'), (self.machine, 'diagnostic_imports', ['x']),
                                   (self.selected, 'selected_runtime_provider_natives', {})]:
            old, target[key] = target[key], value
            with self.subTest(field=key), self.assertRaises(ValueError):
                self.resolve()
            target[key] = old

    def test_rejects_duplicate_caller(self):
        self.machine['units'][0]['imports'].append('boom_m2')
        with self.assertRaisesRegex(ValueError, 'wrapper object'):
            self.resolve()

    def test_counts_and_bytes_follow_the_abi(self):
        data = struct.pack('<20I2Q', 0x54414e4a, 1, 96, 14, *range(1, 16), 0, 2**33, 2**34)
        self.assertEqual(F.decode(data), dict(read=dict(zip('BSCIJFD', range(1, 8))),
                                              write=dict(zip('BSCIJFD', range(8, 15))),
                                              rejected=15, read_bytes=2**33, write_bytes=2**34))

    def test_rejects_dirty_padding_and_unattributed_bytes(self):
        data = struct.pack('<20I2Q', 0x54414e4a, 1, 96, 14, *([0] * 18))
        self.assertEqual(F.decode(data), F.empty_report())
        for bad in (data[1:], data + b'x', bytes(96), *(data[:i] + b'x' + data[i+1:] for i in (76, 80, 88))):
            with self.assertRaises(ValueError):
                F.decode(bad)

    def test_shutdown_report_uses_its_own_size(self):
        template = (' lea rcx,jstore_report_name\n lea rdx,boom_jna_scalar_store_report\n mov r8d,64\n'
                    ' call WriteFile\n cmp eax,64\n call boom_main_jimage_write_report\nEND\n')
        output = F.project_entry(template)
        self.assertEqual(output.count(' call WriteFile\n'), 2)
        self.assertEqual(output.count(',96\n'), 2)
        self.assertEqual(output.count(',64\n'), 2)
        self.assertIn(' lea rdx,' + F.REPORT, output)
        for bad in (output, template.replace('64', '32'), template + template):
            with self.assertRaises(ValueError):
                F.project_entry(bad)


if __name__ == '__main__':
    unittest.main()
