"""Portable validation of the Java declarations, fixed library table and owner ABI."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'test_system_image', Path(__file__).resolve().parents[1]/'scripts/jna-system-library-linked.py')
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
F = L.F


class SystemLibrary(unittest.TestCase):
    def setUp(self):
        entries = [dict(method=30+i, class_id=7, owner=F.J.OWNER, name=name, descriptor=desc,
                        loader='vanilla-application', source_id=F.J.JAR, class_sha256='b'*64, access=264,
                        operation=6+i, diagnostic_row=None if i else 88)
                   for i, (name, desc) in enumerate(F.DECLARATIONS)]
        modules = [dict(path=f'com/sun/jna/platform/win32/{owner}.class', name=name, original=name.upper())
                   for owner, name in F.MODULES]
        self.proof = dict(verified=True, entries=entries, modules=modules, observed_method=30,
                          class_id=7, class_sha256='b'*64)
        self.words = [0x424c4e4a, 1, 96, 64, 2, 2, 0, 2, 0, 0, 0, 0, 2, 1, 0xffffffff,
                      0xffffffff, 8, 0, 0, 1, 0, 0, 12, 0]

    def test_records(self):
        rows = list(F.records())
        self.assertEqual(len(rows), len({name for _, name in F.MODULES}))
        for (_, name), (stem, size, *units) in zip(F.MODULES, rows, strict=True):
            self.assertTrue(name.isascii() and name.islower())
            self.assertEqual(len(units), 20)
            self.assertEqual(''.join(map(chr, units[:stem])), name)
            self.assertEqual(''.join(map(chr, units[:size])), name if '.' in name else name + '.dll')
            self.assertEqual(units[size:], [0] * (20-size))

    def test_bindings(self):
        F.validate(self.proof)
        for key, value in dict(operation=6, access=265, descriptor='(J)J', source_id='other',
                               loader='bootstrap', owner='other', class_id=9, class_sha256='a'*64,
                               diagnostic_row=77, method=30).items():
            proof = deepcopy(self.proof)
            proof['entries'][1][key] = value
            self.assertRaises(ValueError, F.validate, proof)

    def test_renamed_or_reordered_dll(self):
        for key in ('path', 'original', 'name'):
            proof = deepcopy(self.proof)
            proof['modules'][0][key] = '..\\other.dll'
            self.assertRaises(ValueError, F.validate, proof)
        self.proof['modules'].reverse()
        self.assertRaises(ValueError, F.validate, self.proof)

    def test_projection(self):
        kernels = (*F.J.KERNELS, F.M.IDS.KERNEL, F.M.KERNEL)
        prior = 'option casemap:none\n' + ''.join(p.read_text('utf8') for p in kernels) + '\nEND\n'
        out = F.project(prior, self.proof)
        for i in range(2):
            self.assertEqual(out.count(f'boom_m{30+i}_native PROC\n'), 1)
            self.assertIn(f'mov r9d,{i+6}\n jmp {F.SERVICE}', out)
        self.assertEqual(out.count('call LoadLibraryExW\n'), 1)
        self.assertRaises(ValueError, F.project, out, self.proof)
        self.assertRaises(ValueError, F.project, 'option casemap:none\nEND\n', self.proof)

    def test_install_only_open_retirement(self):
        original = dict(unprovided_diagnostic_symbols=['boom_m2', 'boom_m30'],
                        selected_runtime_provider_natives={}, selected_methods={})
        retired = dict(retired=[dict(symbol='boom_m30', row=88)])
        installed = F.install(original, self.proof, 'binding', retired)
        self.assertEqual(installed['unprovided_diagnostic_symbols'], ['boom_m2'])
        self.assertEqual(set(installed['selected_runtime_provider_natives']), {'30', '31'})
        self.assertFalse(original['selected_runtime_provider_natives'])
        retired['retired'][0]['row'] = 17
        self.assertRaises(ValueError, F.install, original, self.proof, 'binding', retired)

    def test_shutdown_order(self):
        lines = [' call boom_provider_threads_close', 'vpe_native_owners_clear:',
                 'vpe_current_heap_teardown_ready:', 'vpe_native_memory_report_done:', 'END', '']
        source = '\n'.join(lines)
        projected = F.project_entry(source)
        self.assertLess(projected.index(lines[0]), projected.index(' call ' + F.DRAIN))
        self.assertLess(projected.index(' call ' + F.DRAIN), projected.index(lines[2]))
        self.assertLess(projected.index(lines[3]), projected.index(' lea rdx,' + F.REPORT))
        self.assertRaises(ValueError, F.project_entry, projected)
        lines[1], lines[2] = lines[2], lines[1]
        self.assertRaises(ValueError, F.project_entry, '\n'.join(lines))

    def test_report(self):
        data = struct.pack('<24I', *self.words)
        report = F.decode(data)
        self.assertEqual(report['first_module'], 'kernel32')
        self.assertEqual(report['last_module'], '<process>')
        self.assertEqual(report['drained'], 2)
        self.assertRaises(ValueError, F.decode, data[:-1])

    def test_invalid_report(self):
        for index, value in ((0, 8), (1, 2), (2, 48), (3, 63), (4, 1), (5, 3), (7, 1),
                             (11, 1), (12, 65), (13, 0xfffffffe), (15, len(F.MODULES)+1)):
            words = self.words.copy()
            words[index] = value
            self.assertRaises(ValueError, F.decode, struct.pack('<24I', *words))


if __name__ == '__main__':
    unittest.main()
