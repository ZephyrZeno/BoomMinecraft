"""Regression checks for the Java 21 assembly management library."""
import copy
import importlib.util
import io
import json
from pathlib import Path
import struct
import unittest
import zipfile


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


B = load('management-library-assembly')
L = load('management-library-linked')
M = B.M


def proof():
    slots = [dict(name=name, index=i, symbol=f'boom_s15_{i}')
             for i, name in zip((1, 2, 3, 4, 5, 6, 7, 9), M.OPTIONAL, strict=True)]
    methods = [dict(operation=i, method=200 + i, class_id=15, name=name, descriptor=d, access=a)
               for i, (name, d, a) in enumerate(M.ENTRIES)]
    return dict(verified=True, vm_options=[], slots=slots, methods=methods, literal=42,
                routes=dict(load=101, unload=102, findBuiltinLib=103),
                kernel=M.A.artifact(M.KERNEL), jimage=M.A.artifact(M.JIMAGE),
                lifecycle=M.A.artifact(M.J.ORIGINAL_KERNEL))


class ManagementSource(unittest.TestCase):
    def test_source_literal_must_exist_exactly_once(self):
        for count in (0, 1, 2):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, 'w') as z:
                rows = [dict(id=10 + i, utf16=list(b'management')) for i in range(count)]
                z.writestr('canonical.jsonl', ''.join(json.dumps(v) + '\n' for v in rows))
            if count == 1:
                self.assertEqual(M.module_literal(stream), 10)
            else:
                with self.assertRaises(ValueError):
                    M.module_literal(stream)

    def test_non_contiguous_flags(self):
        p = proof()
        asm = B.service(p)
        for slot in p['slots']:
            self.assertEqual(asm.count(f" mov BYTE PTR [{slot['symbol']}],dl\n"), 1)
        self.assertNotIn('boom_s15_8', asm)

    def test_wrong_fields_or_source(self):
        p = proof()
        for field, bad in (('symbol', 'boom_s16_1'), ('index', 2), ('name', 'other')):
            q = copy.deepcopy(p)
            q['slots'][0][field] = bad
            with self.subTest(field=field), self.assertRaises(ValueError):
                B.service(q)
        p['kernel'] = p['jimage']
        with self.assertRaises(ValueError):
            B.service(p)

    def test_native_descriptors_and_operations(self):
        p = proof()
        asm = B.native_entries(p)
        for i in range(7):
            self.assertIn(f'boom_trace_method{200+i}', asm)
            self.assertIn(f' mov r9d,{i}\n jmp boom_management_service\n', asm)
        for change in (dict(operation=5), dict(class_id=16), dict(access=1), dict(descriptor='()J')):
            q = copy.deepcopy(p)
            q['methods'][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                B.native_entries(q)

    def test_nonempty_vm_options_are_not_silently_ignored(self):
        p = proof()
        p['vm_options'] = ['-Xms256m']
        with self.assertRaises(ValueError):
            B.service(p)

    def test_name_widths_and_fallback_routing(self):
        asm = B.helpers()
        self.assertIn(' cmp ecx,10\n', asm)
        self.assertIn(' mov r8d,14\n', asm)
        self.assertIn(' mov r8d,57\n', asm)
        self.assertIn(' call boom_native_library_with_jimage_service\n', asm)
        self.assertEqual(B.lifecycle().count(' mov r8d,10\n call mglib_source_name\n'), 2)
        self.assertIn(' mov r8d,14\n call mglib_source_name\n', B.lifecycle())

    def test_main_owner_uses_original_unload(self):
        text = ('EXTERN boom_jimage_library_module:BYTE\n'
                'mj_module_rows QWORD OFFSET boom_jimage_library_module\n'
                'mjp_ready:\n lea rcx,boom_provider_jimage_native_map_pool\n'
                'mju_next_module:\n cmp edi,3\n call boom_m102\n')
        result = B.owner(text, proof())
        self.assertIn(' DWORD 42,4\n QWORD OFFSET boom_jimage_library_module', result)
        self.assertIn(' cmp edi,4\n call boom_m102\n', result)
        with self.assertRaises(ValueError):
            B.owner(result, proof())
        with self.assertRaises(ValueError):
            B.owner(text.replace('m102', 'm101'), proof())


class Image:
    base = 0x140000000

    def __init__(self):
        self.data = bytearray(8192)
        self.frames = []

    def at(self, rva, size):
        return self.data[rva:rva+size]

    def virtual_section(self, rva, size):
        return dict(flags=0x60000000 if 2048 <= rva < len(self.data) else 0x40000000)


class ManagementLinked(unittest.TestCase):
    def setUp(self):
        p = self.p = proof()
        image = self.image = Image()
        names = self.names = {v: 2200 + i * 64 for i, v in enumerate(sorted(L.symbols(p)))}
        names.update(boom_management_library_module=128, boom_management_interface=256,
                     boom_management_library_pool=384, boom_management_epoch=512)
        data, base = image.data, image.base
        struct.pack_into('<4I2Q', data, 384, 0x42494c4e, 1, 1, 64, base+128, 0)
        struct.pack_into('<4IQ2I4Q', data, 128, 0x444f4d42, 1, 4, 0, 0, 0, 0,
                         base+names['boom_management_on_load'], base+6000, base+256, 0)
        struct.pack_into('<4I7Q', data, 256, 0x544d474d, 1, 0x20040000, 0,
                         *(base+6100+32*i for i in range(7)))

        def call(source, target):
            start = names[source]
            image.frames.append((start, start+32, 0))
            struct.pack_into('<Bi', data, start+8, 232, names[target]-start-13)

        call('boom_main_jimage_prepare', 'boom_management_start')
        call('boom_main_jimage_unload_modules', 'boom_m102')
        for i in range(7):
            label = f'boom_m{200+i}'
            call(label, label + '_native')
            n = names[label+'_native']
            struct.pack_into('<3si2sIBi', data, n, b'\x4c\x8d\x05', 256-n-7, b'\x41\xb9', i,
                             233, names['boom_management_service']-n-18)

    def verify(self):
        return L.verify(self.image, self.names, self.p)

    def test_all_operations_reach_management_service(self):
        result = self.verify()
        self.assertEqual([e['operation'] for e in result['entries']], list(range(7)))
        self.assertFalse(result['executed'])

    def test_swapped_or_corrupt_assembly(self):
        n = self.names['boom_m202_native']
        for off in (128, 144, 160, 176, 256, 264, 268, 384, 400, 512, n+3, n+9, n+14,
                    self.names['boom_m204']+9, self.names['boom_main_jimage_prepare']+9,
                    self.names['boom_main_jimage_unload_modules']+9):
            self.image.data[off] ^= 1
            with self.subTest(off=off), self.assertRaises(ValueError):
                self.verify()
            self.image.data[off] ^= 1

    def test_non_executable_function(self):
        struct.pack_into('<Q', self.image.data, 272, self.image.base+128)
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
