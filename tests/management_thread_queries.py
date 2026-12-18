"""Win64 thread status source and byte-level dispatch checks."""
import copy
import struct
import unittest

from management_library import Image, load, proof


T = load('management-thread-queries')


def queries():
    methods = [dict(method=300 + op, operation=op, handler=handler, name=name, mask=mask,
                    owner=T.M.VM, class_id=15, descriptor='()Z', access=0x101)
               for op, name, handler, mask in T.operations()]
    return dict(verified=True, management=proof(), methods=methods)


class ThreadQueries(unittest.TestCase):
    def test_optional_masks(self):
        self.assertEqual([(op, mask) for op, _, _, mask in T.operations()], [(7, 2), (8, 12), (9, 64)])
        asm = T.service(proof())
        self.assertIn(' cmp edi,9\n ja mgv_bad\n', asm)
        for _, _, handler, mask in T.operations():
            self.assertIn(' QWORD OFFSET ' + handler + '\n', asm)
            self.assertIn(f'{handler} PROC\n mov eax,DWORD PTR [{T.ENABLED}]\n'
                          f' and eax,DWORD PTR [boom_management_interface+12]\n test eax,{mask}\n', asm)

    def test_sparse_selection_preserves_operations(self):
        p = queries()
        p['methods'] = p['methods'][1:]
        base = T.B.native_entries(p['management'])
        asm = T.adapter_unit(p)
        self.assertNotIn('boom_m307', asm)
        self.assertNotIn('boom_m200', asm)
        for uid, op in ((308, 8), (309, 9)):
            self.assertIn(f'boom_m{uid}_native PROC', asm)
            self.assertIn(f' mov r9d,{op}\n jmp boom_management_service', asm)
            self.assertNotIn(f'boom_m{uid}', base)

    def test_provider_keeps_the_library_chain(self):
        p = queries()
        old = T.B.service(p['management'])
        self.assertEqual(T.provider('prefix\n' + old + 'tail', p), 'prefix\n' + T.service(p['management']) + 'tail')
        for text in (old + old, old.replace(' cmp edi,6', ' cmp edi,8')):
            self.assertRaises(ValueError, T.provider, text, p)

    def test_invalid_abi(self):
        for key, value in [('owner', 'unknown'), ('method', 200), ('operation', 7), ('mask', 2),
                           ('access', 0x109), ('class_id', 19), ('descriptor', '()I')]:
            p = queries()
            p['methods'][1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                T.adapter_unit(p)
        for order in ([], [0, 0], [1, 0]):
            p = queries()
            p['methods'] = [copy.deepcopy(p['methods'][i]) for i in order]
            self.assertRaises(ValueError, T.adapter_unit, p)


class ThreadImage(Image):
    def virtual_section(self, rva, size):
        if rva == 512:
            return dict(flags=0xc0000000)
        return super().virtual_section(rva, size)


class LinkedThreadQueries(unittest.TestCase):
    def setUp(self):
        self.p = queries()
        self.image = ThreadImage()
        self.names = {T.M.POOL: 128, T.ENABLED: 512, 'boom_management_service': 2100}
        data = self.image.data
        struct.pack_into('<4I', data, 128, 0x544d474d, 1, 0x20040000, 0)
        data[2100:2109] = bytes.fromhex('83ff09 7704 ff54f810')
        self.image.frames.append((2100, 2110, 0))
        for i, row in enumerate(self.p['methods']):
            op, mask = row['operation'], row['mask']
            start, entry, native = 2500 + 64*i, 3000 + 64*i, 4000 + 64*i
            label = 'boom_m' + str(row['method'])
            self.names.update({row['handler']: start, label: entry, label + '_native': native})
            struct.pack_into('<Q', data, 144 + 8*op, self.image.base + start)
            struct.pack_into('<2si2siBI7s', data, start, b'\x8b\x05', 512-start-6, b'\x23\x05',
                             140-start-12, 169, mask, bytes.fromhex('0f95c0 0fb6c0 c3'))
            struct.pack_into('<Bi', data, entry, 232, native-entry-5)
            self.image.frames.append((entry, entry+10, 0))
            struct.pack_into('<3si2sIBi', data, native, b'\x4c\x8d\x05', 128-native-7, b'\x41\xb9',
                             op, 233, 2100-native-18)

    def check(self):
        return T.verify(self.image, self.names, self.p)

    def test_linked_operation_order(self):
        result = self.check()
        self.assertEqual([(r['uid'], r['operation']) for r in result['entries']], [(307, 7), (308, 8), (309, 9)])
        self.assertFalse(result['execution_inferred'])

    def test_changed_state_handler_or_adapter_is_rejected(self):
        for offset in (140, 200, 208, 216, 512, 2102, 2105, 2502, 2508, 2513, 2518, 2577,
                       2641, 3001, 4003, 4009, 4014, 4073, 4137):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.image.data[offset] ^= 1
                self.check()
            self.image.data[offset] ^= 1

    def test_state_must_be_writable_and_separate_from_capabilities(self):
        self.image.virtual_section = Image().virtual_section
        self.assertRaises(ValueError, self.check)
