"""Read runtime imports from the image and check the linker's symbol map."""
import struct
import unittest

from management_library import load


M = load('runtime-imports-linked')


class Image:
    def __init__(self):
        self.directories = {1: (32, 60)}
        self.data = bytearray(512)
        self.iats = dict(boom_call=192, boom_direct=200)
        self.flags = 0x60000000
        struct.pack_into('<5I', self.data, 32, 0, 0, 0, 96, 136)
        struct.pack_into('<5I', self.data, 52, 160, 0, 0, 112, 192)
        struct.pack_into('16s16s', self.data, 96, b'KERNEL32.dll', b'BOOM-runtime.DLL')
        for pos in (160, 192):
            struct.pack_into('<3Q', self.data, pos, 224, 240, 0)
        struct.pack_into('<H14sH14s', self.data, 224, 0, b'boom_call', 1, b'boom_direct')
        struct.pack_into('<2si', self.data, 288, b'\xff\x25', 192 - 294)

    def at(self, pos, size):
        if pos < 0 or pos + size > len(self.data):
            raise ValueError('Unmapped section')
        return bytes(self.data[pos:pos + size])

    def offset(self, pos):
        return pos

    def virtual_section(self, pos, size):
        return dict(flags=self.flags)


class RuntimeImports(unittest.TestCase):
    def setUp(self):
        self.image = Image()
        self.exports = set(self.image.iats)
        self.symbols = dict(boom_call=288, __imp_boom_call=192, __imp_boom_direct=200)

    def verify(self):
        return M.verify(self.image, self.exports, self.symbols, required=['boom_call'])

    def test_discovers_both_kinds_of_imports_even_if_only_one_required(self):
        result = self.verify()
        self.assertEqual(result, dict(boom_call=dict(module=M.DLL, iat=192, thunk=288),
                                      boom_direct=dict(module=M.DLL, iat=200, thunk=None)))
        del self.symbols['__imp_boom_call']
        self.assertEqual(self.verify(), result)

    def test_lookup_may_share_the_iat(self):
        struct.pack_into('<I', self.image.data, 52, 0)
        self.assertEqual(self.verify()['boom_call']['iat'], 192)

    def test_missing_or_wrong_direct_symbol(self):
        del self.symbols['__imp_boom_direct']
        self.assertRaises(ValueError, self.verify)
        self.symbols['__imp_boom_direct'] = 192
        self.assertRaises(ValueError, self.verify)

    def test_thunk_cannot_hide_wrong_slot_or_be_writable(self):
        self.symbols['__imp_boom_call'] = 200
        self.assertRaises(ValueError, self.verify)
        self.symbols['__imp_boom_call'] = 192
        self.image.flags |= 0x80000000
        self.assertRaises(ValueError, self.verify)

    def test_changed_module_lookup_iat_opcode_or_displacement(self):
        for pos in (112, 160, 192, 288, 290):
            with self.subTest(pos=pos):
                self.image.data[pos] ^= 1
                self.assertRaises(ValueError, self.verify)
                self.image.data[pos] ^= 1

    def test_ordinal_duplicate_and_unterminated_imports(self):
        for value in (1 << 63, 224):
            for pos in (168, 200):
                struct.pack_into('<Q', self.image.data, pos, value)
            self.assertRaises(ValueError, self.verify)
        self.image = Image()
        self.image.directories[1] = (32, 40)
        self.assertRaises(ValueError, self.verify)

    def test_missing_export_and_missing_required_import(self):
        self.assertRaises(ValueError, M.verify, self.image, self.exports, self.symbols, required=['absent'])
        self.exports.remove('boom_direct')
        self.assertRaises(ValueError, self.verify)
