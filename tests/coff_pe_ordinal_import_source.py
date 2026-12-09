"""Independent COFF short-import and PE64 ordinal/thunk fixtures."""
from pathlib import Path
import importlib.util
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('ordinal_import_tests', ROOT/'scripts/coff-pe-ordinal-import-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


def archive(symbol='gethostname', dll='WS2_32.dll', ordinal=57, machine=0x8664, bits=0):
    strings = symbol.encode() + b'\0' + dll.encode() + b'\0'
    body = struct.pack('<4H2I2H',0,0xffff,0,machine,0,len(strings),ordinal,bits) + strings
    header = b'object/         ' + b'0           ' + b'0     ' + b'0     ' + b'100666  '
    header += str(len(body)).encode().ljust(10) + b'`\n'
    assert len(header) == 60
    return b'!<arch>\n' + header + body + (b'\n' if len(body)&1 else b'')


class Image:
    def __init__(self, dll='ws2_32.DLL', ordinal=57):
        self.data = bytearray(2048)
        self.directories = [(0,0),(0x200,40)]
        self.iats = {}
        self.data[0x100:0x100+len(dll)+1] = dll.encode() + b'\0'
        struct.pack_into('<5I',self.data,0x200,0x300,0,0,0x100,0x320)
        self.value = (1<<63) | ordinal
        struct.pack_into('<Q',self.data,0x300,self.value)
        struct.pack_into('<Q',self.data,0x320,self.value)
        self.data[0x400:0x406] = b'\xff\x25' + struct.pack('<i',0x320-0x406)

    def at(self, rva, length):
        if not (0 <= rva <= len(self.data)-length):
            raise ValueError('Fixture RVA outside image')
        return bytes(self.data[rva:rva+length])


class OrdinalImportTests(unittest.TestCase):
    def test_exact_library_dll_ordinal_and_thunk(self):
        image = Image()
        before = bytes(image.data)
        proof = F.bind(image,archive(),'gethostname',[0x400,0x400])
        self.assertEqual(image.iats['gethostname'],0x320)
        self.assertEqual(proof['member']['ordinal'],57)
        self.assertEqual(bytes(image.data),before)
        self.assertFalse(proof['image_bytes_modified'])

    def test_symbol_name_and_dll_are_not_inferred_from_map(self):
        for blob in [archive(symbol='other'),archive(dll='other.dll')]:
            with self.subTest(blob=blob), self.assertRaises(ValueError):
                F.bind(Image(),blob,'gethostname',[0x400])

    def test_named_hint_is_not_an_ordinal(self):
        with self.assertRaisesRegex(ValueError,'by ordinal'):
            F.bind(Image(),archive(bits=4),'gethostname',[0x400])

    def test_wrong_machine_and_reserved_bits(self):
        for blob in [archive(machine=0x14c),archive(bits=32),archive(bits=1)]:
            with self.subTest(blob=blob), self.assertRaises(ValueError):
                F.bind(Image(),blob,'gethostname',[0x400])

    def test_actual_ordinal_mismatch(self):
        with self.assertRaisesRegex(ValueError,'ordinal IAT'):
            F.bind(Image(ordinal=58),archive(),'gethostname',[0x400])

    def test_actual_iat_cell_mismatch(self):
        image = Image()
        struct.pack_into('<Q',image.data,0x320,(1<<63)|58)
        with self.assertRaisesRegex(ValueError,'IAT cell'):
            F.bind(image,archive(),'gethostname',[0x400])

    def test_thunk_displacement_and_opcode(self):
        for value in [b'\xff\x25'+struct.pack('<i',1),b'\x90'*6]:
            image = Image()
            image.data[0x400:0x406] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError,'FF25'):
                F.bind(image,archive(),'gethostname',[0x400])

    def test_duplicate_library_symbol(self):
        blob = archive()
        with self.assertRaisesRegex(ValueError,'Unique requested'):
            F.bind(Image(),blob+blob[8:],'gethostname',[0x400])

    def test_truncated_library_and_conflicting_targets(self):
        for blob in [archive()[:-2],b'not a library']:
            with self.subTest(blob=blob), self.assertRaises(ValueError):
                F.bind(Image(),blob,'gethostname',[0x400])
        with self.assertRaisesRegex(ValueError,'One actual'):
            F.bind(Image(),archive(),'gethostname',[0x400,0x500])

    def test_conflicting_prior_iat_binding(self):
        image = Image()
        image.iats['gethostname'] = 0x328
        with self.assertRaisesRegex(ValueError,'Existing named'):
            F.bind(image,archive(),'gethostname',[0x400])

    def test_reserved_ordinal_bits_rejected(self):
        image = Image()
        struct.pack_into('<Q',image.data,0x300,image.value | (1<<32))
        with self.assertRaisesRegex(ValueError,'Reserved PE64'):
            F.bind(image,archive(),'gethostname',[0x400])


if __name__ == '__main__':
    unittest.main()
