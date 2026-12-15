"""Check class-file provenance and PC-scoped Win64 static int references."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'static_int', Path(__file__).resolve().parents[1] / 'scripts/original-static-int-linked.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


def sample(access=24, tag=9, opcode=179, name='<clinit>'):
    """Class A has one static field and one method. #6 names the field."""
    def text(value):
        return struct.pack('>BH', 1, len(value)) + value.encode('ascii')

    pack = struct.pack
    pool = (text('A') + pack('>BH', 7, 1) + text('x') + text('I')
            + pack('>BHH', 12, 3, 4) + pack('>BHH', tag, 2, 5) + text(name)
            + text('()V') + text('Code') + text('java/lang/Object') + pack('>BH', 7, 10))
    code = bytes((3, opcode, 0, 6, 177)) if opcode == 179 else bytes((opcode, 0, 6, 87, 177))
    body = pack('>HHI', 1, 0, len(code)) + code + bytes(4)
    blob = (pack('>IHHH', 0xcafebabe, 0, 52, 12) + pool + pack('>5H', 33, 2, 11, 0, 1)
            + pack('>4H', access, 3, 4, 0) + pack('>6HI', 1, 8, 7, 8, 1, 9, len(body)) + body + bytes(2))
    digest = sha256(blob).hexdigest()
    cls = dict(id=7, name='A', access=33, method_ids=[71], origin=dict(loader='example', sha256=digest))
    method = dict(Class=7, UID=71, declared_slot=0, name=name, descriptor='()V',
                  Class_SHA256=digest, Code_SHA256=sha256(code).hexdigest(), Code_hex=code.hex(),
                  emitted_PCs=[0, 1, 4] if opcode == 179 else [0, 3, 4])
    row = dict(holder=7, field_index=0, field_id=42, storage_symbol='boom_s7_0',
               access=access, kind=5, width=4, reference=False, root_index=0xffffffff)
    return [method], {7: cls}, {7: blob}, dict(rows=[row])


class SourceTest(unittest.TestCase):
    def test_read_and_final_write(self):
        for opcode in (178, 179):
            op, = S.plan(*sample(opcode=opcode))
            self.assertEqual((op['caller'], op['PC'], op['opcode'], op['field'], op['foreign']),
                             (71, int(opcode == 179), opcode, 'x', False))

    def test_reject_method_reference_and_invalid_access(self):
        for args in [dict(tag=10), dict(access=0), dict(access=72), dict(name='write')]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                S.plan(*sample(**args))

    def test_reject_swapped_code_and_storage(self):
        for part in ['code', 'blob', 'width', 'root', 'duplicate']:
            methods, classes, blobs, table = sample()
            row = table['rows'][0]
            if part == 'code':
                methods[0]['Code_hex'] = 'b1'
            elif part == 'blob':
                blobs[7] += b'\0'
            elif part == 'width':
                row['width'] = 8
            elif part == 'root':
                row['root_index'] = 0
            else:
                table['rows'].append(row)
            with self.subTest(part=part), self.assertRaises(ValueError):
                S.plan(methods, classes, blobs, table)


class LinkedTest(unittest.TestCase):
    base = 0x140000000

    def at(self, start, length):
        return self.data[start:start + length]

    def virtual_section(self, start, length):
        return dict(flags={1: 0x20000000, 2: 0x80000000, 3: 0}[start >> 12])

    def check(self, opcode=178, sequence='lca', cell=0x2000, field=42, slot=48, foreign=True):
        op, = S.plan(*sample(opcode=opcode))
        op['foreign'] = foreign
        symbols = dict(boom_m71_body=0x1000, boom_s7_0=0x2000, boom_unsafe_static_rows=0x3000,
                       boom_class7=0x3800, boom_class_ensure32=0x1200)
        self.data = bytearray(0x4000)
        struct.pack_into('<6IQ2I', self.data, 0x3000, field, 7, 0, 5, 4, 0, self.base + 0x2000,
                         0xffffffff, 24)
        code = bytearray()
        ops = {'l': (b'\x48\x8d\x0d', 0x3800), 'c': (b'\xe8', 0x1200),
               'a': (b'\x8b\x05' if opcode == 178 else b'\x48\x89\x05', cell)}
        code.extend(b'\xc7\x44\x24\x30' + struct.pack('<I', op['PC']))
        for key in sequence:
            prefix, target = ops[key]
            code.extend(prefix)
            code.extend(struct.pack('<i', target - (0x1000 + len(code) + 4)))
        code.extend(b'\xc7\x44\x24' + struct.pack('<BI', slot, op['PC'] + 3))
        self.data[0x1000:0x1000 + len(code)] = code
        frames = dict(runtime_functions=[(0x1000, 0x1000 + len(code), 0)])
        return S.verify(self, symbols, frames, [op])

    def test_relative_read_and_full_slot_write(self):
        self.assertEqual(self.check()[0]['access_RVA'], 0x1014)
        self.assertEqual(self.check(179, 'a', foreign=False)[0]['access_RVA'], 0x1008)

    def test_class_initialization_is_required_before_access(self):
        for seq in ('a', 'la', 'ca', 'cla', 'alc', 'lcaac'):
            with self.subTest(seq=seq), self.assertRaises(ValueError):
                self.check(sequence=seq)

    def test_wrong_storage_duplicate_load_or_trace_slot(self):
        for args in [dict(cell=0x2008), dict(field=43), dict(sequence='lcaa'), dict(slot=56)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.check(**args)


if __name__ == '__main__':
    unittest.main()
