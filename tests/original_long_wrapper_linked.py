"""Exercise long wrapper checks with synthetic class members and x64 instructions."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('wrapper', Path(__file__).resolve().parents[1] / 'scripts/original-long-wrapper-linked.py')
W = module_from_spec(spec)
spec.loader.exec_module(W)


class LongWrapper(unittest.TestCase):
    def setUp(self):
        self.source = bytes.fromhex('bb0008592ab6000509b60006b70007b0')
        self.methods = [dict(name='read', descriptor='()LBox;', access=1)]
        self.members = {5: dict(owner='Holder', name='data', descriptor='()LBuffer;', interface=False),
                        6: dict(owner='Buffer', name='load', descriptor='(J)J', interface=False),
                        7: dict(owner='Box', name='<init>', descriptor='(J)V', interface=False)}
        self.pcs = [0, 3, 4, 5, 8, 9, 12, 15]
        self.method = dict(self.methods[0], UID=12, Class=2, declared_slot=0, max_locals=1, max_stack=5,
                           original_handlers=[], emitted_PCs=self.pcs, Code_hex=self.source.hex(),
                           Code_SHA256=sha256(self.source).hexdigest())
        self.symbols = dict(boom_m12_body=4096, boom_m23=2048, boom_batch_call_2_5_182=640,
                            boom_batch_call_2_6_182=700, boom_class4=8192, boom_layout4=8320,
                            boom_class_ensure32=1510, boom_object_new=1700)
        self.edges, self.calls = [], []
        for pc, cp, op, label in [(5, 5, 182, 'boom_batch_call_2_5_182'),
                                   (9, 6, 182, 'boom_batch_call_2_6_182'), (12, 7, 183, 'boom_m23')]:
            self.edges.append(dict(caller=12, PC=pc, constant=cp, opcode=op, member=self.members[cp].copy()))
            self.calls.append(dict(caller=12, PC=pc, end_PC=pc + 3, label=label))
        self.edges[-1].update(kind='selected', defining_class=4, target=23)
        self.make_body()

    def make_body(self, slot=264):
        self.asm = ''.join(f'boom_m12_body_L{p}:\n    mov DWORD PTR [rsp+{slot}], {p}\n' for p in self.pcs)
        self.body = bytearray()
        prefix = b'\xc7\x44\x24' + bytes([slot]) if slot < 128 else b'\xc7\x84\x24' + struct.pack('<i', slot)

        def pc(n):
            self.body.extend(prefix + struct.pack('<I', n))

        def ref(name, op='e8'):
            self.body.extend(bytes.fromhex(op))
            self.body.extend(struct.pack('<i', self.symbols[name] - 4096 - len(self.body) - 4))

        def emit(hex_code):
            self.body.extend(bytes.fromhex(hex_code))

        pc(0)
        ref('boom_class4', '488d0d')
        ref('boom_class_ensure32')
        ref('boom_layout4', '488d15')
        ref('boom_object_new')
        emit('48898424c8000000')
        pc(3)
        emit('488b8424c8000000 48898424d0000000')
        pc(4)
        emit('488b8424c0000000 48898424d8000000')
        pc(5)
        emit('488b8424d8000000 4889442440 488b4c2430 488d542440')
        ref('boom_batch_call_2_5_182')
        emit('4c8b542430 41833a00 0f8510010000 48898424d8000000')
        pc(8)
        emit('48c7c000000000 48898424e0000000')
        pc(9)
        emit('488b8424d8000000 4889442440 488b8424e0000000 4889442448 488b4c2430 488d542440')
        ref('boom_batch_call_2_6_182')
        emit('4c8b542430 41833a00 755c 48898424d8000000')
        pc(12)
        emit('488b8424d0000000 4889442440 488b8424d8000000 4889442448 488b4c2430 488d542440')
        ref('boom_m23')
        emit('4c8b542430 41833a00 7515')
        pc(15)
        emit('488b8424c8000000 eb0c')

    def class_name(self, i):
        self.assertEqual(i, 8)
        return 'Box'

    def member(self, i):
        return self.members[i]

    def code(self, declaration):
        return {'bytes': self.source}

    def virtual_section(self, start, size):
        return dict(flags=0x60000020)

    def at(self, start, size):
        self.assertEqual(start, 4096)
        return bytes(self.body[:size])

    def check(self):
        mat = dict(runtime_functions=[(4096, 4096 + len(self.body), 0)])
        return W.verify(self, self.symbols, mat, self.method, self.asm, self, self.edges, self.calls)

    def corrupt(self, before, after):
        src, dst = bytes.fromhex(before), bytes.fromhex(after)
        self.assertEqual(self.body.count(src), 1)
        self.body = self.body.replace(src, dst)
        with self.assertRaises(ValueError):
            self.check()

    def test_reads_and_returns_original_object(self):
        for slot in (96, 264):
            self.make_body(slot)
            result = self.check()
            self.assertEqual([r['PC'] for r in result['calls']], [5, 9, 12])
            self.assertEqual(result['value_bits'], 64)
            self.assertFalse(result['execution_inferred'])

    def test_wrong_layout(self):
        self.symbols['boom_layout4'] += 8
        with self.assertRaises(ValueError):
            self.check()

    def test_nonzero_offset(self):
        self.corrupt('48c7c000000000', '48c7c001000000')

    def test_narrow_read_result(self):
        self.corrupt('755c48898424', '755c90898424')

    def test_changed_constructor_value(self):
        self.corrupt('488b8424d80000004889442448', '488b8424e00000004889442448')

    def test_wrong_return(self):
        self.corrupt('488b8424c8000000eb', '488b8424d8000000eb')

    def test_changed_constructor_signature(self):
        self.members[7]['descriptor'] = self.edges[2]['member']['descriptor'] = '(I)V'
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_methodref(self):
        self.edges[1]['constant'] = 5
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_direct_target(self):
        self.symbols['boom_m23'] += 7
        with self.assertRaises(ValueError):
            self.check()

    def test_omitted_invocation(self):
        self.calls.pop()
        with self.assertRaises(ValueError):
            self.check()


if __name__ == '__main__':
    unittest.main()
