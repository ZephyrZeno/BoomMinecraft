"""Independent x64 fixture for a reference-array factory and its exceptional return."""
from struct import pack
from types import SimpleNamespace
import unittest

from original_static_lambda import load

LINK = load('original-reference-array-linked')


class Factory(unittest.TestCase):
    def setUp(self):
        self.symbols = dict(boom_m41=100, boom_m41_body=256, boom_class5=1024,
                            boom_class_ensure32=1100, boom_heap_ptr=1200, boom_t10=1280,
                            boom_typed_multi_new=1400, boom_exception_materialize=1500,
                            boom_trace_pool=1650, boom_trace_leave=1776)
        self.data = bytearray(100)
        self.points = {}

        def emit(hex_bytes, name=None):
            if name:
                self.points[name] = len(self.data)
            self.data.extend(bytes.fromhex(hex_bytes))

        def ref(op, name, mark=None):
            emit(op)
            if mark:
                self.points[mark] = len(self.data)
            self.data.extend(pack('<i', self.symbols[name] - len(self.data) - 4))

        emit('4883ec48 48894c2430 4889542438')
        ref('488d0d', 'boom_class5', 'owner')
        emit('488b542430')
        ref('e8', 'boom_class_ensure32', 'ensure')
        emit('85c07404 33c0eb0f 488b4c2430 488b542438')
        ref('e8', 'boom_m41_body')
        emit('4883c448c3')
        self.frames = [(100, len(self.data), 0)]
        self.data.extend(bytes(256 - len(self.data)))
        emit('488b942408010000 8b02 48898424c0000000', 'argv')
        emit('c78424e800000000000000')
        emit('488b8424c0000000 48898424c8000000', 'length')
        emit('c78424e800000001000000')
        ref('488b0d', 'boom_heap_ptr', 'heap')
        emit('488d9424c8000000', 'sizes')
        ref('4c8d05', 'boom_t10', 'type')
        emit('41b901000000 488b442430 4889442420', 'dimension')
        ref('e8', 'boom_typed_multi_new', 'allocate')
        emit('4c8b542430 41833a00 7412 41c7420401000000 41c7420829000000 eb1d', 'check')
        emit('48898424c8000000', 'store')
        emit('c78424e800000004000000')
        emit('488b8424c8000000 eb0c', 'return')
        emit('488b4c2430', 'throw')
        ref('e8', 'boom_exception_materialize', 'exception')
        emit('33c0 4889842400010000', 'spill')
        ref('488d0d', 'boom_trace_pool')
        emit('488d9424d0000000 4c8b442430')
        ref('e8', 'boom_trace_leave', 'leave')
        emit('488b842400010000 4c8b542430 41ff4a0c', 'reload')
        self.frames.append((256, len(self.data), 0))
        self.asm = ''.join(f'boom_m41_body_L{pc}:\n mov DWORD PTR [rsp+232], {pc}\n' for pc in (0, 1, 4))
        self.array = dict(id=10, name='[Lexample/Item;', kind=3, parent_component=5)
        self.method = dict(UID=41, Class=5, access=0x100a, original_handlers=[], max_stack=1,
                           max_locals=1, Code_hex='1abd0002b0', emitted_PCs=[0, 1, 4],
                           descriptor='(I)[Lexample/Item;')

    def at(self, addr, size):
        return bytes(self.data[addr:addr+size])

    def virtual_section(self, addr, size):
        return dict(flags=0x60000020)

    def verify(self, **changes):
        raw = SimpleNamespace(class_name=lambda index: 'example/Item' if index == 2 else 'example/Other')
        return LINK.verify(self, self.symbols, dict(runtime_functions=self.frames),
                           dict(self.method, **changes), self.asm, raw, self.array, 5)

    def test_direct_length_and_reference_return(self):
        result = self.verify()
        self.assertEqual((result['array_type'], result['component'], result['dimensions']), (10, 5, 1))
        self.assertEqual(result['return_RVA'], self.points['return'])
        self.assertEqual(result['failure_RVA'], self.points['throw'])
        self.assertFalse(result['execution_inferred'])

    def test_type_opcode_and_constant_must_agree(self):
        for change in [dict(access=2), dict(access=0x28), dict(Code_hex='1abc0002b0'),
                       dict(Code_hex='1abd0003b0'), dict(descriptor='(J)[Lexample/Item;')]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.verify(**change)
        self.array['parent_component'] = 4
        with self.assertRaises(ValueError):
            self.verify()

    def test_mutated_arguments_call_or_cleanup(self):
        for name, address in self.points.items():
            with self.subTest(instruction=name), self.assertRaises(ValueError):
                self.data[address] ^= 1
                self.verify()
            self.data[address] ^= 1


if __name__ == '__main__':
    unittest.main()
