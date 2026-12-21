"""Check Java iterator guards and their linked exception paths without launching a JVM."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('test_guard', Path(__file__).resolve().parents[1] / 'scripts/original-iterator-guard-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class IteratorGuard(unittest.TestCase):
    def setUp(self):
        self.code = bytes.fromhex('2a b60002 9a000b bb0003 59 b70004 bf 01 b0')
        self.method = dict(UID=11, name='next', access=1, max_locals=1, descriptor='()Ljava/lang/Object;',
                           original_handlers=[], emitted_PCs=[0, 1, 4, 7, 10, 11, 14, 15, 16])
        self.has_next = dict(name='hasNext', descriptor='()Z', owner='Example', interface=False)
        self.ctor = dict(name='<init>', descriptor='()V', owner='java/util/NoSuchElementException', interface=False)
        self.calls = [dict(caller=11, PC=1, end_PC=4, opcode=182, constant=2, member=self.has_next,
                           kind='virtual-dispatch', label='has_next'),
                      dict(caller=11, PC=11, end_PC=14, opcode=183, constant=4, member=self.ctor,
                           kind='selected', defining_class=21, target=5, label='boom_m5')]

    def plan(self):
        self.method.update(Code_hex=self.code.hex(), Code_SHA256=sha256(self.code).hexdigest())
        return M.plan(self.method, self.calls, 21)

    def test_guard_plan(self):
        self.assertEqual([(s['PC'], s['label']) for s in self.plan()],
                         [(1, 'has_next'), (7, 'boom_class_ensure32'), (7, 'boom_object_new'),
                          (11, 'boom_m5'), (14, 'boom_exception_set32')])

    def test_branch_into_throw(self):
        self.code = self.code[:6] + b'\x0a' + self.code[7:]
        with self.assertRaises(ValueError):
            self.plan()

    def test_wrong_predicate_type(self):
        self.has_next['descriptor'] = '()I'
        with self.assertRaises(ValueError):
            self.plan()

    def test_different_constructor_constant(self):
        self.calls[1]['constant'] = 3
        with self.assertRaises(ValueError):
            self.plan()

    def test_wrong_throwable(self):
        self.ctor['owner'] = 'java/lang/IllegalStateException'
        with self.assertRaises(ValueError):
            self.plan()

    def test_wrong_defining_class(self):
        self.calls[1]['defining_class'] = 22
        with self.assertRaises(ValueError):
            self.plan()

    def test_duplicate_virtual_call(self):
        self.calls.insert(1, self.calls[0])
        with self.assertRaises(ValueError):
            self.plan()

    def test_unchecked_handler(self):
        self.method['original_handlers'] = [dict(start=7, end=15, target=16)]
        with self.assertRaises(ValueError):
            self.plan()


class LinkedBranch(unittest.TestCase):
    def setUp(self):
        # The addresses and IDs belong to a synthetic Win64 frame.
        hx = bytes.fromhex
        self.body = b = bytearray()
        self.symbols = dict(boom_class21=0x4000, boom_layout21=0x4010, boom_heap_ptr=0x5000,
                            boom_runtime_type_map=0x6000, boom_t17=0x6800, boom_exception_materialize=0x900)
        self.spans, self.calls = {}, []
        self.base = 0x1000
        self.failure = self.base + 512
        self.start = 0

        def end(pc, successor):
            self.spans[pc] = (successor, self.start, len(b))
            b.extend(hx('c78424 10010000') + struct.pack('<I', successor))
            self.start = len(b)

        def relative(op, addr):
            b.extend(hx(op))
            b.extend(struct.pack('<i', addr - self.base - len(b) - 4))

        def call(label):
            addr = self.symbols[label] = 0x7000 + 32 * len(self.calls)
            self.calls.append(dict(caller=11, call_RVA=self.base + len(b), adapter_RVA=addr, label=label))
            relative('e8', addr)

        mark = hx('41c74204 01000000 41c74208 0b000000')
        new = hx('41c74204 07000000 41c74208 0b000000')
        b.extend(hx('4c8b542430') + mark + hx('4883bc24 c8000000 00 7521 4c8b542430 41c702 04000000') + mark)
        relative('e9', self.failure)
        b.extend(hx('488b8424 c8000000 4889442440 488b4c2430 488d542440'))
        call('has_next')
        b.extend(hx('4c8b542430 41833a00'))
        relative('0f85', self.failure)
        b.extend(hx('48898424 c8000000'))
        end(1, 4)
        b.extend(hx('83bc24 c8000000 00 0f85'))
        self.success_operand = len(b)
        b.extend(bytes(4))
        end(4, 7)
        relative('488d0d', self.symbols['boom_class21'])
        b.extend(hx('488b542430'))
        call('boom_class_ensure32')
        b.extend(hx('85c0 741a 4c8b542430') + new)
        relative('e9', self.failure)
        relative('488b0d', self.symbols['boom_heap_ptr'])
        relative('488d15', self.symbols['boom_layout21'])
        b.extend(hx('4c8b442430'))
        call('boom_object_new')
        b.extend(hx('4c8b542430 41833a00 7415') + new)
        relative('e9', self.failure)
        b.extend(hx('48898424 c8000000'))
        end(7, 10)
        b.extend(hx('488b8424 c8000000 48898424 d0000000'))
        end(10, 11)
        b.extend(hx('488b8424 d0000000 4889442440 488b4c2430 488d542440'))
        call('boom_m5')
        b.extend(hx('4c8b542430 41833a00'))
        relative('0f85', self.failure)
        end(11, 14)
        b.extend(hx('488b4c2430 c74104 0e000000 c74108 0b000000 488b9424 c8000000 4885d2 750b c701 04000000'))
        relative('e9', self.failure)
        relative('4c8d05', self.symbols['boom_runtime_type_map'])
        relative('4c8d0d', self.symbols['boom_t17'])
        call('boom_exception_set32')
        relative('e9', self.failure)
        struct.pack_into('<i', b, self.success_operand, len(b) - self.success_operand - 4)
        end(14, 15)
        b.extend(hx('33c0'))
        end(15, 16)
        b.extend(bytes(512 - len(b)))
        b.extend(hx('488b4c2430'))
        relative('e8', self.symbols['boom_exception_materialize'])

    def check(self):
        return M._guard(self.body, self.base, self.spans, self.symbols, self.calls, 21, 17)

    def test_both_destinations(self):
        self.assertEqual(self.check(), dict(success_RVA=self.base + self.spans[14][2], failure_RVA=self.failure))

    def test_inverted_branch(self):
        self.body[self.success_operand - 1] = 0x84
        with self.assertRaises(ValueError):
            self.check()

    def test_branch_into_wrong_slot(self):
        self.body[self.success_operand] ^= 1
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_constructor_argument(self):
        self.body[self.spans[11][1] + 4] = 0xc8
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_layout(self):
        self.symbols['boom_layout21'] += 1
        with self.assertRaises(ValueError):
            self.check()

    def test_mismatched_failure_route(self):
        self.body[self.spans[14][2] - 4] ^= 1
        with self.assertRaises(ValueError):
            self.check()

    def test_throwable_metadata(self):
        self.symbols['boom_t17'] += 8
        with self.assertRaises(ValueError):
            self.check()

    def test_missing_cleanup(self):
        self.body[-1] ^= 1
        with self.assertRaises(ValueError):
            self.check()


if __name__ == '__main__':
    unittest.main()
