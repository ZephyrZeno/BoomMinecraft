"""Source maps, operand ordering, metadata and exceptional exits of array operations."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'array_ops', Path(__file__).resolve().parents[1] / 'scripts/original-array-steps-linked.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class ArrayPlan(unittest.TestCase):
    def setUp(self):
        # Allocate a one-element array of A, store a null, load the value and return the array's length.
        code = bytes.fromhex('04 bd0007 59 03 01 53 59 03 32 57 be ac')
        pcs = [0, 1] + list(range(4, 14))
        slots = [[], [], [0], [0, 1], [0, 1], [0, 1, 3], [0], [0, 1], [0, 1], [0, 1], [0], []]
        self.method = dict(UID=15, Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(),
                           original_handlers=[], emitted_PCs=pcs, max_stack=4, max_locals=2,
                           reference_maps=[dict(pc=p, operand_values=s) for p, s in zip(pcs, slots)])
        self.constants = {7: 'A'}
        self.array = dict(id=21, name='[LA;', kind=3, parent_component=11, defining_loader='app')
        self.element = dict(id=11, name='A', defining_loader='app')

    def check(self):
        return M.plan(self.method, self.constants, self.array, self.element)

    def test_nested_operands(self):
        self.assertEqual([(r['PC'], r['opcode'], r['slot'], r['array_id']) for r in self.check()],
                         [(1, 189, 0, 21), (7, 83, 1, None), (10, 50, 1, None), (12, 190, 0, None)])

    def test_wrong_component_or_loader(self):
        for key, value in [('parent_component', 21), ('defining_loader', 'plugin'), ('name', '[LB;')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.plan(self.method, self.constants, dict(self.array, **{key: value}), self.element)

    def test_wrong_constant(self):
        self.constants = {8: 'A'}
        with self.assertRaises(ValueError):
            self.check()

    def test_reject_missing_map(self):
        del self.method['reference_maps'][6]
        with self.assertRaises(ValueError):
            self.check()

    def test_integer_index_cannot_hold_reference(self):
        self.method['reference_maps'][5]['operand_values'] = [0, 1, 2]
        with self.assertRaises(ValueError):
            self.check()

    def test_arraylength_removes_reference(self):
        self.method['reference_maps'][-1]['operand_values'] = [0]
        with self.assertRaises(ValueError):
            self.check()

    def test_disallow_unaccounted_handler(self):
        self.method['original_handlers'] = [dict(start=0, end=10, target=13)]
        with self.assertRaises(ValueError):
            self.check()

    def test_stack_overflow_or_broken_result(self):
        self.method['max_stack'] = 3
        with self.assertRaises(ValueError):
            self.check()
        self.method['max_stack'] = 4
        self.method['reference_maps'][9]['operand_values'] = [0]
        with self.assertRaises(ValueError):
            self.check()


class LinkedStore(unittest.TestCase):
    def setUp(self):
        # Three inputs at offsets 216, 224 and 232. Keep the preceding reference live.
        self.start = 0x2000
        self.symbols = {'boom_runtime_type_map': 0x3010, 'boom_covariant_array': 0x4100,
                        'boom_exception_materialize': 0x1400}
        b = self.body = bytearray.fromhex('488b8424 d8000000 4889442440 488b8424 e0000000 4889442448 '
                                         '488b8424 e8000000 4889442450 488b4c2430 488d542440 4c8d05')

        def relative(name):
            b.extend(struct.pack('<i', self.symbols[name] - self.start - len(b) - 4))

        relative('boom_runtime_type_map')
        b.extend(bytes.fromhex('41b9 02000000'))
        self.row = dict(caller=15, PC=7, end_PC=8, slot=1, opcode=83, label='boom_covariant_array',
                        call_RVA=self.start + len(b), adapter_RVA=self.symbols['boom_covariant_array'])
        b.append(0xe8)
        relative('boom_covariant_array')
        b.extend(bytes.fromhex('4c8b542430 41833a00 7412 41c74204 07000000 41c74208 0f000000 eb02'))
        self.span = 8, 0, len(b)
        b.extend(bytes.fromhex('9090 488b4c2430 e8'))
        relative('boom_exception_materialize')

    def check(self):
        return M._operation(self.body, self.start, self.span, self.symbols, 2, self.row)

    def test_indexed_store_preserves_lower_slot(self):
        result = self.check()
        self.assertEqual(result['failure_RVA'], self.start + self.span[2] + 2)
        self.assertEqual(result['operand_offset'], 216)

    def test_disallow_load_mode(self):
        self.body[self.body.index(bytes.fromhex('41b9')) + 2] = 1
        with self.assertRaises(ValueError):
            self.check()

    def test_reject_argument_permutation(self):
        self.body[12], self.body[25] = self.body[25], self.body[12]
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_metadata(self):
        self.symbols['boom_runtime_type_map'] += 8
        with self.assertRaises(ValueError):
            self.check()

    def test_reject_failure_jump_to_normal_code(self):
        self.body[self.span[2] - 1] = 0
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_exception_owner(self):
        self.body[self.span[2] - 6] ^= 1
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_cleanup_call(self):
        self.body[-1] ^= 1
        with self.assertRaises(ValueError):
            self.check()


if __name__ == '__main__':
    unittest.main()
