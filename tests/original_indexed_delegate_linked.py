"""Regression tests for indexed delegation and the x64 receiver/index argument order."""
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    'delegate', Path(__file__).resolve().parents[1] / 'scripts/original-indexed-delegate-linked.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class IndexedDelegate(unittest.TestCase):
    def setUp(self):
        self.method = dict(UID=11, Code_hex='2ab400021bb60003b0', emitted_PCs=[0, 1, 4, 5, 8],
                           access=1, max_stack=2, max_locals=2, original_handlers=[], descriptor='(I)LItem;')
        read = dict(caller=11, PC=1, end_PC=4, label='field')
        invoke = dict(caller=11, PC=5, end_PC=8, label='get')
        self.field = dict(read, field=dict(descriptor='LItems;'), constant=2, reference=True,
                          storage_bytes=8, opcode=180)
        self.edge = dict(invoke, member=dict(owner='Items', descriptor='(I)LItem;', interface=False),
                         kind='virtual-dispatch', opcode=182, constant=3)
        self.plan = dict(steps=[read, invoke], fields=[self.field], allocation=None)

    def bind(self):
        M._binding(self.method, self.plan, self.edge)

    def test_original_pair(self):
        self.bind()

    def test_wrong_declared_delegate(self):
        self.field['field']['descriptor'] = 'LOther;'
        with self.assertRaises(ValueError):
            self.bind()

    def test_mismatched_constant_pool_operands(self):
        for body in ('2ab400031bb60003b0', '2ab400021bb60004b0'):
            self.method['Code_hex'] = body
            with self.assertRaises(ValueError):
                self.bind()

    def test_new_argument_or_changed_scope(self):
        for change in (dict(access=9), dict(max_locals=3), dict(access=33),
                       dict(Code_hex='2ab4000203b60003b0'), dict(descriptor='(I)I')):
            original = self.method
            self.method = dict(original, **change)
            with self.assertRaises(ValueError):
                self.bind()
            self.method = original

    def test_wrong_adapter_or_pc(self):
        for change in (dict(caller=12), dict(label='fallback'), dict(end_PC=7), dict(kind='selected')):
            original = self.edge
            self.edge = dict(original, **change)
            with self.assertRaises(ValueError):
                self.bind()
            self.edge = original


class ArgumentOrder(unittest.TestCase):
    def setUp(self):
        # Hand-built frame fragment for UID 11. The exception helper lies just before the calls.
        before = bytes.fromhex('c78424 f8000000 00000000 488b8424 c0000000 48898424 d0000000'
                               'c78424 f8000000 01000000 488b8c24 d0000000 488b542430')
        middle = bytes.fromhex(
            '4c8b542430 41833a00 7415 41c74204 01000000 41c74208 0b000000 e9 c0000000 488b00 48898424 d0000000'
            'c78424 f8000000 04000000 488b8424 c8000000 48898424 d8000000'
            'c78424 f8000000 05000000 4c8b542430 41c74204 05000000 41c74208 0b000000 4883bc24 d0000000 00'
            '751e 4c8b542430 41c702 04000000 41c74204 05000000 41c74208 0b000000 eb51'
            '488b8424 d0000000 4889442440 488b8424 d8000000 4889442448 488b4c2430 488d542440')
        end = bytes.fromhex('4c8b542430 41833a00 751d 48898424 d0000000 c78424 f8000000 08000000'
                            '488b8424 d0000000 eb0c 488b4c2430 e8')
        call = bytes.fromhex('e800000000')
        self.start = 0x2000
        self.helper = self.start - 24
        self.calls = [dict(call_RVA=self.start + len(before)),
                      dict(call_RVA=self.start + len(before + call + middle))]
        prefix = before + call + middle + call + end
        displacement = self.helper - (self.start + len(prefix) + 4)
        self.body = prefix + displacement.to_bytes(4, 'little', signed=True) + bytes.fromhex('33c0 48898424 10010000')

    def check(self, body):
        return M._path(body, self.start, 11, self.calls, self.helper)

    def corrupt(self, pattern):
        data = bytearray(self.body)
        at = data.index(bytes.fromhex(pattern))
        data[at + len(bytes.fromhex(pattern)) - 1] ^= 1
        with self.assertRaises(ValueError):
            self.check(data)

    def test_valid_call_and_return(self):
        result = self.check(self.body)
        self.assertLess(result['index_load_RVA'], result['argument_copy_RVA'])
        self.assertLess(result['argument_copy_RVA'], self.calls[1]['call_RVA'])
        self.assertGreater(result['throw_call_RVA'], self.calls[1]['call_RVA'])

    def test_wrong_local_or_outgoing_slot(self):
        for pattern in ('488b8424c0', '488b8424c8', '4889442440', '4889442448', '488d542440'):
            self.corrupt(pattern)

    def test_null_and_exception_paths(self):
        for pattern in ('7415', 'e9c0', '751e', '41c70204', 'eb51', '751d', 'eb0c'):
            self.corrupt(pattern)

    def test_return_spill_or_missing_helper(self):
        self.corrupt('488984241001')
        with self.assertRaises(ValueError):
            self.check(self.body[:-1])
        self.helper += 1
        with self.assertRaises(ValueError):
            self.check(self.body)


if __name__ == '__main__':
    unittest.main()
