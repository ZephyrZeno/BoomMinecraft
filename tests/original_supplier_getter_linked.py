"""Synthetic linked reference getter with separate field, dispatch, cast and throw targets."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('supplier_link', Path(__file__).resolve().parents[1] /
                               'scripts' / 'original-supplier-getter-linked.py')
GETTER = module_from_spec(spec)
spec.loader.exec_module(GETTER)


class SupplierGetter(unittest.TestCase):
    base = 0x140000000

    def setUp(self):
        self.data = bytearray(1024)
        self.symbols = dict(boom_m28_body=128, boom_field_map37=512, boom_field_address=64,
                            boom_runtime_type_map=832, boom_batch_field_record37=768, boom_t12=896,
                            boom_batch_call_6_7_185=576, boom_runtime_cast=608, boom_exception_materialize=640)
        self.method = dict(UID=28, Class=6, descriptor='()LOut;', max_stack=1, max_locals=1,
                           original_handlers=[], emitted_PCs=[0, 1, 4, 9, 12])
        self.plan = dict(uid=28, owner=6, result='Out', field_id=37, cast_id=12,
                         label='boom_batch_call_6_7_185', table=14, offsets=[(6, 8), (7, 16)])
        self.labels = ''.join(f'boom_m28_body_L{p}:\n mov DWORD PTR [rsp+232], {p}\n'
                              for p in self.method['emitted_PCs'])
        struct.pack_into('<3si3siBi', self.data, 512, b'\x4c\x8d\x05', 768-519,
                         b'\x4c\x8d\x0d', 832-526, 0xe9, 64-531)
        struct.pack_into('<6IQ4I', self.data, 768, 0x464d4150, 1, 2, 8, 1, 0, self.base+800, 6, 8, 7, 16)

        body = bytearray()
        emit = lambda s: body.extend(bytes.fromhex(s))
        marker = lambda pc: body.extend(b'\xc7\x84\x24' + struct.pack('<II', 232, pc))
        here = lambda: 128 + len(body)

        def relative(op, target):
            emit(op)
            body.extend(struct.pack('<i', target - here() - 4))

        marker(0)
        emit('488b8424 c0000000 48898424 c8000000')
        marker(1)
        emit('488b8c24 c8000000 488b542430')
        relative('e8', 512)
        self.field_check = here()
        emit('4c8b542430 41833a00 7415 41c74204 01000000 41c74208 1c000000 e9eb000000')
        self.read = here()
        emit('488b00 48898424 c8000000')
        marker(4)
        emit('4c8b542430 41c74204 04000000 41c74208 1c000000')
        self.null = here()
        emit('4883bc24 c8000000 00 7521 4c8b542430 41c702 04000000')
        emit('41c74204 04000000 41c74208 1c000000 e994000000')
        self.setup = here()
        emit('488b8424 c8000000 4889442440 488b4c2430 488d542440')
        self.edge = dict(caller=28, PC=4, end_PC=9, label=self.plan['label'], table=14,
                         incoming=False, outgoing=True, call_RVA=here(), adapter_RVA=576)
        relative('e8', 576)
        self.post = here()
        emit('4c8b542430 41833a00 756d 48898424 c8000000')
        marker(9)
        emit('488b8c24 c8000000')
        relative('488d15', 832)
        relative('4c8d05', 896)
        emit('4c8b4c2430')
        relative('e8', 608)
        self.cast = here()
        emit('4c8b542430 41833a00 7412 41c74204 09000000 41c74208 1c000000 eb1d 48898424 c8000000')
        marker(12)
        self.result = here()
        emit('488b8424 c8000000 eb0c')
        self.throw = here()
        emit('488b4c2430')
        relative('e8', 640)
        emit('33c0 48898424 00010000')
        self.data[128:here()] = body
        self.obj = dict(runtime_functions=[(128, here(), 0)])

    def at(self, start, size):
        return bytes(self.data[start:start+size])

    def virtual_section(self, start, size):
        return dict(flags=0x60000020 if start < 768 else 0x40000040)

    def verify(self):
        return GETTER.verify(self, self.symbols, self.obj, self.method, self.labels, self.plan, self.edge)

    def reject(self):
        with self.assertRaises(ValueError):
            self.verify()

    def test_reference_path(self):
        result = self.verify()
        self.assertEqual((result['return_RVA'], result['throw_RVA']), (self.result, self.throw))
        self.assertEqual([r['PC'] for r in result['calls']], [1, 4, 9])
        self.assertEqual(result['field']['rows'], 2)
        self.assertFalse(result['execution_inferred'])

    def test_all_failure_edges_and_reference_slots(self):
        for offset in (self.field_check+10, self.field_check+27, self.read, self.null+10, self.null+19,
                       self.setup+12, self.post+10, self.post+11, self.cast+27, self.result,
                       self.result+9, self.throw+10, self.throw+16):
            with self.subTest(offset=offset):
                self.data[offset] ^= 1
                self.reject()
                self.data[offset] ^= 1

    def test_different_relocations(self):
        for symbol in self.symbols:
            with self.subTest(symbol=symbol):
                self.symbols[symbol] += 8
                self.reject()
                self.symbols[symbol] -= 8

    def test_swapped_interface_table(self):
        self.edge['table'] += 1
        self.reject()

    def test_other_caller(self):
        self.edge['caller'] += 1
        self.reject()

    def test_moved_call(self):
        self.edge['call_RVA'] += 1
        self.reject()

    def test_unrelated_return_type(self):
        self.method['descriptor'] = '()LOther;'
        self.reject()

    def test_missing_derived_receiver(self):
        self.plan['offsets'].pop()
        self.reject()

    def test_modified_inherited_offset(self):
        self.data[812] ^= 8
        self.reject()

    def test_different_frame(self):
        self.method['max_stack'] += 1
        self.reject()

    def test_unrecorded_cast(self):
        self.method['emitted_PCs'].remove(9)
        self.reject()


if __name__ == '__main__':
    unittest.main()
