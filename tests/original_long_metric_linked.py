"""Synthetic bytecode, field adapter, dispatch record and x64 frame for a scaled long getter."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import struct
import unittest


spec = spec_from_file_location('metric_link', Path(__file__).resolve().parents[1] /
                               'scripts' / 'original-long-metric-linked.py')
METRIC = module_from_spec(spec)
spec.loader.exec_module(METRIC)


class MetricGetter(unittest.TestCase):
    base = 0x140000000

    def setUp(self):
        self.method = dict(UID=28, Class=9, max_stack=4, max_locals=1, descriptor='()J',
                           Code_hex='2ab40001b600022ab40003b900040100c00005b6000669ad',
                           emitted_PCs=[0, 1, 4, 7, 8, 11, 16, 19, 22, 23], original_handlers=[])
        members = {
            1: dict(owner='Scale', name='source', descriptor='LPage;', interface=False),
            2: dict(owner='Page', name='size', descriptor='()J', interface=False),
            3: dict(owner='Scale', name='factor', descriptor='Ljava/util/function/Supplier;', interface=False),
            4: dict(owner='java/util/function/Supplier', name='get', descriptor='()Ljava/lang/Object;', interface=True),
            6: dict(owner='java/lang/Long', name='longValue', descriptor='()J', interface=False),
        }
        self.raw = SimpleNamespace(member=members.__getitem__, class_name={5: 'java/lang/Long'}.__getitem__)
        self.classes = {i: dict(id=i, name=members[i]['owner'], origin=dict(sha256=str(i))) for i in (2, 6)}
        self.selected = {str(i+10): dict(class_id=i, name=members[i]['name'], descriptor='()J',
                                          source_sha256=str(i)) for i in (2, 6)}
        fields = [dict(PC=pc, field=members[i], caller=28, constant=i, reference=True, storage_bytes=8,
                       label='boom_field_map' + str(i), map_id=i) for pc, i in ((1, 1), (8, 3))]
        self.fields = {28: fields}
        calls = [dict(caller=28, PC=pc, constant=i, opcode=182, member=members[i], target=10+i,
                      kind='selected', defining_class=i) for pc, i in ((4, 2), (19, 6))]
        calls.insert(1, dict(caller=28, PC=11, constant=4, opcode=185, member=members[4], kind='interface-dispatch'))
        self.request = dict(direct_method_ids=[28], calls=calls, dispatch_rows_pruned=False,
                            verified_interface_calls=[dict(caller=28, PC=11, site='boom_batch_call_9_4_185', table=14)])
        self.data = bytearray(2048)
        self.symbols = dict(boom_m28_body=128, boom_m12=768, boom_m16=800, boom_field_address=832,
                            boom_batch_call_9_4_185=864, boom_runtime_cast=896, boom_exception_materialize=928,
                            boom_runtime_type_map=1792, boom_t6=1856)
        self.maps = {}
        for i in (1, 3):
            adapter, record = 960 + 32*i, 1280 + 64*i
            self.symbols['boom_field_map' + str(i)] = adapter
            self.symbols['boom_batch_field_record' + str(i)] = record
            self.maps[i] = dict(rows=[dict(receiver_class=9, offset=i*8)])
            struct.pack_into('<3si3siBi', self.data, adapter, bytes.fromhex('4c8d05'), record-adapter-7,
                             bytes.fromhex('4c8d0d'), 1792-adapter-14, 0xe9, 832-adapter-19)
            struct.pack_into('<6IQ2I', self.data, record, 0x464d4150, 1, 1, 8, 1, 0,
                             self.base + record + 32, 9, i*8)
        self.labels = ''.join(f'boom_m28_body_L{pc}:\n mov DWORD PTR [rsp+256], {pc}\n'
                              for pc in self.method['emitted_PCs'])
        body = bytearray()
        emit = lambda s: body.extend(bytes.fromhex(s))
        here = lambda: 128 + len(body)
        marker = lambda pc: body.extend(bytes.fromhex('c78424') + struct.pack('<II', 256, pc))

        def relative(op, target):
            emit(op)
            body.extend(struct.pack('<i', target - here() - 4))

        def field(pc, i, slot):
            marker(pc-1)
            emit('488b8424 c0000000 48898424' + slot)
            marker(pc)
            emit('488b8c24' + slot + '488b542430')
            relative('e8', self.symbols['boom_field_map' + str(i)])
            emit('488b00 48898424' + slot)

        def invoke(pc, target, slot):
            marker(pc)
            emit('488b8424' + slot + '4889442440 488b4c2430 488d542440')
            at = here()
            relative('e8', target)
            emit('48898424' + slot)
            return at

        field(1, 1, 'c8000000')
        invoke(4, 768, 'c8000000')
        self.second = here()
        field(8, 3, 'd0000000')
        at = invoke(11, 864, 'd0000000')
        self.edge = dict(caller=28, PC=11, end_PC=16, label='boom_batch_call_9_4_185', table=14,
                         call_RVA=at, adapter_RVA=864, outgoing=True)
        marker(16)
        emit('488b8c24 d0000000')
        relative('488d15', 1792)
        relative('4c8d05', 1856)
        emit('4c8b4c2430')
        relative('e8', 896)
        emit('48898424 d0000000')
        invoke(19, 800, 'd0000000')
        marker(22)
        self.multiply = here()
        emit('488b8424 c8000000 488b8c24 d0000000 480fafc1 48898424 c8000000')
        marker(23)
        self.result = here()
        emit('488b8424 c8000000 eb0c 488b4c2430')
        relative('e8', 928)
        emit('33c0 48898424 18010000')
        self.data[128:here()] = body
        self.materialized = dict(runtime_functions=[(128, here(), 0)])

    def at(self, start, size):
        return bytes(self.data[start:start+size])

    def virtual_section(self, start, size):
        return dict(flags=0x60000020 if start < 1200 else 0x40000040)

    def verify(self):
        linked = dict(execution_inferred=False, calls=[self.edge])
        return METRIC.verify(self, self.symbols, self.materialized, [self.method], self.labels, self.request,
                             {9: self.raw}, self.classes, self.fields, self.maps, linked, self.selected)

    def reject(self):
        with self.assertRaises(ValueError):
            self.verify()

    def test_linked_product(self):
        result = self.verify()
        self.assertEqual(result['products'], 1)
        self.assertFalse(result['execution_inferred'])
        row, = result['methods']
        self.assertEqual(row['return_RVA'], self.result)
        self.assertEqual([edge['PC'] for edge in row['edges']], [1, 4, 8, 11, 16, 19])
        self.assertEqual(len(row['records']), 2)

    def test_unscaled_long_uses_one_operand(self):
        self.method.update(max_stack=2, Code_hex='2ab40003b900040100c00005b60006ad', emitted_PCs=[0, 1, 4, 9, 12, 15])
        fields = [dict(self.fields[28][1], PC=1)]
        calls = [dict(c, PC=c['PC']-7) for c in self.request['calls'][1:]]
        plan, casts, product = METRIC._plan(self.method, self.raw, self.classes, fields, calls, self.selected)
        self.assertFalse(product)
        self.assertEqual(casts, {9: 'boom_t6'})
        self.assertEqual([e['PC'] for e in plan], [1, 4, 9, 12])

    def test_wrong_supplier_argument_count(self):
        self.method['Code_hex'] = self.method['Code_hex'].replace('040100', '040200')
        self.reject()

    def test_different_origin_of_direct_method(self):
        self.selected['12']['source_sha256'] = 'other'
        self.reject()

    def test_switched_direct_callee(self):
        self.request['calls'][0]['target'] = 16
        self.reject()

    def test_unrelated_field_constant(self):
        self.fields[28][1]['constant'] = 1
        self.reject()

    def test_different_supplier_table(self):
        self.edge['table'] += 1
        self.reject()

    def test_same_dispatch_site_but_wrong_caller(self):
        self.request['verified_interface_calls'][0]['caller'] += 1
        self.reject()

    def test_shifted_supplier_instruction(self):
        self.edge['call_RVA'] += 1
        self.reject()

    def test_shifted_type_descriptor(self):
        self.symbols['boom_t6'] += 8
        self.reject()

    def test_wrong_second_local(self):
        self.data[self.second+11+4] += 8
        self.reject()

    def test_wrong_multiplier_slot(self):
        self.data[self.multiply+12] = 200
        self.reject()

    def test_narrow_multiplication(self):
        self.data[self.multiply+16] = 0x40
        self.reject()

    def test_wrong_return_jump(self):
        self.data[self.result+9] += 1
        self.reject()

    def test_wrong_exception_target(self):
        self.symbols['boom_exception_materialize'] += 4
        self.reject()

    def test_pruned_dispatch_evidence(self):
        self.request['dispatch_rows_pruned'] = True
        self.reject()


if __name__ == '__main__':
    unittest.main()
