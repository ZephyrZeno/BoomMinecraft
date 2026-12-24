"""Validate the field references, exception destinations and Win64 query result."""
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'field_query', Path(__file__).resolve().parents[1] / 'scripts/original-field-query-linked.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Query(unittest.TestCase):
    def setUp(self):
        raw = bytes.fromhex('2a b40001 b40004 b900050100 ac')
        self.method = dict(UID=11, Class=3, Class_SHA256='f' * 64, Code_hex=raw.hex(),
                           Code_SHA256=hashlib.sha256(raw).hexdigest(), access=1,
                           descriptor='()I', name='size', max_locals=1, max_stack=1,
                           deferred_types=[], original_handlers=[], emitted_PCs=[0, 1, 4, 7, 12])
        self.fields = [dict(caller=11, PC=pc, end_PC=pc+3, opcode=180, constant=pc,
                            label='boom_field_map' + str(pc), map_id=pc, reference=True,
                            storage_bytes=8, field=dict(owner=owner, descriptor=desc))
                       for pc, owner, desc in [(1, 'View', 'LOuter;'), (4, 'Outer', 'LStore;')]]
        common = dict(label='boom_batch_call_3_5_185', opcode=185, constant=5)
        self.edge = dict(common, caller=11, PC=7, end_PC=12, kind='interface-dispatch',
                         member=dict(owner='Store', name='size', descriptor='()I', interface=True))
        self.site = dict(common, caller_class=3, class_sha256='f' * 64, diagnostic=None,
                         caller_methods=[11], dispatch=dict(interface=True), descriptor='()I')
        self.allocation = dict(label='boom_object_new', target_name='View', target_type=3, target_sha256='f'*64)

    def plan(self):
        return M.plan(self.method, self.fields, self.edge, self.site, self.allocation)

    def test_order(self):
        self.assertEqual([r['PC'] for r in self.plan()], [1, 4, 7])

    def test_changed_owner(self):
        self.fields[1]['field']['owner'] = 'Other'
        self.assertRaises(ValueError, self.plan)

    def test_wrong_field_type(self):
        for desc in ('LView;', 'LOuter', 'I', '[LOuter;'):
            self.fields[0]['field']['descriptor'] = desc
            self.assertRaises(ValueError, self.plan)

    def test_wrong_map_or_slot(self):
        for change in (dict(reference=False), dict(storage_bytes=4), dict(constant=5),
                       dict(label='other'), dict(map_id=6), dict(end_PC=6), dict(caller=4)):
            with self.assertRaises(ValueError):
                M.plan(self.method, [self.fields[0], dict(self.fields[1], **change)],
                       self.edge, self.site, self.allocation)

    def test_wrong_allocation(self):
        for change in (dict(target_name='Outer'), dict(target_type=1), dict(target_sha256='a'*64)):
            with self.assertRaises(ValueError):
                M.plan(self.method, self.fields, self.edge, self.site, dict(self.allocation, **change))

    def test_unexpected_signature_or_frame(self):
        for change in (dict(access=9), dict(access=33), dict(max_stack=3), dict(original_handlers=[0]),
                       dict(descriptor='()Z'), dict(deferred_types=[3]), dict(emitted_PCs=[0, 1, 7, 12])):
            with self.assertRaises(ValueError):
                M.plan(dict(self.method, **change), self.fields, self.edge, self.site, self.allocation)

    def test_different_interface(self):
        self.edge['member']['owner'] = 'Outer'
        self.assertRaises(ValueError, self.plan)

    def test_wrong_dispatch(self):
        for change in (dict(caller_class=9), dict(class_sha256='c'*64), dict(caller_methods=[11, 11]),
                       dict(caller_methods=[]), dict(diagnostic=6), dict(constant=4)):
            with self.assertRaises(ValueError):
                M.plan(self.method, self.fields, self.edge, dict(self.site, **change), self.allocation)

    def test_modified_instruction(self):
        raw = bytes.fromhex(self.method['Code_hex'])
        for i in range(len(raw)):
            data = bytearray(raw)
            data[i] ^= 1
            method = dict(self.method, Code_hex=data.hex(), Code_SHA256=hashlib.sha256(data).hexdigest())
            with self.subTest(i=i), self.assertRaises(ValueError):
                M.plan(method, self.fields, self.edge, self.site, self.allocation)


class RetainedFieldQuery(unittest.TestCase):
    def setUp(self):
        Query.setUp(self)
        self.bind_caller()

    def bind_caller(self):
        method = self.method
        self.target = dict(UID=11, ClassID=3, Class='View', name='size', descriptor='()I', access=1,
                           origin=dict(binary_name='View', sha256='f' * 64),
                           Code_SHA256=method['Code_SHA256'], already_selected_Code=False)
        self.location = dict(
            original=dict(UID=14, ClassID=6, Code_length=33, already_selected_Code=True,
                          origin=dict(sha256='b' * 64)),
            operation=dict(pc=12, next=17, opcode=185, operand={'Interface': dict(constant=24, count=1)}),
            member=dict(owner='Query', name='size', descriptor='()I', interface=True))
        self.call = dict(caller=14, PC=12, end_PC=17, label='boom_batch_call_6_24_185', table=7)
        self.caller_site = dict(caller_methods=[14, 19], caller_class=6, class_sha256='b' * 64,
                                label=self.call['label'], opcode=185, constant=24, descriptor='()I',
                                dispatch=dict(interface=True), table=7, resolved_method=55, diagnostic=None)
        self.table = dict(id=7, resolved_method=55, interface=True, diagnostic=None,
                          rows=[dict(receiver=2, target=None, error=13), dict(receiver=3, target=11, error=0)])

    def plan(self):
        return M.plan_from_dispatch(self.method, self.fields, self.edge, self.site, target=self.target,
                                    location=self.location, incoming=self.call, caller_site=self.caller_site,
                                    table=self.table)

    def test_interface_receiver_and_multiple_fields(self):
        self.assertEqual(self.plan(), Query.plan(self))
        self.assertEqual(self.table['rows'][0], dict(receiver=2, target=None, error=13))

    def test_one_field_no_allocation(self):
        raw = bytes.fromhex('2a b40001 b900050100 ac')
        self.method.update(Code_hex=raw.hex(), Code_SHA256=hashlib.sha256(raw).hexdigest(),
                           emitted_PCs=[0, 1, 4, 9])
        self.fields.pop()
        self.edge.update(PC=4, end_PC=9)
        self.edge['member']['owner'] = 'Outer'
        self.bind_caller()
        self.assertEqual([x['PC'] for x in self.plan()], [1, 4])

    def test_wrong_call_position_on_shared_site(self):
        self.call.update(PC=20, end_PC=25)
        self.assertRaises(ValueError, self.plan)

    def test_receiver_must_be_unique(self):
        row = self.table['rows'].pop()
        self.assertRaises(ValueError, self.plan)
        self.table['rows'].extend([row, row])
        self.assertRaises(ValueError, self.plan)

    def test_error_or_another_implementation(self):
        for target, error in [(None, 13), (11, 1), (12, 0)]:
            self.table['rows'][1].update(target=target, error=error)
            with self.subTest(target=target, error=error), self.assertRaises(ValueError):
                self.plan()

    def test_wrong_or_diagnostic_table(self):
        for change in (dict(id=8), dict(resolved_method=54), dict(interface=False), dict(diagnostic=12)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.table = dict(self.table, **change)
                self.plan()
            self.bind_caller()

    def test_different_code_or_source(self):
        for change in (dict(Code_SHA256='d' * 64), dict(ClassID=4), dict(already_selected_Code=True),
                       dict(origin=dict(binary_name='View', sha256='f' * 64, transformed=True))):
            self.target.update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.plan()
            self.bind_caller()

    def test_changed_incoming_signature_or_constant(self):
        self.location['member']['name'] = 'other'
        self.assertRaises(ValueError, self.plan)
        self.bind_caller()
        self.location['operation']['operand']['Interface']['constant'] = 23
        self.assertRaises(ValueError, self.plan)


class Flow(unittest.TestCase):
    def setUp(self):
        # Synthetic two-field method with a common exception target after the query.
        self.base = 0x2000
        self.materialize = self.base - 8
        self.body = bytearray()
        self.spans = {}
        self.calls = []
        jumps = []

        def emit(text):
            self.body.extend(bytes.fromhex(text))

        emit('488b8424 c0000000 48898424 c8000000')
        self.spans[0] = (1, 0, len(self.body))
        for pc in (1, 4):
            lo = len(self.body)
            emit('488b8c24 c8000000 488b542430')
            self.calls.append(dict(PC=pc, call_RVA=self.base+len(self.body)))
            emit('e800000000 4c8b542430 41833a00 7415 41c74204')
            self.body.extend(struct.pack('<I', pc))
            emit('41c74208 0b000000 e9')
            jumps.append(len(self.body))
            emit('00000000 488b00 48898424 c8000000')
            self.spans[pc] = (pc+3, lo, len(self.body))
        lo = len(self.body)
        emit('4c8b542430 41c74204 07000000 41c74208 0b000000 4883bc24 c8000000 00 751e'
             '4c8b542430 41c702 04000000 41c74204 07000000 41c74208 0b000000 eb43'
             '488b8424 c8000000 4889442440 488b4c2430 488d542440')
        self.calls.append(dict(PC=7, call_RVA=self.base+len(self.body)))
        emit('e800000000 4c8b542430 41833a00 751c 48898424 c8000000')
        self.spans[7] = (12, lo, len(self.body))
        emit('c78424 e8000000 0c000000 8b8424 c8000000 eb0c')
        self.throw = len(self.body)
        for address in jumps:
            struct.pack_into('<i', self.body, address, self.throw - address - 4)
        emit('488b4c2430 e8')
        self.body.extend(struct.pack('<i', self.materialize - self.base - len(self.body) - 4))
        emit('33c0 48898424 00010000')

    def flow(self):
        return M._flow(self.body, self.base, 11, self.spans, self.calls, self.materialize)

    def test_dereferences_before_next_use(self):
        result = self.flow()
        a, b = result['dereference_RVAs']
        self.assertLess(self.calls[0]['call_RVA'], a)
        self.assertLess(a, self.calls[1]['call_RVA'])
        self.assertLess(self.calls[1]['call_RVA'], b)
        self.assertLess(b, self.calls[2]['call_RVA'])
        self.assertEqual(result['throw_RVA'], self.base + self.throw)
        self.assertEqual(result['spill_RVA'], self.base + self.throw + 12)

    def test_corrupt_field_and_result_paths(self):
        # The shared call-site verifier independently checks each rel32 call.
        excluded = {r['call_RVA'] - self.base + n for r in self.calls for n in range(5)}
        for i in range(len(self.body)):
            if i in excluded:
                continue
            self.body[i] ^= 1
            with self.subTest(offset=i), self.assertRaises(ValueError):
                self.flow()
            self.body[i] ^= 1

    def test_missing_spill(self):
        del self.body[-1]
        self.assertRaises(ValueError, self.flow)
