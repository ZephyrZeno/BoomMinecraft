"""Check call identity and operand order for factories that construct a key/value pair."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    'allocation_plan', Path(__file__).resolve().parents[1] / 'scripts/original-allocation-call-plan.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Allocation(unittest.TestCase):
    def setUp(self):
        origin = dict(loader='app', sha256='a' * 64)
        self.factory = dict(name='Factory', id=1, origin=origin, method_ids=[40])
        self.pair = dict(name='Pair', id=2, origin=dict(loader='app', sha256='b' * 64),
                         method_ids=[41], access=1)
        classes = {1: self.factory, 2: self.pair}
        self.sources = SimpleNamespace(classes=classes, raw=lambda c: self.raw if c == self.factory else self.owner,
                                       lookup=lambda loader, name: {'Factory': self.factory, 'Pair': self.pair}.get(name))
        field = dict(name='items', descriptor='LItems;', access=1)
        ctor = dict(name='<init>', descriptor='(LObject;LObject;)V', access=1)
        self.pool = {1: dict(field, owner='Factory'),
                     2: dict(name='get', descriptor='(I)LObject;', owner='Items', interface=False),
                     3: dict(name=ctor['name'], descriptor=ctor['descriptor'], owner='Pair', interface=False)}
        self.owner = SimpleNamespace(name='Pair', methods=[ctor], code=lambda _: dict(bytes=b'\xb1'))
        decl = dict(name='entry', descriptor='(I)LPair;', access=1)
        self.raw = SimpleNamespace(name='Factory', methods=[decl], fields=[field], member=self.pool.get,
                                   class_name=lambda i: 'Pair' if i == 4 else 'Other',
                                   code=lambda _: dict(bytes=self.code, max_stack=5, handlers=[]))
        self.method = dict(decl, Class=1, UID=40, Class_SHA256=origin['sha256'], declared_slot=0,
                           max_stack=5, original_handlers=[])
        self.body('bb0004592ab400011bb600022ab400011bb60002b70003b0')
        packed = dict(member=dict(field, owner=1, index=0), offset=0, storage_bytes=8, reference=True)
        candidate = {'class': 1, 'reference_prefix': 1, 'payload_bytes': 8, 'fields': [packed]}
        self.layouts = {1: dict(class_id=1, name='Factory', source_sha256=origin['sha256'], defining_loader='app',
                                diagnostic=None, candidate=candidate)}
        self.maps = [dict(id=20, declaring_class=1, declaring_field=0, storage_bytes=8,
                          reference=True, rows=[dict(receiver_class=1, offset=0)])]
        site = dict(label='get', constant=2, diagnostic=None, opcode=182, caller_class=1,
                    class_sha256=origin['sha256'], caller_methods=[40], resolved_method=42,
                    descriptor=self.pool[2]['descriptor'])
        self.selected = dict(name='<init>', descriptor=ctor['descriptor'], class_id=2,
                             source_sha256='b' * 64, code_sha256=sha256(b'\xb1').hexdigest())
        self.selection = dict(selected_methods={'41': self.selected}, selected_dispatch_sites={'get': site})
        self.calls = [dict(caller=40, PC=pc, end_PC=pc + 3, opcode=182, constant=2, member=deepcopy(self.pool[2]),
                           kind='virtual-dispatch', target=42, label='get') for pc in (9, 17)]
        self.calls.append(dict(caller=40, PC=20, end_PC=23, opcode=183, constant=3, member=deepcopy(self.pool[3]),
                               target=41, defining_class=2, label='boom_m41', kind='selected'))

    def body(self, hex_code):
        self.code = bytes.fromhex(hex_code)
        self.method.update(Code_hex=hex_code, Code_SHA256=sha256(self.code).hexdigest(),
                           emitted_PCs=[op['pc'] for op in M.IR.stream(self.code)])

    def plan(self):
        return M.plan(self.method, self.sources, self.selection, self.calls, self.layouts, self.maps)

    def captures(self, loads='2a2c2b'):
        self.method['max_locals'] = 3
        self.body('bb000459' + loads + 'b70003b0')
        for row in (self.method, self.raw.methods[0]):
            row['descriptor'] = '(LObject;LObject;)LPair;'
        ctor = self.calls[-1]
        self.calls = [ctor]
        ctor.update(PC=len(self.code)-4, end_PC=len(self.code)-1)
        for row in (self.pool[3], ctor['member'], self.owner.methods[0], self.selected):
            row['descriptor'] = '(LFactory;LObject;LObject;)V'

    def test_capture_reordered_references(self):
        self.captures()
        self.assertEqual(self.plan()['allocation'], 2)
        self.assertEqual(M._capture_slots(self.method), [dict(PC=4, local=0), dict(PC=5, local=2),
                                                        dict(PC=6, local=1)])

    def test_capture_indexed_and_repeated_references(self):
        self.captures('2a19021902')
        self.assertEqual(self.plan()['steps'][-1]['PC'], 9)
        self.assertEqual([s['local'] for s in M._capture_slots(self.method)], [0, 2, 2])
        self.captures('2a2d2c')
        for row in (self.method, self.raw.methods[0]):
            row['descriptor'] = '(LObject;LObject;LObject;)LPair;'
        self.method['max_locals'] = 4
        self.assertEqual(self.plan()['allocation'], 2)
        self.assertEqual([s['local'] for s in M._capture_slots(self.method)], [0, 3, 2])

    def test_capture_missing_local_or_primitive(self):
        for loads in ('2a2d2b', '2a19032b', '2a1b2b'):
            with self.subTest(loads=loads):
                self.captures(loads)
                self.assertRaises(ValueError, self.plan)
                self.assertRaises(ValueError, M._capture_slots, self.method)
        self.captures()
        for row in (self.method, self.raw.methods[0]):
            row['descriptor'] = '(LObject;I)LPair;'
        self.assertRaises(ValueError, self.plan)
        self.assertRaises(ValueError, M._capture_slots, self.method)

    def capture_code(self):
        self.captures()
        assembly = ''.join(f'boom_m40_body_L{pc}:\n mov DWORD PTR [rsp+280], {pc}\n'
                           for pc in self.method['emitted_PCs'])
        marker = lambda pc: bytes.fromhex('c7842418010000') + pc.to_bytes(4, 'little')
        load = lambda slot: bytes.fromhex('488b8424') + slot.to_bytes(4, 'little')
        save = lambda slot: bytes.fromhex('48898424') + slot.to_bytes(4, 'little')
        body = bytes.fromhex('488b02') + save(192) + bytes.fromhex('488b4208') + save(200)
        body += bytes.fromhex('488b4210') + save(208) + marker(0) + save(216)
        body += marker(3) + load(216) + save(224)
        for i, src in enumerate((192, 208, 200)):
            body += marker(4+i) + load(src) + save(232 + 8*i)
        body += marker(7)
        for i in range(4):
            body += load(224 + 8*i) + bytes.fromhex('48894424') + bytes([64 + 8*i])
        body += bytes.fromhex('488b4c2430488d542440')
        return body + bytes.fromhex('e800000000') + marker(10) + load(216), assembly, len(body)

    def test_capture_linked_inputs_and_return(self):
        body, assembly, call = self.capture_code()
        self.assertEqual(M._capture_moves(body, self.method, assembly, call), M._capture_slots(self.method))
        self.assertRaises(ValueError, M._capture_moves, body, self.method, assembly, call + 1)

    def test_capture_linked_swaps_cannot_hide_behind_identical_types(self):
        body, assembly, call = self.capture_code()
        for old, new in (('488b4210', '488b4208'), ('488b8424d0', '488b8424c8'),
                         ('48898424e0', '48898424e8'), ('4889442450', '4889442458'),
                         ('488b8424d8', '488b8424e0')):
            with self.subTest(old=old):
                wrong = body.replace(bytes.fromhex(old), bytes.fromhex(new))
                self.assertRaises(ValueError, M._capture_moves, wrong, self.method, assembly, call)
        self.assertRaises(ValueError, M._capture_moves, body[:-1], self.method, assembly, call)

    def test_repeated_sites_are_ordered_by_bytecode(self):
        self.calls.reverse()
        plan = self.plan()
        self.assertEqual(plan['allocation'], 2)
        self.assertEqual([(x['PC'], x['label']) for x in plan['steps']],
                         [(0, 'boom_class_ensure32'), (0, 'boom_object_new'), (5, 'boom_field_map20'),
                          (9, 'get'), (13, 'boom_field_map20'), (17, 'get'), (20, 'boom_m41')])

    def test_accessor_without_allocation(self):
        self.body('2ab40001b0')
        self.calls.clear()
        plan = self.plan()
        self.assertIsNone(plan['allocation'])
        self.assertEqual([f['PC'] for f in plan['fields']], [1])

    def use_int_argument(self):
        self.body('bb0004592ab400012bb60002b70003b0')
        for row in (self.method, self.raw.methods[0]):
            row['descriptor'] = '(LAxis;)LPair;'
        call, _, ctor = self.calls
        self.calls = [call, ctor]
        ctor.update(PC=12, end_PC=15)
        for row in (self.pool[2], call['member'], self.selection['selected_dispatch_sites']['get']):
            row['descriptor'] = '(LAxis;)I'
        for row in (self.pool[3], ctor['member'], self.owner.methods[0], self.selected):
            row['descriptor'] = '(I)V'

    def test_virtual_int_result_supplies_constructor_argument(self):
        self.use_int_argument()
        plan = self.plan()
        self.assertEqual(plan['allocation'], 2)
        self.assertEqual([(s['PC'], s['label']) for s in plan['steps']],
                         [(0, 'boom_class_ensure32'), (0, 'boom_object_new'), (5, 'boom_field_map20'),
                          (9, 'get'), (12, 'boom_m41')])

    def test_inherited_factory_field_requires_subclass_offset(self):
        self.use_int_argument()
        self.factory.update(superclass='Base', interfaces=[], access=1)
        self.raw.parent, self.raw.interfaces, self.raw.access = 'Base', [], 1
        base = dict(id=3, name='Base', superclass='', interfaces=[], access=1, method_ids=[],
                    origin=dict(loader='app', sha256='c' * 64))
        base_raw = SimpleNamespace(name='Base', parent=None, interfaces=[], access=1, fields=self.raw.fields)
        self.raw.fields = []
        classes = self.sources.classes
        classes[3] = base
        self.sources.raw = lambda cls: {1: self.raw, 2: self.owner, 3: base_raw}[cls['id']]
        self.sources.lookup = lambda loader, name: next(c for c in classes.values() if c['name'] == name)
        self.layouts[1]['candidate']['fields'][0]['member']['owner'] = 3
        self.layouts[3] = dict(deepcopy(self.layouts[1]), class_id=3, name='Base', source_sha256='c' * 64)
        self.layouts[3]['candidate']['class'] = 3
        self.maps[0]['declaring_class'] = 3
        self.maps[0]['rows'].append(dict(receiver_class=3, offset=0))
        args = self.method, self.sources, self.selection, self.calls, self.layouts, self.maps
        field, = M.plan(*args, inherited=True)['fields']
        self.assertEqual((field['resolution'], field['receiver_offset']), ([1, 3], 0))
        self.maps[0]['rows'][0]['offset'] = 8
        self.assertRaisesRegex(ValueError, 'receiver-specific', M.plan, *args, inherited=True)

    def test_reference_local_cannot_be_loaded_as_int(self):
        self.use_int_argument()
        self.body(self.code.hex().replace('2bb6', '1bb6'))
        self.assertRaisesRegex(ValueError, 'Wrong local type', self.plan)

    def test_virtual_int_result_cannot_initialize_reference_parameter(self):
        self.use_int_argument()
        for row in (self.pool[3], self.calls[-1]['member'], self.owner.methods[0], self.selected):
            row['descriptor'] = '(LObject;)V'
        self.assertRaisesRegex(ValueError, 'Wrong constructor', self.plan)

    def test_virtual_int_result_cannot_be_returned_as_reference(self):
        self.use_int_argument()
        self.body('2ab400012bb60002b0')
        self.calls = [dict(self.calls[0], PC=5, end_PC=8)]
        self.assertRaisesRegex(ValueError, 'Invalid reference return', self.plan)

    def test_missing_duplicate_or_extra_site(self):
        calls = self.calls
        for self.calls in (calls[1:], calls + calls[:1], calls + [dict(calls[0], PC=12)]):
            with self.assertRaises(ValueError):
                self.plan()

    def test_mismatched_source_call(self):
        for change in [dict(constant=1), dict(caller=41), dict(end_PC=15), dict(target=41),
                       dict(opcode=184), dict(label='other'), dict(member=self.pool[3])]:
            with self.subTest(change=change):
                before = self.calls[0]
                self.calls[0] = dict(before, **change)
                with self.assertRaises(ValueError):
                    self.plan()
                self.calls[0] = before

    def test_class_and_constructor_must_agree(self):
        self.body(self.method['Code_hex'].replace('bb0004', 'bb0005'))
        with self.assertRaises(ValueError):
            self.plan()
        self.body(self.method['Code_hex'].replace('bb0005', 'bb0004'))
        self.pair['method_ids'] = [43]
        with self.assertRaises(ValueError):
            self.plan()

    def test_constructor_code_changed(self):
        self.selected['code_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.plan()

    def test_abstract_allocation(self):
        self.pair['access'] |= 0x400
        with self.assertRaises(ValueError):
            self.plan()

    def test_no_use_before_initialization(self):
        code = self.method['Code_hex']
        for body in (code.replace('592a', '591b'), code.replace('592a', '2a2a'), 'bb000459b0',
                     code.replace('1bb6', '2ab6'), code.replace('03b0', '03b1')):
            self.body(body)
            with self.assertRaises(ValueError):
                self.plan()

    def test_primitive_field_rejected(self):
        self.maps[0]['reference'] = False
        with self.assertRaises(ValueError):
            self.plan()

    def test_exception_handler_requires_separate_control_flow(self):
        self.method['original_handlers'] = [dict(start=0, end=3, handler=4)]
        with self.assertRaises(ValueError):
            self.plan()


if __name__ == '__main__':
    unittest.main()
