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
