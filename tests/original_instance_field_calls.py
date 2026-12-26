"""Source and layout tests for repeated instance field calls in an original method."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    'field_calls', Path(__file__).resolve().parents[1] / 'scripts/original-instance-field-calls.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class InstanceCalls(unittest.TestCase):
    def setUp(self):
        self.code = bytes.fromhex('2ab40001572a2ab40002b50002b1')
        decl = dict(name='copy', descriptor='()V', access=1)
        self.method = dict(decl, UID=42, Class=4, declared_slot=0, Class_SHA256='a' * 64,
                           Code_SHA256=sha256(self.code).hexdigest(), Code_hex=self.code.hex(),
                           emitted_PCs=[0, 1, 4, 5, 6, 7, 10, 13])
        fields = [dict(name='count', descriptor='S', access=1), dict(name='items', descriptor='[LObject;', access=1)]
        self.pool = {i: dict(owner='List', name=r['name'], descriptor=r['descriptor'])
                     for i, r in enumerate(fields, 1)}
        self.raw = SimpleNamespace(name='List', methods=[decl], fields=fields, member=self.pool.get,
                                   code=lambda _: dict(bytes=self.code))
        self.maps, packed = [], []
        for i, width, offset in ((1, 8, 8), (0, 2, 16)):
            packed.append(dict(member=dict(fields[i], owner=4, index=i), reference=bool(i),
                               storage_bytes=width, offset=offset))
            self.maps.append(dict(id=30+i, declaring_class=4, declaring_field=i, storage_bytes=width,
                                  reference=bool(i), rows=[dict(receiver_class=4, offset=offset)]))
        candidate = {'class': 4, 'reference_prefix': 2, 'payload_bytes': 24, 'fields': packed}
        self.layout = dict(name='List', class_id=4, candidate=candidate, diagnostic=None, source_sha256='a' * 64)

    def plan(self):
        return F.plan(self.method, self.raw, self.layout, self.maps)

    def test_packed_slot_order_and_repeated_access(self):
        sites = self.plan()
        self.assertEqual([(s['PC'], s['opcode'], s['index'], s['offset']) for s in sites],
                         [(1, 180, 0, 16), (7, 180, 1, 8), (10, 181, 1, 8)])
        self.assertEqual(F.calls(sites), [
            dict(caller=42, PC=pc, end_PC=pc+3, label=f'boom_field_map{fid}')
            for pc, fid in [(1, 30), (7, 31), (10, 31)]])
        self.maps.reverse()
        self.assertEqual(self.plan(), sites)

    def test_trace_and_digest(self):
        self.method['emitted_PCs'].remove(10)
        with self.assertRaises(ValueError):
            self.plan()
        self.method['emitted_PCs'].insert(-1, 10)
        self.method['Code_SHA256'] = 'b' * 64
        with self.assertRaises(ValueError):
            self.plan()

    def test_inherited_and_volatile_not_accepted(self):
        self.pool[1]['owner'] = 'Base'
        with self.assertRaises(ValueError):
            self.plan()
        self.pool[1]['owner'] = 'List'
        self.raw.fields[0]['access'] |= 0x40
        self.layout['candidate']['fields'][1]['member']['access'] |= 0x40
        with self.assertRaises(ValueError):
            self.plan()

    def test_map_identity_and_offset(self):
        for key, value in [('id', 30), ('declaring_class', 5), ('storage_bytes', 4),
                           ('reference', False), ('rows', [dict(receiver_class=4, offset=0)])]:
            with self.subTest(key=key):
                saved = deepcopy(self.maps)
                self.maps[0][key] = value
                with self.assertRaises(ValueError):
                    self.plan()
                self.maps = saved

    def test_duplicate_receiver_or_missing_map(self):
        self.maps[0]['rows'].append(dict(receiver_class=4, offset=8))
        with self.assertRaises(ValueError):
            self.plan()
        self.maps.pop(0)
        with self.assertRaises(ValueError):
            self.plan()

    def test_reference_boundary_and_alignment(self):
        self.layout['candidate']['reference_prefix'] = 3
        with self.assertRaises(ValueError):
            self.plan()
        self.layout['candidate']['reference_prefix'] = 2
        self.layout['candidate']['fields'][1]['offset'] = 17
        self.maps[1]['rows'][0]['offset'] = 17
        with self.assertRaises(ValueError):
            self.plan()

    def external_case(self):
        self.pool[2]['owner'] = 'Parent'
        self.layout['defining_loader'] = 'vanilla-application'
        other = deepcopy(self.layout)
        other.update(class_id=5, name='Parent', defining_loader='bootstrap', source_sha256='b' * 64)
        other['candidate']['class'] = 5
        for item in other['candidate']['fields']:
            item['member']['owner'] = 5
        self.layouts = {4: self.layout, 5: other}
        self.foreign = SimpleNamespace(name='Parent', fields=deepcopy(self.raw.fields))
        self.maps.append(dict(self.maps[0], id=51, declaring_class=5,
                              rows=[dict(receiver_class=5, offset=8)]))
        classes = {key: dict(id=key, name=row['name'], method_ids=[42] if key == 4 else [],
                             origin=dict(sha256=row['source_sha256'], loader=row['defining_loader']))
                   for key, row in self.layouts.items()}
        self.lookups = []

        def lookup(loader, name):
            self.lookups.append((loader, name))
            return next((cls for cls in classes.values() if cls['name'] == name), None)

        self.sources = SimpleNamespace(classes=classes, lookup=lookup,
                                       raw=lambda cls: self.raw if cls['id'] == 4 else self.foreign)

    def resolved(self):
        return F.plan_resolved(self.method, self.sources, self.layouts, self.maps)

    def interface_case(self, code='b1'):
        self.external_case()
        self.raw.access = self.sources.classes[4]['access'] = 0x601
        self.raw.fields = []
        self.layout['candidate'] = None
        self.code = bytes.fromhex(code)
        self.method['descriptor'] = self.raw.methods[0]['descriptor'] = '(LParent;)V'
        self.method.update(Code_hex=code, Code_SHA256=sha256(self.code).hexdigest(),
                           emitted_PCs=[op['pc'] for op in F.IR.stream(self.code)])

    def test_interface_code_without_instance_storage(self):
        self.interface_case()
        self.raw.fields = [dict(access=0x19)]
        self.assertEqual(self.plan(), [])
        self.assertEqual(self.resolved(), [])

    def test_interface_code_can_read_concrete_owner(self):
        self.interface_case('2bb4000257b1')
        site, = self.resolved()
        self.assertEqual((site['caller'], site['PC'], site['map_id']), (42, 1, 51))
        self.assertRaises(ValueError, self.plan)
        self.layouts[5]['candidate'] = None
        self.assertRaises(ValueError, self.resolved)

    def test_interface_code_cannot_use_interface_as_field_owner(self):
        self.interface_case('2bb4000257b1')
        self.pool[2]['owner'] = 'List'
        self.assertRaises(ValueError, self.resolved)
        self.raw.fields = [dict(access=1)]
        self.assertRaises(ValueError, self.plan)
        self.assertRaises(ValueError, self.resolved)

    def test_interface_code_requires_matching_flags_and_layout(self):
        self.interface_case()
        self.sources.classes[4]['access'] = 1
        self.assertRaises(ValueError, self.resolved)
        self.raw.access = 1
        self.assertRaises(ValueError, self.plan)
        self.assertRaises(ValueError, self.resolved)
        self.setUp()
        self.external_case()
        self.raw.access = self.sources.classes[4]['access'] = 0x601
        self.assertRaises(ValueError, self.resolved)

    def test_interface_code_binds_caller_origin_and_positions(self):
        self.interface_case()
        for key, value in (('defining_loader', 'bootstrap'), ('source_sha256', 'f' * 64),
                           ('name', 'Other'), ('diagnostic', 'invalid')):
            with self.subTest(key=key):
                original = self.layout[key]
                self.layout[key] = value
                self.assertRaises(ValueError, self.resolved)
                self.layout[key] = original
        self.method['emitted_PCs'] = [1]
        self.assertRaises(ValueError, self.resolved)
        self.method['emitted_PCs'] = [0]
        self.method['Code_SHA256'] = 'c' * 64
        self.assertRaises(ValueError, self.resolved)

    def test_mixed_owners_use_declaring_slots_and_callers_loader(self):
        self.external_case()
        sites = self.resolved()
        self.assertEqual([(s['caller'], s['PC'], s['map_id']) for s in sites],
                         [(42, 1, 30), (42, 7, 51), (42, 10, 51)])
        self.assertEqual(self.lookups, [('vanilla-application', 'List'), ('vanilla-application', 'Parent')])

    def test_external_caller_slot_must_match_method_id(self):
        self.external_case()
        self.sources.classes[4]['method_ids'][0] = 99
        self.assertRaises(ValueError, self.resolved)

    def test_external_layout_must_have_same_origin(self):
        self.external_case()
        for key in ('source_sha256', 'defining_loader'):
            with self.subTest(key=key):
                old = self.layouts[5][key]
                self.layouts[5][key] = 'different'
                self.assertRaises(ValueError, self.resolved)
                self.layouts[5][key] = old

    def test_external_owner_cannot_be_generated(self):
        self.external_case()
        self.sources.classes[5]['origin']['generated'] = True
        self.assertRaises(ValueError, self.resolved)

    def test_symbolic_owner_must_declare_the_field(self):
        self.external_case()
        self.foreign.fields[1]['name'] = 'other'
        self.layouts[5]['candidate']['fields'][0]['member']['name'] = 'other'
        self.assertRaises(ValueError, self.resolved)

    def test_external_map_cannot_reuse_identical_caller_slot(self):
        self.external_case()
        self.maps.pop()
        self.assertRaises(ValueError, self.resolved)

    def test_missing_external_layout(self):
        self.external_case()
        del self.layouts[5]
        self.assertRaises(ValueError, self.resolved)

    def test_external_owner_lookup_must_match_constant_pool(self):
        self.external_case()
        self.pool[2]['owner'] = 'Missing'
        self.assertRaises(ValueError, self.resolved)


if __name__ == '__main__':
    unittest.main()
