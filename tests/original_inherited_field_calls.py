"""Test instance-field resolution by name and descriptor through the receiver's hierarchy."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    'inherited_calls', Path(__file__).resolve().parents[1] / 'scripts/original-inherited-field-calls.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class InheritedCalls(unittest.TestCase):
    def setUp(self):
        self.classes, self.raw = {}, {}
        for cid, name, parent, interfaces, access in (
                (1, 'p/Sub', 'p/Middle', ['p/Flag'], 1),
                (2, 'p/Middle', 'p/Base', [], 1),
                (3, 'p/Base', 'java/lang/Object', [], 1),
                (4, 'p/Flag', 'java/lang/Object', [], 0x601)):
            origin = dict(loader='app', sha256=str(cid) * 64)
            self.classes[cid] = dict(id=cid, name=name, origin=origin, superclass=parent,
                                     interfaces=interfaces, access=access, method_ids=[42] if cid == 1 else [])
            self.raw[cid] = SimpleNamespace(name=name, parent=parent, interfaces=list(interfaces),
                                           access=access, fields=[])
        self.sources = SimpleNamespace(classes=self.classes, raw=lambda cls: self.raw[cls['id']],
                                       lookup=self.lookup)
        self.field = dict(name='stored', descriptor='LObject;', access=4)
        self.raw[3].fields.append(self.field)
        code = bytes.fromhex('2ab40001b0')
        decl = dict(name='value', descriptor='()LObject;', access=1)
        raw = self.raw[1]
        raw.methods = [decl]
        raw.code = lambda _: dict(bytes=code)
        raw.member = lambda _: dict(owner=raw.name, name='stored', descriptor='LObject;')
        self.method = dict(decl, Class=1, UID=42, declared_slot=0, Class_SHA256='1' * 64,
                           Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(), emitted_PCs=[0, 1, 4])
        self.maps = [dict(id=18, declaring_class=3, declaring_field=0, reference=True, storage_bytes=8,
                          rows=[dict(receiver_class=3, offset=0), dict(receiver_class=1, offset=8)])]
        self.layouts = {1: self.layout(1, 8), 3: self.layout(3, 0)}

    def lookup(self, loader, name):
        return next((c for c in self.classes.values() if c['name'] == name
                     and c['origin']['loader'] == loader), None)

    def layout(self, cid, offset):
        field = dict(member=dict(self.field, owner=3, index=0), reference=True, storage_bytes=8, offset=offset)
        candidate = {'class': cid, 'fields': [field], 'reference_prefix': 2, 'payload_bytes': 16}
        return dict(class_id=cid, name=self.raw[cid].name, candidate=candidate, diagnostic=None,
                    defining_loader='app', source_sha256=str(cid) * 64)

    def plan(self):
        return M.plan(self.method, self.sources, self.layouts, self.maps)

    def test_distinct_declaring_and_receiver_offsets(self):
        before = deepcopy(self.layouts)
        site, = self.plan()
        self.assertEqual(site['resolution'], [1, 2, 3])
        self.assertEqual((site['symbolic_owner'], site['field']['owner']), ('p/Sub', 'p/Base'))
        self.assertEqual((site['offset'], site['receiver_offset']), (0, 8))
        self.assertEqual(self.layouts, before)

    def test_nearer_match_wins(self):
        self.raw[2].fields.append(dict(self.field))
        with self.assertRaises(ValueError):
            self.plan()

    def test_different_descriptor_does_not_hide_base(self):
        self.raw[2].fields.append(dict(self.field, descriptor='I'))
        self.assertEqual(self.plan()[0]['declaring_class'], 3)

    def test_interface_field_precedes_superclass(self):
        self.raw[4].fields.append(dict(self.field, access=0x19))
        with self.assertRaisesRegex(ValueError, 'interface'):
            self.plan()

    def test_wrong_loader(self):
        self.classes[2]['origin']['loader'] = 'other'
        with self.assertRaises(ValueError):
            self.plan()

    def test_wrong_receiver_offset(self):
        self.maps[0]['rows'][1]['offset'] = 0
        with self.assertRaisesRegex(ValueError, 'receiver-specific'):
            self.plan()

    def test_missing_or_duplicate_inherited_storage(self):
        fields = self.layouts[1]['candidate']['fields']
        for value in ([], fields + fields):
            self.layouts[1]['candidate']['fields'] = value
            with self.assertRaises(ValueError):
                self.plan()

    def test_private_ancestor(self):
        self.field['access'] = 2
        with self.assertRaisesRegex(ValueError, 'Inaccessible'):
            self.plan()

    def test_interface_cycle(self):
        self.raw[4].interfaces = self.classes[4]['interfaces'] = ['p/Flag']
        with self.assertRaises(ValueError):
            self.plan()

    def test_superclass_cycle(self):
        self.raw[2].parent = self.classes[2]['superclass'] = 'p/Sub'
        with self.assertRaises(ValueError):
            self.plan()


if __name__ == '__main__':
    unittest.main()
