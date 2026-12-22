"""Check runtime package and receiver storage for inherited external fields."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import unittest

import original_inherited_field_calls as fixtures


spec = spec_from_file_location('package_fields', Path(__file__).resolve().parents[1]
                               / 'scripts/original-package-field-calls.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class PackageFields(unittest.TestCase):
    def setUp(self):
        self.data = data = fixtures.InheritedCalls()
        data.setUp()
        data.classes[1]['method_ids'] = []
        data.classes[5] = dict(id=5, name='p/Reader', origin=dict(loader='app', sha256='5' * 64),
                               superclass='java/lang/Object', interfaces=[], access=1, method_ids=[42])
        data.raw[5] = SimpleNamespace(name='p/Reader', parent='java/lang/Object', interfaces=[], access=1,
                                      fields=[], member=data.raw[1].member, code=data.raw[1].code,
                                      methods=data.raw[1].methods)
        data.method.update(Class=5, Class_SHA256='5' * 64)

    def plan(self):
        d = self.data
        return M.plan(d.method, d.sources, d.layouts, d.maps)

    def test_distinct_layouts(self):
        site, = self.plan()
        self.assertEqual(site['resolution'], [1, 2, 3])
        self.assertEqual(site['symbolic_owner'], 'p/Sub')
        self.assertEqual(site['declaring_class'], 3)
        self.assertEqual((site['offset'], site['receiver_offset']), (0, 8))

    def test_different_package(self):
        self.data.classes[5]['name'] = self.data.raw[5].name = 'q/Reader'
        self.assertRaises(ValueError, self.plan)

    def test_wrong_loader(self):
        self.data.classes[1]['origin']['loader'] = 'other'
        self.assertRaises(ValueError, self.plan)

    def test_other_owner(self):
        self.data.method['Class_SHA256'] = 'a' * 64
        self.assertRaises(ValueError, self.plan)

    def test_missing_receiver(self):
        self.data.maps[0]['rows'].pop()
        self.assertRaises(ValueError, self.plan)

    def test_private(self):
        self.data.field['access'] = 2
        self.assertRaises(ValueError, self.plan)

    def test_wrong_receiver_width(self):
        self.data.layouts[1]['candidate']['fields'][0]['storage_bytes'] = 4
        self.assertRaises(ValueError, self.plan)

    def test_offset_outside_payload(self):
        self.data.layouts[1]['candidate']['fields'][0]['offset'] = 16
        self.assertRaises(ValueError, self.plan)

    def test_ambiguous_inherited_storage(self):
        fields = self.data.layouts[1]['candidate']['fields']
        fields.append(fields[0].copy())
        self.assertRaises(ValueError, self.plan)


if __name__ == '__main__':
    unittest.main()
