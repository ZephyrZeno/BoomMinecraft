"""Check Win32 reference siblings and constructors exposed by a new value class."""
import unittest
from unittest.mock import patch

import jna_reference_constructor_batch as fixtures
from lookup_field_flow_linked import load


WIN = load('jna-win32-reference-batch')


class Win32References(unittest.TestCase):
    def setUp(self):
        f = self.fixture = fixtures.ReferenceConstructors()
        f.setUp()
        for cid in (1, 2, 3):
            raw = f.files[cid]
            raw.name = raw.cls['name'] = WIN.PACKAGE + '/Values$' + raw.name.split('/')[-1]
        f.files[3].parent = f.classes[3]['superclass'] = f.files[1].name
        f.stop['target'] = WIN.BASE.CODE._method(f, f.classes[1], 0, {})[0]
        f.update['pending_Class_IDs'] = []

    def prepare(self, **kwargs):
        f = self.fixture
        with patch.object(WIN.BASE.DISPATCH.V.I, '_cache', return_value=f):
            return WIN.prepare(f, f.selection, f.pending, f.directory, f.update, f.stop, **kwargs)

    def add_value(self):
        f = self.fixture
        cls = fixtures.ClassFile(4, WIN.PACKAGE + '/Values$Number', 'java/lang/Object',
                                 [(50, '<init>', '(I)V', 'b1'), (51, '<init>', '()V', 'b1')])
        f.files.append(cls)
        f.classes.append(cls.cls)
        f.update['pending_Class_IDs'].append(4)
        for slot in (0, 1):
            method = WIN.BASE.CODE._method(f, cls.cls, slot, {})[0]
            f.directory['records'].append(dict(owner=4, slot=slot, available=True, target_emitted=True,
                method=method['UID'], descriptor=method['descriptor'], source_sha256=cls.cls['origin']['sha256'],
                code_sha256=method['Code_SHA256']))
        # The selected constructor requests only the integer overload.
        sibling = f.files[2]
        sibling.methods[0]['body'] = bytes.fromhex('2ab70001bb00045903b7000357b1')
        parent = sibling.member
        sibling.member = lambda i: (dict(owner=cls.name, name='<init>', descriptor='(I)V', interface=False)
                                    if i == 3 else parent(i))
        method = WIN.BASE.CODE._method(f, sibling.cls, 0, {})[0]
        f.directory['records'][1]['code_sha256'] = method['Code_SHA256']
        f.pending['rows'][1]['original_Code_SHA256'] = method['Code_SHA256']

    def test_observed_first_then_siblings(self):
        self.fixture.pending['rows'].reverse()
        batch = self.prepare()
        self.assertEqual(batch['original_method_roots'][0]['UID'], 20)
        self.assertEqual(batch['sibling_default_ids'], [30])
        self.assertEqual(batch['required_class_ids'], [])
        self.assertEqual(batch['additional_virtual_ids'], [21, 40])

    def test_adjacent_package_excluded(self):
        self.fixture.classes[2]['name'] = WIN.PACKAGE + '/COM/Other'
        self.assertEqual(self.prepare()['sibling_default_ids'], [])

    def test_reflection_adds_other_value_constructor(self):
        self.add_value()
        batch = self.prepare()
        self.assertEqual(batch['required_class_ids'], [4])
        self.assertEqual(batch['value_constructor_ids'], [50, 51])
        self.assertEqual(batch['constructor_slots'], {20: 0, 30: 1, 50: 2, 51: 3})
        self.assertFalse(batch['linked'])

    def test_disabled_sibling_stays_disabled(self):
        self.add_value()
        self.fixture.update['retained_disabled_indices'] = [3]
        self.assertEqual(self.prepare()['value_constructor_ids'], [50])

    def test_disabled_required_value_constructor_rejected(self):
        self.add_value()
        self.fixture.update['retained_disabled_indices'] = [2]
        with self.assertRaises(ValueError):
            self.prepare()

    def test_value_class_must_be_pending(self):
        self.add_value()
        self.fixture.update['pending_Class_IDs'] = []
        with self.assertRaises(ValueError):
            self.prepare()

    def test_stale_reflection_metadata(self):
        self.add_value()
        row = self.fixture.directory['records'][-1]
        for key, value in [('slot', 0), ('owner', 1), ('code_sha256', 'old'),
                           ('source_sha256', 'old'), ('descriptor', '(I)V'), ('target_emitted', False)]:
            with self.subTest(field=key), patch.dict(row, {key: value}), self.assertRaises(ValueError):
                self.prepare()

    def test_reflection_counts_toward_limit(self):
        self.add_value()
        with self.assertRaises(ValueError):
            self.prepare(limit=5)

    def test_reject_wrong_stop(self):
        self.fixture.stop['failures'][0]['UID'] = 30
        with self.assertRaises(ValueError):
            self.prepare()

    def test_pending_class_and_pending_method_are_distinct(self):
        self.add_value()
        self.fixture.update['pending_method_UIDs'].append(51)
        with self.assertRaises(ValueError):
            self.prepare()


if __name__ == '__main__':
    unittest.main()
