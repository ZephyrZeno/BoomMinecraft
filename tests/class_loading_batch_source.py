"""Preserve old Class identities while adding multiple ordinary Lambda records."""
from copy import deepcopy
from struct import pack
import unittest

from management_library import load

B = load('class-loading-batch-source')


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.old = dict(type_capacity=7, method_capacity=25, field_capacity=6, runtime_rows=5,
                        all_slots=[12], all_normal_additions=[dict(type_id=6)], templates=['factory'])
        self.prior = bytes(range(7 * 16))
        records, self.mirrors = [], {}
        for i, name in enumerate(('application', 'platform')):
            cid = 7 + i
            shape = dict(component=None, superclass=1, loader=2 - i, module=14, flags=2,
                         raw_access=4144, major=65)
            self.mirrors[cid] = dict(shape, present=True)
            records.append(dict(class_id=cid, type_id=cid, class_mirror=dict(shape, type_id=cid),
                                methods=[dict(id=25 + i * 2 + j, class_id=cid, name=n)
                                         for j, n in enumerate(('<init>', 'apply'))],
                                layout=dict(fields=[dict(id=6)] if not i else []),
                                contract=dict(host=dict(origin=dict(loader=name))), origin=dict(loader=name)))
        self.new = dict(deepcopy(self.old), old_type_capacity=7, type_capacity=9, method_capacity=29,
                        field_capacity=7, runtime_rows=7, new_normal_additions=records,
                        all_normal_additions=deepcopy(self.old['all_normal_additions']) + records)

    def project(self):
        return B.registry_rows(self.old, self.new, self.mirrors, self.prior)

    def test_append_unnamed_rows_in_declared_order(self):
        self.assertEqual(self.project(), self.prior + pack('<8I', 0xffffffff, 2, 4, 0, 0xffffffff, 1, 4, 0))

    def test_existing_history_is_immutable(self):
        self.new['all_normal_additions'][0]['type_id'] = 5
        self.assertRaises(ValueError, self.project)

    def test_changed_loader_or_mirror(self):
        record = self.new['new_normal_additions'][0]
        record['origin']['loader'] = 'platform'
        self.assertRaises(ValueError, self.project)
        record['origin']['loader'] = 'application'
        self.mirrors[7]['module'] = 3
        self.assertRaises(ValueError, self.project)

    def test_method_ids_and_constructor_order(self):
        self.new['new_normal_additions'][1]['methods'][0]['id'] = 28
        self.assertRaises(ValueError, self.project)
        self.new['new_normal_additions'][1]['methods'][0]['id'] = 27
        self.new['new_normal_additions'][0]['methods'][0]['name'] = '<clinit>'
        self.assertRaises(ValueError, self.project)

    def test_no_gaps_in_capture_storage(self):
        self.new['new_normal_additions'][0]['layout']['fields'][0]['id'] = 7
        self.assertRaises(ValueError, self.project)

    def test_disallow_new_named_classes(self):
        self.new['all_named_additions'] = [dict(type_id=8)]
        self.assertRaises(ValueError, self.project)

    def test_registry_extent_is_explicit(self):
        self.prior += bytes(16)
        self.assertRaises(ValueError, self.project)

    def test_generation_uses_inputs_and_ordered_type_ids(self):
        rows = self.new['new_normal_additions']
        inputs = [dict(path='owner', digest=dict(size=12, sha256='c' * 64))]
        epoch, digest = B.generation(inputs, rows, 5)
        self.assertEqual((epoch, digest), B.generation(deepcopy(inputs), deepcopy(rows), 5))
        self.assertRaises(ValueError, B.generation, inputs, rows[::-1], 5)
        self.assertRaises(ValueError, B.generation, inputs, rows, epoch)
        inputs[0]['digest']['size'] += 1
        self.assertNotEqual(B.generation(inputs, rows, 5)[0], epoch)
