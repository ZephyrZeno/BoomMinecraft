"""Selector-discovered initializer Code is part of a virtual dependency batch."""
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

from original_entry_dispatch_batch import ClassFile
import original_new_dispatch_closure as examples


spec = importlib.util.spec_from_file_location(
    'initializer_dispatch', Path(__file__).resolve().parents[1] /
    'scripts/original-initializer-dispatch-batch.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class InitializerDispatch(unittest.TestCase):
    def setUp(self):
        example = examples.ReceiverClosure()
        example.setUp()
        self.f, self.initial, self.delta = example.f, example.initial, example.delta
        item = ClassFile('New', 7, [(8, '<clinit>', '()V', 8, 'b80001 b1'),
                                     (9, 'initHelper', '()V', 10, 'b1')])
        item.refs[1] = dict(owner='New', name='initHelper', descriptor='()V', interface=False)
        self.f.files['New'] = item
        self.f.classes.append(item.cls)
        self.state = dict(class_id=7, name='New', source_sha256=item.cls['origin']['sha256'],
                          initializer=dict(method=8, assembly_emitted=True,
                                           code_sha256=hashlib.sha256(item.bodies[0]).hexdigest()))
        self.delta.update(new_Class_states=[self.state], new_method_ids=[2, 8, 9])

    def expand(self, limit=16):
        with patch.object(M.R.R.Q.V.I, '_cache', return_value=self.f.cache):
            return M.expand(self.f, self.f.selection, self.initial, self.delta,
                            ['boom_m4'], max_methods=limit)

    def test_complete_class_and_receiver_methods(self):
        before = deepcopy((self.initial, self.delta))
        result = self.expand()
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [2, 8, 9, 4, 5])
        self.assertEqual(result['implicit_initializer_ids'], [8])
        self.assertEqual(result['initializer_method_ids'], [8, 9])
        self.assertEqual(before, (self.initial, self.delta))
        self.assertFalse(result['actual_graph_installed'] or result['executed'])

    def test_explicit_initializer_is_not_added_twice(self):
        self.initial = M.complete_initializers(self.f, self.f.selection, self.initial, self.delta)
        result = self.expand()
        self.assertEqual(result['implicit_initializer_ids'], [])
        self.assertEqual(len(result['original_method_roots']), 5)

    def test_wrong_class_identity_or_code(self):
        for record, changes in [(self.state, dict(class_id=-1, name='Other', source_sha256='0' * 64)),
                                (self.state['initializer'], dict(method=9, assembly_emitted=False,
                                                                 code_sha256='f' * 64))]:
            for field, value in changes.items():
                with self.subTest(field=field), patch.dict(record, {field: value}):
                    self.assertRaises(ValueError, self.expand)

    def test_incomplete_or_unexplained_methods(self):
        for ids in ([2, 8], [8, 9], [2, 8, 9, 4], [2, 8, 9, 9]):
            with self.subTest(ids=ids), patch.dict(self.delta, new_method_ids=ids):
                self.assertRaises(ValueError, self.expand)
        self.assertRaises(ValueError, self.expand, 2)
        self.assertRaises(ValueError, self.expand, 4)

    def test_duplicate_state_and_missing_initializer(self):
        with patch.dict(self.delta, new_Class_states=[self.state, self.state]):
            self.assertRaises(ValueError, self.expand)
        with patch.dict(self.state, initializer=None):
            self.assertRaises(ValueError, self.expand)

    def test_class_without_initializer(self):
        self.delta.update(new_method_ids=[2])
        self.state['initializer'] = None
        result = self.expand()
        self.assertEqual(result['initializer_method_ids'], [])
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [2, 4, 5])


if __name__ == '__main__':
    unittest.main()
