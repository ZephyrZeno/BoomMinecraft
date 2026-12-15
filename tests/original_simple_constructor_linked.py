"""Guard direct constructor selection and the linked reflection target."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'simple_ctor', Path(__file__).resolve().parents[1] / 'scripts/original-simple-constructor-linked.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


class SimpleConstructor(unittest.TestCase):
    def setUp(self):
        code = bytes.fromhex('2ab70008b1')
        digest = sha256(code).hexdigest()
        common = dict(UID=12, name='<init>', descriptor='()V', Code_SHA256=digest)
        self.root = dict(common, ClassID=2, origin=dict(sha256='child'), Code_length=5, already_selected_Code=False)
        self.method = dict(common, Class=2, Class_SHA256='child', Code_hex=code.hex(),
                           original_handlers=[], emitted_PCs=[0, 1, 4])
        self.call = dict(caller=12, PC=1, opcode=183, constant=8, target=10, defining_class=1, kind='selected',
                         member=dict(owner='Parent', name='<init>', descriptor='()V', interface=False))
        self.request = dict(verified=True, original_method_roots=[self.root], calls=[self.call], deferred_UIDs=[])
        self.replay = dict(original_methods=[self.method], failed_methods=[])
        self.selected = {'12': dict(class_id=2, name='<init>', descriptor='()V', source_sha256='child',
                                    code_sha256=digest),
                         '10': dict(class_id=1, name='<init>', descriptor='()V')}
        self.directory = dict(records=[dict(owner=2, method=12, available=True, target_emitted=True, parameters=[],
                                            descriptor='()V', source_sha256='child', code_sha256=digest)])
        self.update = dict(verified=True, all_old_Java_and_initialization_PROCs_preserved=True,
                           covered_UIDs=[12], added_ready_indices=[0], pending_method_UIDs=[])
        self.update['linked'] = C.FAMILY.plan(self.directory, self.update, self.selected, [12])

    def plan(self):
        return C.plan(self.request, self.replay, dict(selected_methods=self.selected), self.directory, self.update)

    def test_selected_direct_constructor(self):
        plan = self.plan()
        self.assertEqual(plan['call'], dict(caller=12, PC=1, end_PC=4, label='boom_m10'))
        self.assertTrue({C.PENDING, 'boom_m10_body', 'boom_m10'} <= set(plan['symbols']))

    def test_reject_different_invoke_or_receiver(self):
        for key, value in [('constant', 9), ('caller', 9), ('PC', 2), ('opcode', 182),
                           ('kind', 'pending'), ('defining_class', 8), ('target', 12)]:
            saved = self.call[key]
            self.call[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.plan()
            self.call[key] = saved

    def test_reject_missing_or_wrong_body(self):
        for key, value in [('Code_hex', '2ab70009b1'), ('Class', 1), ('emitted_PCs', [1, 4]),
                           ('Class_SHA256', 'other'), ('original_handlers', [1])]:
            saved = self.method[key]
            self.method[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.plan()
            self.method[key] = saved

    def test_reject_stale_selection_and_directory(self):
        self.selected['10']['name'] = 'other'
        with self.assertRaises(ValueError):
            self.plan()
        self.selected['10']['name'] = '<init>'
        self.update['pending_method_UIDs'] = [12]
        with self.assertRaises(ValueError):
            self.plan()

    def test_check_actual_branch_and_unwind(self):
        plan = self.plan()
        image = type('Image', (), {'frames': [(200, 220, 540)]})()
        symbols = {'boom_m12': 40, 'boom_m12_body': 100, 'boom_m10': 60, C.PENDING: 80}
        material = dict(runtime_functions=[(100, 160, 500)])
        with patch.object(C.FAMILY, 'verify', return_value=[dict(UID=12, entry_RVA=40)]), \
             patch.object(C.FAMILY.ENTRIES, 'instance_entry', return_value='jump'), \
             patch.object(C.CALLS, 'verify', return_value=[dict(adapter_RVA=60)]):
            self.assertTrue(C.verify(image, symbols, material, plan)['verified'])
            with self.assertRaises(ValueError):
                C.verify(image, symbols, dict(runtime_functions=[]), plan)
            for name, address in [(C.PENDING, 40), (C.PENDING, 60), ('boom_m10', 61)]:
                with self.subTest(name=name, address=address), self.assertRaises(ValueError):
                    C.verify(image, {**symbols, name: address}, material, plan)
