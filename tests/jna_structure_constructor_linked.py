"""Check JNA Pointer constructor admission against a batch with extra virtual targets."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'structure_ctor', Path(__file__).resolve().parents[1] / 'scripts/jna-structure-constructor-linked.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


class StructureConstructor(unittest.TestCase):
    def setUp(self):
        code = bytes.fromhex('2a2bb701022ab60203b1')
        digest = sha256(code).hexdigest()
        common = dict(UID=33, name='<init>', descriptor=C.SIGNATURE, Code_SHA256=digest)
        self.root = dict(common, ClassID=7, Class='Child', origin=dict(sha256='child'),
                         Code_length=10, already_selected_Code=False)
        self.method = dict(common, Class=7, access=1, Class_SHA256='child', Code_hex=code.hex(),
                           original_handlers=[], emitted_PCs=[0, 1, 2, 5, 6, 9])
        self.parent = dict(caller=33, PC=2, opcode=183, constant=258, target=11, defining_class=1, kind='selected',
                           member=dict(owner=C.STRUCTURE, name='<init>', descriptor=C.SIGNATURE, interface=False))
        self.read = dict(caller=33, PC=6, opcode=182, constant=515, kind='inherited-or-special-resolution',
                         member=dict(owner='Child', name='read', descriptor='()V', interface=False))
        self.request = dict(verified=True, direct_method_ids=[33], deferred_UIDs=[],
                            original_method_roots=[dict(UID=45), self.root],
                            calls=[dict(caller=45), self.parent, self.read])
        self.replay = dict(verified=True, original_methods=[dict(UID=45), self.method], failed_methods=[])
        selected = {'11': dict(class_id=1, name='<init>', descriptor=C.SIGNATURE, source_sha256='base'),
                    '12': dict(class_id=1, name='read', descriptor='()V', source_sha256='base', code_sha256='read')}
        self.table = dict(id=5, diagnostic=None, resolved_method=12, interface=False,
                          array_target=None, array_error=1,
                          rows=[dict(receiver=7, error=0, target=12), dict(receiver=9, error=0, target=45)])
        self.prev = dict(selected_methods=deepcopy(selected), selected_dispatch_sites={},
                         selected_dispatch_tables={'5': deepcopy(self.table)})
        selected['33'] = dict(class_id=7, name='<init>', descriptor=C.SIGNATURE,
                              source_sha256='child', code_sha256=digest)
        label = 'boom_batch_call_7_515_182'
        site = dict(label=label, caller_methods=[33], caller_class=7, class_sha256='child', opcode=182,
                    dispatch=dict(interface=False, symbolic_owner=7, receiver_constraint=7),
                    table=5, diagnostic=None, resolved_method=12)
        self.selection = dict(selected_methods=selected, selected_dispatch_sites={label: site},
                              selected_dispatch_tables={'5': self.table}, dispatch_rows_pruned=False)
        self.directory = dict(records=[dict(owner=7, method=33, available=True, target_emitted=True,
                                            descriptor=C.SIGNATURE, source_sha256='child', code_sha256=digest,
                                            parameters=[dict(kind=8, type_id=2)])])
        self.update = dict(verified=True, all_old_Java_and_initialization_PROCs_preserved=True,
                           covered_UIDs=[33], added_ready_indices=[0], pending_method_UIDs=[])
        self.update['linked'] = C.CTOR.FAMILY.plan(self.directory, self.update, selected, [33])
        self.qualified = dict(caller=33, PC=6, end_PC=9, label=label, table=5,
                              inherited=dict(method=12, owner=1, Code_SHA256='read', selected=True))
        text = C.PATH.EXPANDED.T.D.table_source(self.table)
        retained = dict(table_id=5, original_table=deepcopy(self.table), extension_rows=[],
                        canonical_section_alignment_and_export_prefix='',
                        complete_runtime_table_Source_SHA256=sha256(text.encode()).hexdigest())
        self.dispatch = dict(verified=True, qualified=[self.qualified],
                             projection=dict(verified=True, retained_tables=[retained], receiver_pruning=False))

    def plan(self):
        return C.plan(self.request, self.replay, self.prev, self.selection,
                      self.directory, self.update, self.dispatch)

    def reject(self, row, **changes):
        for key, value in changes.items():
            saved = row[key]
            with self.subTest(field=key):
                row[key] = value
                with self.assertRaises(ValueError):
                    self.plan()
                row[key] = saved

    def test_only_direct_constructor_selected(self):
        model = self.plan()
        self.assertEqual(model['call'], dict(caller=33, PC=2, end_PC=5, label='boom_m11'))
        self.assertEqual(model['inherited'], 12)
        self.assertEqual(model['path']['tables']['5'], self.table)
        self.assertTrue({'boom_m45', 'boom_m11_body', 'boom_m12_body', 'boom_t2'} <= set(model['symbols']))

    def test_wrong_parent(self):
        self.reject(self.parent, PC=1, opcode=182, constant=2, kind='pending', defining_class=9)
        self.reject(self.parent['member'], owner='Other', descriptor='()V', interface=True)

    def test_wrong_read(self):
        self.reject(self.read, caller=45, opcode=183, PC=5, constant=3)
        self.reject(self.read['member'], owner=C.STRUCTURE, name='write', descriptor='(I)V')

    def test_bad_method(self):
        self.reject(self.method, Code_hex='2a2ab701022ab60203b1', Code_SHA256='bad', Class_SHA256='bad',
                    access=8, original_handlers=[1], emitted_PCs=[0, 1, 2, 6, 9])

    def test_batch_ambiguity(self):
        self.reject(self.request, direct_method_ids=[33, 45], deferred_UIDs=[45],
                    original_method_roots=[self.root, self.root])
        self.reject(self.replay, original_methods=[self.method, self.method], failed_methods=[45])

    def test_directory_still_pending(self):
        self.reject(self.update, pending_method_UIDs=[33], covered_UIDs=[], added_ready_indices=[])

    def test_refuse_pruning(self):
        self.reject(self.dispatch['projection'], receiver_pruning=True, retained_tables=[])
        self.reject(self.table, rows=self.table['rows'][:1])

    def test_reject_shadowed_read(self):
        self.reject(self.qualified['inherited'], selected=False, owner=2, method=45, Code_SHA256='other')
        self.reject(self.qualified, label='other', PC=2, end_PC=10)

    def test_reject_changed_parent_selection(self):
        self.reject(self.selection['selected_methods']['11'], class_id=9, name='read', source_sha256='other')

    def test_both_paths_verified_without_execution_claim(self):
        model = self.plan()
        image, materialized = type('Image', (), {'frames': [(8, 9, 1)]})(), {}
        with (patch.object(C.CTOR, 'verify', return_value={'verified': True}) as ctor,
              patch.object(C.PATH, 'verify', return_value={'calls': [6]}) as path,
              patch.object(C.CTOR.FAMILY.ENTRIES, 'instance_entry', return_value='jump') as entry):
            proof = C.verify(image, {}, materialized, model)
            ctor.assert_called_once_with(image, {}, materialized, model)
            path.assert_called_once_with(image, {}, model['path'], materialized)
            entry.assert_called_once_with(image, {}, 12, 0, {8})
            self.assertFalse(proof['executed'])
            entry.return_value = 'pending'
            with self.assertRaises(ValueError):
                C.verify(image, {}, materialized, model)


if __name__ == '__main__':
    unittest.main()
