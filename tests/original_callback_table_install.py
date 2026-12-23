"""Check ownership changes for a callback interface with no original receivers."""
from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from management_library import load


INSTALL = load('original-callback-table-install')
RUNTIME = load('normal-lambda-runtime-append-source')
DATA = INSTALL.DATA
LABEL = 'boom_batch_call_10_5_185'
SYMBOL = 'boom_batch_vtable7'


class CallbackTable(unittest.TestCase):
    def setUp(self):
        iface = dict(class_id=21, source_sha256='iface')
        plan = dict(interface=iface, host=dict(class_id=10), sam_name='run', sam_descriptor='()V')
        raw = SimpleNamespace(name='Action', methods=[dict(name='run', descriptor='()V', access=0x401)])
        self.sources = SimpleNamespace(types={21: dict(ancestors=[])}, raw=lambda cls: raw,
                                       classes={21: dict(id=21, name='Action', origin=dict(sha256='iface'),
                                                         method_ids=[13])})
        self.records = []
        self.normal = dict(per_record={})
        for cid in (51, 52):
            self.normal['per_record'][str(cid)] = INSTALL.LINK.sam_declarations(self.sources, plan)
            bridge = dict(id=cid + 30, original=False, class_id=cid, access=0x1011, name='run', descriptor='()V')
            self.records.append(dict(type_id=cid, contract=plan, methods=[{}, {}, bridge]))
        self.table = dict(id=7, interface=True, rows=[], array_target=None, array_error=13, assembly_unit=2,
                          diagnostic=None, resolved_method=13)
        self.site = dict(label=LABEL, opcode=185, table=7, class_sha256='host', caller_class=10, caller_methods=[42],
                         descriptor='()V', resolved_method=13, diagnostic=None,
                         dispatch=dict(interface=True, symbolic_owner=21, resolved_owner=21, receiver_constraint=21))
        self.fragment = DATA.D.table_source(self.table)
        self.constraint = DATA.D.constraint_source(self.site)
        self.additions = dict(selected_dispatch_tables={'7': self.table}, selected_dispatch_sites={LABEL: self.site},
                              selected_dispatch_data_sha256={SYMBOL: INSTALL._sha(self.fragment),
                                                             'boom_batch_vconstraints_' + LABEL: INSTALL._sha(self.constraint)})
        self.previous = dict.fromkeys(DATA.A.IDENTITIES)
        self.previous.update(selected_classes=[], selected_methods={}, selected_function_sha256={},
                             selected_dispatch_tables={}, unprovided_diagnostic_symbols=[])
        self.active = dict(self.previous, **self.additions)
        self.active['selected_methods'] = {'42': dict(class_id=10, source_sha256='host', code_sha256='caller')}
        self.data = dict(assembly=self.constraint + self.fragment + '\nEND\n',
                         exports=['boom_batch_vconstraints_' + LABEL, SYMBOL], imports=['boom_t21'], tables=['7'],
                         original_callers=[dict(label=LABEL, UID=42, PCs=[11], Code_SHA256='caller')],
                         complete_cached_data_replay=True, receiver_pruning=False, unselected_target_UIDs=[], inputs=[])
        self.adapters = dict(dispatch_data=self.data, additions=self.additions,
                             positions=[dict(caller=42, PC=11, end_PC=16, label=LABEL, opcode=185)])
        self.owners = set()

    def project(self, replay=None):
        with patch.object(DATA, 'project', return_value=self.data if replay is None else replay):
            return INSTALL.project(self.sources, self.previous, self.active, self.adapters,
                                   self.records, self.normal, self.owners)

    def edit(self, prefix=''):
        edit = RUNTIME.Edit.__new__(RUNTIME.Edit)
        edit.unit = dict(role='selected-dispatch', assembly={}, object={})
        edit.text = edit.original = prefix + '.const\n\nEND\n'
        edit.edits, edit.extern_prefix = [], ''
        return edit

    def test_shared_table_and_complete_inverse(self):
        before = deepcopy(self.adapters)
        part = self.project()
        self.assertEqual(before, self.adapters)
        self.assertEqual(part['assembly'], self.constraint + '\nEND\n')
        self.assertEqual(part['exports'], ['boom_batch_vconstraints_' + LABEL])
        self.assertEqual(part['imports'], ['boom_t21'])
        self.assertEqual(part['tables'], [])
        edit = self.edit('PUBLIC boom_batch_vtable70\n')
        INSTALL.install(edit, part['moves'])
        self.assertEqual(edit.text.count(self.fragment), 1)
        self.assertTrue(edit.plan()['exact_complete_source_inverse'])
        self.assertRaises(ValueError, INSTALL.install, edit, part['moves'])
        rows = [dict(receiver=51, target=81), dict(receiver=52, target=82)]
        review = dict(tables=[dict(id=7, method=13, old_rows=0, new_rows=2, appended=rows)])
        INSTALL.verify(part['moves'], review)
        rows[0]['target'] = 82
        self.assertRaises(ValueError, INSTALL.verify, part['moves'], review)

    def test_prior_owner_and_duplicate_source(self):
        self.owners.add(SYMBOL)
        self.assertRaises(ValueError, self.project)
        self.owners.clear()
        self.data['assembly'] = self.fragment + self.data['assembly']
        self.assertRaises(ValueError, self.project)

    def test_no_preexisting_receivers_or_array_entry(self):
        for field, value in [('rows', [dict(receiver=1, target=2)]), ('array_target', 45), ('interface', False)]:
            with self.subTest(field=field), patch.dict(self.table, {field: value}):
                self.assertRaises(ValueError, self.project)

    def test_original_caller_code_and_position(self):
        for key, value in [('caller', 99), ('PC', 13), ('end_PC', 15), ('opcode', 182)]:
            with self.subTest(field=key), patch.dict(self.adapters['positions'][0], {key: value}):
                self.assertRaises(ValueError, self.project)
        self.data['original_callers'][0]['Code_SHA256'] = 'other'
        self.assertRaises(ValueError, self.project)

    def test_selected_consumer_required(self):
        self.active['selected_methods'].clear()
        self.assertRaises(ValueError, self.project)

    def test_different_interface_and_original_method(self):
        with patch.dict(self.site['dispatch'], receiver_constraint=22):
            self.assertRaises(ValueError, self.project)
        self.normal['per_record']['52']['SAM_original_UID'] = 14
        self.assertRaises(ValueError, self.project)

    def test_wrong_or_duplicated_bridge(self):
        for key, value in [('class_id', 51), ('id', 81), ('descriptor', '()I'), ('access', 0x409)]:
            with self.subTest(field=key), patch.dict(self.records[1]['methods'][2], {key: value}):
                self.assertRaises(ValueError, self.project)

    def test_partial_or_modified_replay(self):
        for key, value in [('complete_cached_data_replay', False), ('receiver_pruning', True),
                           ('unselected_target_UIDs', [35])]:
            with self.subTest(field=key), patch.dict(self.data, {key: value}):
                self.assertRaises(ValueError, self.project)
        self.assertRaises(ValueError, self.project, dict(self.data, assembly='different'))
        self.data['assembly'] += ' QWORD OFFSET boom_batch_vrows7\n'
        self.assertRaises(ValueError, self.project)

    def test_assembly_collision_and_stale_fragment(self):
        moves = self.project()['moves']
        for bad in ('EXTERN boom_batch_vtable7:BYTE\n', 'boom_batch_vrows7 LABEL BYTE\n'):
            with self.subTest(source=bad):
                self.assertRaises(ValueError, INSTALL.install, self.edit(bad), moves)
        self.assertRaises(ValueError, INSTALL.install, self.edit(), moves * 2)
        moves[0]['table']['array_error'] = 0
        self.assertRaises(ValueError, INSTALL.install, self.edit(), moves)


if __name__ == '__main__':
    unittest.main()
