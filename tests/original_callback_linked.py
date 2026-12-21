"""Check receiver subsets and preservation of the original table prefix."""
from copy import deepcopy
import unittest

from management_library import load


LINK = load('original-callback-linked')


def table(tid, rows):
    body = ''.join(f' DWORD {cid},0\n QWORD OFFSET boom_m{uid}\n' for cid, uid in rows)
    return (f'\nboom_batch_vtable{tid} DWORD 056445350h,1,{len(rows)},0\n'
            f' QWORD OFFSET boom_batch_vrows{tid},0\n DWORD 0,0\nboom_batch_vrows{tid} LABEL BYTE\n' + body)


class CallbackTables(unittest.TestCase):
    def setUp(self):
        self.records = [dict(type_id=i, methods=[{}, {}, dict(id=i + 50)],
                             contract=dict(host=dict(class_id=2), constant=i, interface=dict(class_id=3)),
                             object_constructor=dict(class_id=1)) for i in (10, 11)]
        self.sam = {10: 70, 11: 71}
        self.selected = {}
        self.changes = []
        self.before = self.after = ''
        for tid, method, rows in [(1, 70, [(10, 60)]), (2, 71, [(11, 61)]), (3, 72, [(10, 72), (11, 72)])]:
            self.selected[str(tid)] = dict(id=tid, resolved_method=method, interface=True)
            self.changes.append(dict(id=tid, resolved_method=method, old_rows=1, new_rows=1 + len(rows),
                                     appended_receiver_types=[i for i, _ in rows]))
            self.before += table(tid, [(4, 5)])
            self.after += table(tid, [(4, 5)] + rows)
        self.inherited = [
            dict(type_id=cid, host=2, CP=cid, resolved_UID=72, entry='boom_m72', normal_entry_not_body=True,
                 selected_target=dict(UID=72, holder=1, access=1),
                 selection=dict(kind='original-Object-superclass', maximal=[72], candidates=[72]))
            for cid in (10, 11)]

    def project(self):
        return LINK._tables(self.records, self.sam, self.changes, self.inherited, self.selected,
                            self.before, self.after)

    def test_interface_can_inherit_from_object(self):
        tables = self.project()
        self.assertEqual([len(t['appended']) for t in tables], [1, 1, 2])
        self.assertEqual(tables[1]['appended'], [dict(receiver=11, target=61)])

    def comparator(self):
        signature = dict(name='equals', descriptor='(Ljava/lang/Object;)Z')
        record = self.records[0]
        record['object_constructor']['class_sha256'] = 'object'
        record['contract']['interface'].update(name='java/util/Comparator', source_sha256='comparator')
        record['contract']['comparator_declarations'] = dict(
            equals=dict(signature, method=72, class_id=3, class_sha256='comparator', access=0x401, code_sha256=None),
            inherited=dict(signature, method=55, class_id=1, class_sha256='object', access=1, code_sha256='body'))
        self.inherited[0].update(entry='boom_m55', original_Code_selected=True,
                                 selected_target=dict(signature, UID=55, holder=1, access=1,
                                                      Code_SHA256='body', original_Class_origin=dict(sha256='object')),
                                 selection=dict(kind='original-Object-superclass', maximal=[55], candidates=[55]))
        self.changes[2].update(appended_receiver_types=[10], new_rows=2)
        self.inherited.pop()
        self.after = self.after.replace(table(3, [(4, 5), (10, 72), (11, 72)]), table(3, [(4, 5), (10, 55)]))

    def test_comparator_equals_uses_concrete_object_target(self):
        self.comparator()
        entry = self.project()[2]
        self.assertEqual(entry['method'], 72)
        self.assertEqual(entry['appended'], [dict(receiver=10, target=55)])

    def test_comparator_equals_cannot_point_to_abstract_declaration(self):
        self.comparator()
        self.after = self.after.replace('boom_m55\n', 'boom_m72\n')
        self.assertRaises(ValueError, self.project)

    def test_comparator_equals_needs_matching_original_method(self):
        self.comparator()
        self.inherited[0]['selected_target']['Code_SHA256'] = 'other'
        self.assertRaises(ValueError, self.project)

    def test_comparator_equals_requires_interface_table(self):
        self.comparator()
        self.selected['3']['interface'] = False
        self.assertRaises(ValueError, self.project)

    def test_reject_default_interface_method_on_virtual_table(self):
        self.selected['3']['interface'] = False
        self.inherited[0]['selection']['kind'] = 'original-maximally-specific-interface'
        self.inherited[0]['selected_target']['holder'] = 3
        self.assertRaises(ValueError, self.project)

    def test_reject_omitted_and_repeated_inherited_receiver(self):
        missing = self.inherited.pop()
        self.assertRaises(ValueError, self.project)
        self.inherited.extend([missing, missing])
        self.assertRaises(ValueError, self.project)

    def test_reject_changed_retained_prefix(self):
        self.after = self.after.replace('boom_m5\n', 'boom_m6\n', 1)
        self.assertRaises(ValueError, self.project)

    def test_reject_swapped_functional_interface(self):
        self.changes[0]['appended_receiver_types'] = [11]
        self.assertRaises(ValueError, self.project)

    def test_expansion_only_appends_generated_receivers(self):
        before = dict(tables={'1': dict(id=1, resolved_method=70, rows=[dict(receiver=4, target=5, error=0)])},
                      sites={}, symbols=[])
        original = deepcopy(before)
        plan = dict(dispatch={}, tables=self.project(), receivers=[10, 11])
        path = LINK.expand_paths(before, plan)
        self.assertEqual(path['tables']['1']['rows'][-1], dict(receiver=10, target=60, error=0))
        self.assertEqual(before, original)
        plan['tables'][0]['appended'][0]['receiver'] = 4
        self.assertRaises(ValueError, LINK.expand_paths, before, plan)

    def test_virtual_getter_keeps_both_targets_and_rejects_interface_table(self):
        site = dict(label='getter', opcode=182, table=1, resolved_method=70,
                    dispatch=dict(symbolic_owner=3, receiver_constraint=4))
        table = dict(id=1, interface=False, resolved_method=70, array_target=None,
                     rows=[dict(receiver=3, target=70, error=0), dict(receiver=4, target=72, error=0)])
        plan = dict(dispatch={'getter': dict(site=site, table=table)}, tables=[])
        original = dict(tables={}, sites={}, symbols=[])
        path = LINK.expand_paths(original, plan)
        self.assertEqual(path['tables']['1'], table)
        self.assertTrue({'boom_m70', 'boom_m72', 'boom_t3', 'boom_t4'} <= set(path['symbols']))
        self.assertEqual(original, dict(tables={}, sites={}, symbols=[]))
        table['interface'] = True
        self.assertRaises(ValueError, LINK.expand_paths, original, plan)
        site['opcode'] = 183
        self.assertRaises(ValueError, LINK.expand_paths, original, plan)

    def test_reject_conflicting_adapter_table(self):
        site = dict(label='adapter', opcode=185, table=1, resolved_method=70)
        entry = dict(site=site, table=dict(id=1, interface=True, resolved_method=70))
        original = dict(tables={'1': dict(id=1, resolved_method=71)}, sites={}, symbols=[])
        plan = dict(dispatch={'adapter': entry}, tables=[])
        self.assertRaises(ValueError, LINK.expand_paths, original, plan)


if __name__ == '__main__':
    unittest.main()
