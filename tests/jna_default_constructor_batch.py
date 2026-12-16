"""Regression tests for chained JNA default constructors and their linked call plans."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'linked_defaults', Path(__file__).resolve().parents[1] / 'scripts/jna-default-constructor-linked.py')
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
B = L.BATCH


class Raw:
    def __init__(self, cid, name, parent, descriptor=B.DEFAULT):
        self.name, self.parent, self.access = name, parent, 33
        self.methods = [dict(name='<init>', descriptor=descriptor, access=1)]
        self.cls = dict(id=cid, name=name, access=self.access, method_ids=[cid + 10],
                        origin=dict(sha256=f'{cid:064x}', loader='vanilla-application'))
        self.cp = [None, (10,), (8,), (10,)]
        self.data = bytes.fromhex('2ab70001b1') if parent else b'\xb1'
        if descriptor == B.POINTER.SIGNATURE and parent:
            self.data = bytes.fromhex('2a2bb70001b1')
        self.tail = 'read', '()V'
        self.handlers = []

    def code(self, method):
        return dict(bytes=self.data, handlers=self.handlers)

    def member(self, index):
        if index == 1:
            return dict(owner=self.parent, name='<init>', descriptor=self.methods[0]['descriptor'], interface=False)
        name, desc = self.tail
        return dict(owner=self.name, name=name, descriptor=desc, interface=False)


class Chains(unittest.TestCase):
    def test_shared_parent_and_missing_terminal(self):
        parents = {7: 5, 6: 5, 5: 0, 4: 8}
        self.assertEqual(B.closed_order(7, parents, {0}, 10), [7, 5, 6])
        self.assertEqual(B.closed_order(7, parents, {0}, 2), [7, 5])

    def test_no_partial_seed_chain(self):
        for selected, limit in [({0}, 1), (set(), 8), ({0}, True), ({0}, 4097)]:
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                B.closed_order(1, {1: 2, 2: 0}, selected, limit)

    def test_cycle_and_already_selected_member(self):
        for parents in ({1: 2, 2: 1}, {1: 0, 0: 2}):
            with self.assertRaises(ValueError):
                B.closed_order(1, parents, {0}, 3)

    def test_read_and_set_type(self):
        raw = Raw(2, 'Child', 'Base')
        for body, name, desc in [('2ab700012ab60003b1', 'read', '()V'),
                                 ('2ab700012a1202b60003b1', 'setType', B.SET_TYPE)]:
            raw.tail = name, desc
            raw.data = bytes.fromhex(body)
            self.assertEqual(B.shape(raw, raw.code(None)), (1, 3))
            raw.tail = 'other', desc
            self.assertIsNone(B.shape(raw, raw.code(None)))

    def test_reject_wrong_cp_tags_handler_and_override(self):
        for change in ['super', 'string', 'method', 'handler', 'override']:
            raw = Raw(2, 'Child', 'Base')
            raw.tail = 'setType', B.SET_TYPE
            raw.data = bytes.fromhex('2ab700012a1202b60003b1')
            if change == 'handler':
                raw.handlers = [0]
            elif change == 'override':
                raw.methods.append(dict(name='setType', descriptor=B.SET_TYPE))
            else:
                raw.cp[{'super': 1, 'string': 2, 'method': 3}[change]] = (11,)
            with self.subTest(change=change):
                self.assertIsNone(B.shape(raw, raw.code(None)))


class FamilyFixture(unittest.TestCase):
    descriptor = B.DEFAULT

    def setUp(self):
        base = 'com/sun/jna/Example'
        desc = self.descriptor
        pointer = desc == B.POINTER.SIGNATURE
        self.raws = [Raw(0, base, '', desc), Raw(1, base + 'Value', base, desc), Raw(2, base + 'Ref', base + 'Value', desc)]
        self.classes = [raw.cls for raw in self.raws]
        self.selection = dict(selected_methods={}, selected_classes=[], dispatch_rows_pruned=False)
        self.pending = dict(verified=True, diagnostic_only=True, provided_Java_methods=0, rows=[])
        self.update = dict(verified=True, pending_method_UIDs=[11, 12], retained_disabled_indices=[])
        self.directory = dict(records=[])
        self.selected, self.methods = {}, []
        for cid, cls in enumerate(self.classes):
            item, raw, body = B.B._method(self, cls, 0, {})
            src, uid, digest = item['origin']['sha256'], item['UID'], item['Code_SHA256']
            self.selection['selected_classes'].append(dict(class_id=cid, source_sha256=src))
            self.selected[str(uid)] = dict(class_id=cid, source_sha256=src, name='<init>',
                                           descriptor=desc, code_sha256=digest)
            if cid == 0:
                self.selection['selected_methods']['10'] = self.selected['10']
                continue
            self.directory['records'].append(dict(owner=cid, method=uid, slot=0, available=True,
                                                  parameters=[dict(type_id=3, kind=8)] if pointer else [],
                                                  target_emitted=True, descriptor=desc, code_sha256=digest,
                                                  source_sha256=src))
            self.pending['rows'].append(dict(Class=cid, UID=uid, slot=0, symbol=f'boom_m{uid}', descriptor=desc,
                                             original_Class_SHA256=src, original_Code_SHA256=digest,
                                             Java_implementation_supplied=False))
            self.methods.append(dict(UID=uid, Class=cid, name='<init>', descriptor=desc, Class_SHA256=src,
                                     Code_SHA256=digest, Code_hex=body['bytes'].hex(), original_handlers=[],
                                     emitted_PCs=[0, 1, 2, 5] if pointer else [0, 1, 4]))
        if pointer:
            cls = Raw(3, 'com/sun/jna/Pointer', '')
            self.raws.append(cls)
            self.classes.append(cls.cls)
            self.selection['selected_classes'].append(dict(class_id=3, source_sha256=cls.cls['origin']['sha256']))
        self.stop = dict(verified=True, target=item, slot=1, constructor_pending=True, next_is_original_Java_Code_gap=True,
                         actual_build='build', actual_PE='PE', actual_observation='entry',
                         failures=[dict(kind=20, PC=0, UID=12)])

    def lookup(self, loader, name):
        return next((c for c in self.classes if c['name'] == name and c['origin']['loader'] == loader), None)

    def raw(self, cls):
        return self.raws[cls['id']]

    def prepare(self):
        return B.prepare(self, self.selection, self.pending, self.directory, self.update, self.stop)

    def linked(self, batch, qualified=None):
        update = dict(verified=True, all_old_Java_and_initialization_PROCs_preserved=True, added_ready_indices=[0, 1],
                      covered_UIDs=[11, 12], pending_method_UIDs=[])
        update['linked'] = L.FAMILY.plan(self.directory, update, self.selected, update['covered_UIDs'])
        replay = dict(verified=True, original_methods=self.methods, failed_methods=[])
        return L.plan(batch, replay, dict(selected_methods=self.selected), self.directory, update,
                      dict(verified=True, qualified=qualified or []))

class Families(FamilyFixture):
    def test_child_before_parent_and_reversed_replay(self):
        batch = self.prepare()
        self.assertEqual(batch['direct_method_ids'], [12, 11])
        self.assertFalse(batch['execution_inferred'])
        calls = self.linked(batch)['calls']
        self.assertEqual([(r['caller'], r['label']) for r in calls], [(12, 'boom_m11'), (11, 'boom_m10')])

    def test_refuse_stale_record(self):
        for key, value in [('owner', 0), ('source_sha256', 'changed'), ('code_sha256', 'changed'),
                           ('descriptor', '(I)V'), ('target_emitted', False)]:
            record = self.directory['records'][0]
            original = record[key]
            record[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.prepare()
            record[key] = original

    def test_refuse_disabled_parent(self):
        self.update['retained_disabled_indices'].append(0)
        with self.assertRaises(ValueError):
            self.prepare()

    def test_refuse_unrelated_failure(self):
        self.stop['failures'][0]['UID'] = 11
        with self.assertRaises(ValueError):
            self.prepare()

    def test_refuse_call_retargeting(self):
        for key, value in [('target', 10), ('constant', 2), ('PC', 2), ('kind', 'selected')]:
            batch = self.prepare()
            batch['calls'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.linked(batch)

    def test_refuse_missing_pc_or_changed_code(self):
        batch = self.prepare()
        self.methods[0]['emitted_PCs'].pop()
        with self.assertRaises(ValueError):
            self.linked(batch)
        self.methods[0].update(emitted_PCs=[0, 1, 4], Code_hex='2ab70002b1')
        with self.assertRaises(ValueError):
            self.linked(batch)


class PointerFamilies(FamilyFixture):
    descriptor = B.POINTER.SIGNATURE

    def test_forward_through_pending_parent(self):
        batch = self.prepare()
        self.assertEqual(batch['pointer_class_id'], 3)
        self.assertEqual(batch['direct_method_ids'], [12, 11])
        self.assertFalse(batch['virtual_sites'])
        plan = self.linked(batch)
        self.assertIn('boom_t3', plan['family']['symbols'])
        self.assertEqual(plan['calls'], [dict(caller=12, PC=2, end_PC=5, label='boom_m11'),
                                         dict(caller=11, PC=2, end_PC=5, label='boom_m10')])

    def test_reject_changed_forwarding_operand(self):
        raw = self.raws[1]
        for body in ('2a2ab70001b1', '2a01b70001b1', '2a2bb60001b1', '2a2bb70002b1', '2a2bb700012ab60003b1'):
            raw.data = bytes.fromhex(body)
            with self.subTest(body=body):
                self.assertIsNone(B.shape(raw, raw.code(None), self.descriptor))

    def test_no_mixing_default_and_pointer_calls(self):
        self.assertIsNone(B.shape(self.raws[1], self.raws[1].code(None)))
        raw = Raw(1, 'Child', 'Base')
        self.assertIsNone(B.shape(raw, raw.code(None), self.descriptor))

    def test_reject_unselected_pointer_class(self):
        self.selection['selected_classes'].pop()
        with self.assertRaises(ValueError):
            self.prepare()

    def test_reject_wrong_reflection_parameter(self):
        for params in ([], [dict(type_id=4, kind=8)], [dict(type_id=3, kind=5)]):
            self.directory['records'][0]['parameters'] = params
            with self.subTest(params=params), self.assertRaises(ValueError):
                self.prepare()

    def test_reject_changed_reflection_slot(self):
        self.directory['records'][0]['slot'] = 2
        with self.assertRaises(ValueError):
            self.prepare()

    def test_reject_truncated_parent_path(self):
        self.update['retained_disabled_indices'].append(0)
        with self.assertRaises(ValueError):
            self.prepare()

    def test_reject_linked_parameter_change(self):
        batch = self.prepare()
        self.directory['records'][1]['parameters'][0]['type_id'] = 4
        with self.assertRaises(ValueError):
            self.linked(batch)

    def test_reject_missing_argument_load(self):
        batch = self.prepare()
        self.methods[0]['emitted_PCs'] = [0, 2, 5]
        with self.assertRaises(ValueError):
            self.linked(batch)

    def test_reject_wrong_parent_descriptor(self):
        batch = self.prepare()
        batch['calls'][0]['member']['descriptor'] = '()V'
        with self.assertRaises(ValueError):
            self.linked(batch)

    def test_reject_changed_constant(self):
        batch = self.prepare()
        batch['calls'][0]['constant'] += 1
        with self.assertRaises(ValueError):
            self.linked(batch)


class UnionFamilies(FamilyFixture):
    descriptor = B.POINTER.SIGNATURE

    def setUp(self):
        super().setUp()
        structure, union, child = self.raws[:3]
        structure.name = structure.cls['name'] = union.parent = B.POINTER.STRUCTURE
        union.name = union.cls['name'] = child.parent = B.POINTER.UNION
        child.cp = [None, (10,), (8, 5), (10,), (10,), (1, b'value')]
        child.text = lambda index: child.cp[index][1].decode()
        child.fields = [dict(name='value', access=1)]
        child.data = bytes.fromhex('2a2bb700012a1202b600032ab60004b1')
        member = child.member
        child.member = lambda i: (dict(owner=child.name, name='setType', descriptor=B.SET_TYPE,
                                       interface=False) if i == 3 else member(i))
        item, _, _ = B.B._method(self, child.cls, 0, {})
        self.stop['target'] = item
        digest = item['Code_SHA256']
        self.directory['records'][1]['code_sha256'] = self.selected['12']['code_sha256'] = digest
        self.pending['rows'][1]['original_Code_SHA256'] = digest
        self.methods[1].update(Code_hex=child.data.hex(), Code_SHA256=digest,
                               emitted_PCs=[0, 1, 2, 5, 6, 8, 11, 12, 15],
                               bindings=[dict(kind='string_literal_resolution', caller_method=12,
                                              caller_class=2, constant=2, label='boom_batch_literal_load_2_2')])
        self.sites, self.qualified = [], []
        self.selection['selected_dispatch_sites'] = {'boom_batch_call_2_3_182': {}}
        for pc, cp, owner in [(8, 3, 1), (12, 4, 0)]:
            target = 20 + cp
            label = f'boom_batch_call_2_{cp}_182'
            ref = child.member(cp)
            self.selected[str(target)] = dict(class_id=owner, name=ref['name'], descriptor=ref['descriptor'])
            self.selection['selected_methods'][str(target)] = self.selected[str(target)]
            self.sites.append(dict(caller=12, PC=pc, site=label, table=cp, table_selected=True,
                                   member=ref, site_selected=pc == 8, groups={target: [2]},
                                   inherited=dict(symbolic_owner=2, resolved_owner=owner, resolved_method=target)))
            self.qualified.append(dict(caller=12, PC=pc, end_PC=pc + 3, label=label, table=cp,
                                       inherited=dict(owner=owner, method=target, selected=True)))

    def prepare(self):
        with patch.object(B.Q.V.I, '_cache', return_value={}), \
                patch.object(B.Q, '_dispatch_layer', return_value=(self.sites, {})):
            return super().prepare()

    def test_keep_existing_setter_and_new_read(self):
        batch = self.prepare()
        self.assertEqual([r['site_selected'] for r in batch['virtual_sites']], [True, False])
        calls = self.linked(batch, self.qualified[::-1])['calls']
        self.assertEqual([(r['PC'], r['label']) for r in calls if r['caller'] == 12],
                         [(2, 'boom_m11'), (6, 'boom_batch_literal_load_2_2'),
                          (8, 'boom_batch_call_2_3_182'), (12, 'boom_batch_call_2_4_182')])

    def test_reject_non_field_or_non_string(self):
        raw = self.raws[2]
        for entry, name, access in [((7, 5), 'value', 1), ((8, 5), 'other', 1), ((8, 5), 'value', 9)]:
            raw.cp[2] = entry
            raw.fields[0].update(name=name, access=access)
            with self.subTest(entry=entry, name=name, access=access):
                self.assertIsNone(B.shape(raw, raw.code(None), self.descriptor))

    def test_reject_reordered_calls_or_overrides(self):
        raw = self.raws[2]
        data = raw.data
        for pos, value in [(7, 0), (8, 183), (10, 4), (11, 43), (12, 183), (14, 3)]:
            raw.data = data[:pos] + bytes([value]) + data[pos+1:]
            with self.subTest(pos=pos):
                self.assertIsNone(B.shape(raw, raw.code(None), self.descriptor))
        raw.data = data
        for cp in (3, 4):
            raw.methods.append(raw.member(cp))
            self.assertIsNone(B.shape(raw, raw.code(None), self.descriptor))
            raw.methods.pop()

    def test_reject_wrong_receiver_or_table(self):
        for key, value in [('groups', {24: [1]}), ('site_selected', True), ('table_selected', False)]:
            with self.subTest(key=key), patch.dict(self.sites[1], {key: value}), self.assertRaises(ValueError):
                self.prepare()

    def test_reject_incomplete_or_duplicate_dispatch(self):
        batch = self.prepare()
        for calls in (self.qualified[:1], self.qualified[1:] * 2):
            with self.assertRaises(ValueError):
                self.linked(batch, calls)

    def test_reject_retargeted_read(self):
        batch = self.prepare()
        for key, value in [('label', self.qualified[0]['label']), ('table', 3), ('end_PC', 14)]:
            with self.subTest(key=key), patch.dict(self.qualified[1], {key: value}), self.assertRaises(ValueError):
                self.linked(batch, self.qualified)
        self.qualified[1]['inherited']['method'] = 23
        with self.assertRaises(ValueError):
            self.linked(batch, self.qualified)

    def test_reject_stale_literal_or_missing_instruction(self):
        batch = self.prepare()
        with patch.dict(self.methods[1]['bindings'][0], constant=3), self.assertRaises(ValueError):
            self.linked(batch, self.qualified)
        self.methods[1]['emitted_PCs'].remove(11)
        with self.assertRaises(ValueError):
            self.linked(batch, self.qualified)


if __name__ == '__main__':
    unittest.main()
