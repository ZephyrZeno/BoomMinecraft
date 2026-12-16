"""Exercise sibling selection and the original virtual walker with a small dispatch index."""
from unittest.mock import patch
import unittest

from lookup_field_flow_linked import load


BATCH = load('jna-reference-constructor-batch')


class ClassFile:
    access = 33

    def __init__(self, cid, name, parent, methods):
        self.name, self.parent = name, parent
        self.cls = dict(id=cid, name=name, superclass=parent, access=self.access,
                        method_ids=[m[0] for m in methods],
                        origin=dict(sha256=f'{cid:064x}', loader='vanilla-application'))
        self.methods = [dict(name=n, descriptor=d, access=1, body=bytes.fromhex(body))
                        for _, n, d, body in methods]

    def code(self, method):
        return dict(bytes=method['body'], handlers=[])

    def member(self, index):
        if index == 1:
            return dict(owner=self.parent, name='<init>', descriptor='()V', interface=False)
        return dict(owner=self.name, name='setValue', descriptor='(B)V', interface=False)


class ReferenceConstructors(unittest.TestCase):
    def setUp(self):
        parent = BATCH.PARENT
        value = BATCH.PACKAGE + '/Example'
        self.files = [
            ClassFile(0, parent, '', [(10, '<init>', '()V', 'b1')]),
            ClassFile(1, value, parent, [(20, '<init>', '()V', '2ab700012a03b60002b1'),
                                        (21, 'setValue', '(B)V', 'b1')]),
            ClassFile(2, BATCH.PACKAGE + '/Sibling', parent, [(30, '<init>', '()V', '2ab70001b1')]),
            ClassFile(3, value + 'Child', value, [(40, 'setValue', '(B)V', 'b1')])]
        self.classes = [raw.cls for raw in self.files]
        self.selection = dict(selected_classes=[dict(class_id=c['id'], source_sha256=c['origin']['sha256'])
                                                for c in self.classes], selected_methods={},
                              selected_dispatch_sites={}, selected_dispatch_tables={}, dispatch_rows_pruned=False)
        self.pending = dict(verified=True, diagnostic_only=True, provided_Java_methods=0, rows=[],
                            Context_kind=20, Context_PC=0, Context_UID_from_original_declaration=True)
        self.update = dict(verified=True, pending_method_UIDs=[20, 30], retained_disabled_indices=[])
        self.directory = dict(records=[])
        for cls in self.classes[:3]:
            item, _, _ = BATCH.CODE._method(self, cls, 0, {})
            cid, uid, src = cls['id'], item['UID'], cls['origin']['sha256']
            record = dict(name='<init>', descriptor='()V', code_sha256=item['Code_SHA256'], source_sha256=src)
            if not cid:
                self.selection['selected_methods'][str(uid)] = dict(record, class_id=cid)
                continue
            self.directory['records'].append(dict(record, owner=cid, method=uid, available=True, target_emitted=True))
            self.pending['rows'].append(dict(UID=uid, Class=cid, descriptor='()V', slot=0, symbol=f'boom_m{uid}',
                                             Java_implementation_supplied=False, original_Class_SHA256=src,
                                             original_Code_SHA256=item['Code_SHA256']))
            if uid == 20:
                self.stop = dict(verified=True, target=item, slot=0, constructor_pending=True,
                                 failures=[dict(kind=20, UID=20, PC=0)], next_is_original_Java_Code_gap=True,
                                 actual_observation='entry', actual_build='server', actual_PE='PE')
        self.dispatch = dict(id=15, resolved_method=21, interface=False, diagnostic=None, array_target=None,
                             rows=[dict(receiver=1, target=21, error=0), dict(receiver=3, target=40, error=0),
                                   dict(receiver=5, target=None, error=4)])

    def raw(self, cls):
        return self.files[cls['id']]

    def lookup(self, loader, name):
        return next((c for c in self.classes if c['name'] == name and c['origin']['loader'] == loader), None)

    def site(self, name):
        self.assertEqual(name, 'boom_batch_call_1_2_182')
        return dict(label=name, table=15, resolved_method=21, constant=2, opcode=182, caller_class=1,
                    caller_methods=[20], descriptor='(B)V', class_sha256=self.classes[1]['origin']['sha256'],
                    diagnostic=None, dispatch=dict(symbolic_owner=1, resolved_owner=1, resolved_index=1,
                                                   interface=False))

    def table(self, key):
        self.assertEqual(key, 15)
        return self.dispatch

    def prepare(self, **kwargs):
        with patch.object(BATCH.DISPATCH.V.I, '_cache', return_value=self):
            return BATCH.prepare(self, self.selection, self.pending, self.directory,
                                 self.update, self.stop, **kwargs)

    def test_same_owner_override_and_error_row(self):
        batch = self.prepare()
        self.assertEqual(batch['observed_method_id'], 20)
        self.assertEqual(batch['sibling_default_ids'], [30])
        self.assertEqual(batch['constructor_slots'], {20: 0, 30: 1})
        self.assertEqual(batch['direct_method_ids'], [20, 30])
        self.assertEqual(batch['additional_virtual_ids'], [21, 40])
        self.assertEqual(batch['virtual_sites'][0]['error_rows'], [self.dispatch['rows'][-1]])
        self.assertFalse(batch['execution_inferred'])
        self.assertFalse(batch['dispatch_rows_pruned'])

    def test_existing_table_still_needs_unselected_overrides(self):
        self.selection['selected_dispatch_tables']['15'] = self.dispatch
        self.dispatch['rows'].insert(1, dict(receiver=4, target=21, error=0))
        batch = self.prepare()
        self.assertEqual(batch['additional_virtual_ids'], [21, 40])
        self.assertEqual(batch['dispatch_sources'][0]['receivers'], [1, 4])

    def test_existing_body_keeps_its_dispatch(self):
        cls = self.classes[3]
        method, _, _ = BATCH.CODE._method(self, cls, 0, {})
        self.selection['selected_methods']['40'] = dict(
            class_id=3, name='setValue', descriptor='(B)V', source_sha256=cls['origin']['sha256'],
            code_sha256=method['Code_SHA256'])
        result = self.prepare()
        self.assertEqual(result['additional_virtual_ids'], [21])
        self.assertEqual(result['dispatch_sources'][1]['status'], 'selected')

    def test_observed_root_always_first(self):
        self.pending['rows'].reverse()
        self.assertEqual(self.prepare()['original_method_roots'][0]['UID'], 20)

    def test_unrelated_package_and_loader_do_not_contribute(self):
        for group, key, other in [(self.classes[2], 'name', 'other/Sibling'),
                                  (self.classes[2]['origin'], 'loader', 'bootstrap')]:
            with self.subTest(key=key), patch.dict(group, {key: other}):
                self.assertEqual(self.prepare()['sibling_default_ids'], [])

    def test_stale_constructor_evidence(self):
        for group, key, value in [(self.stop, 'slot', 1), (self.stop['failures'][0], 'PC', 1),
                                  (self.update, 'retained_disabled_indices', [0]),
                                  (self.pending['rows'][0], 'Java_implementation_supplied', True),
                                  (self.directory['records'][1], 'code_sha256', 'stale'),
                                  (self.selection, 'dispatch_rows_pruned', True)]:
            with self.subTest(key=key), patch.dict(group, {key: value}), self.assertRaises(ValueError):
                self.prepare()

    def test_ambiguous_constructor(self):
        self.pending['rows'].append(self.pending['rows'][0])
        with self.assertRaises(ValueError):
            self.prepare()

    def test_no_partial_or_invalid_batch(self):
        for limit in (True, 0, 1, 3, 4097):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                self.prepare(limit=limit)

    def test_duplicate_receiver_rejected(self):
        self.dispatch['rows'].append(self.dispatch['rows'][0])
        with self.assertRaises(ValueError):
            self.prepare()

    def test_missing_class_state_rejected(self):
        self.selection['selected_classes'].pop()
        with self.assertRaises(ValueError):
            self.prepare()


if __name__ == '__main__':
    unittest.main()
