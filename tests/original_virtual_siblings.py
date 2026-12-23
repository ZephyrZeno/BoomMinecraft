"""Batch original virtual overrides while keeping the observed method first."""
from copy import deepcopy
import unittest

from management_library import load
from original_entry_dispatch_batch import ClassFile


F = load('original-virtual-siblings')


class VirtualSiblings(unittest.TestCase):
    def setUp(self):
        self.members = {}

        def add(name, cid, methods, parent='Base'):
            f = ClassFile(name, cid, methods)
            f.parent = f.cls['superclass'] = parent
            f.cls['origin']['source_id'] = 'classes.jar'
            self.members[name] = f
            return f

        self.caller = add('Caller', 0, [(3, 'copy', '(LBase;)V', 9, '2a b60001 b1')], 'Object')
        add('Base', 1, [(8, 'read', '()V', 1, 'b1')], 'Object')
        self.peer = add('Peer', 2, [(10, 'read', '()V', 1, 'b1')])
        self.observed = add('Observed', 3, [(11, 'read', '()V', 1, 'b1')])
        fixed = add('Fixed', 4, [(12, 'read', '()V', 1, 'b1')])
        add('Child', 5, [], 'Peer')
        self.classes = [f.cls for f in self.members.values()]
        member = dict(owner='Base', name='read', descriptor='()V', interface=False)
        self.caller.refs[1] = member
        selected = {'3': self.caller.selection(0), '12': fixed.selection(0)}
        caller = F.SOURCE._method(self, self.caller.cls, 0, selected)[0]
        target = F.SOURCE._method(self, self.observed.cls, 0, selected)[0]
        op = list(F.SOURCE.IR.stream(self.caller.bodies[0]))[1]
        self.label = 'boom_batch_call_0_1_182'
        self.site = dict(label=self.label, class_sha256=caller['origin']['sha256'], caller_class=0,
                         caller_methods=[3], descriptor='()V', opcode=182, constant=1, diagnostic=None,
                         table=35, resolved_method=8)
        self.rows = [dict(receiver=r, target=t, error=0) for r, t in ((2, 10), (3, 11), (4, 12), (5, 10))]
        table = dict(id=35, resolved_method=8, interface=False, diagnostic=None, rows=self.rows)
        self.selection = dict(dispatch_rows_pruned=False, selected_methods=selected,
                              selected_dispatch_sites={self.label: self.site}, selected_dispatch_tables={'35': table},
                              unprovided_diagnostic_symbols=['boom_m10', 'boom_m11'])
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True, target=target,
                         actual_build='exe', actual_PE='pe', actual_observation='run',
                         diagnostic=dict(canonical_symbol='boom_m11'),
                         class_failure_locations={'25': dict(original=caller, member=member, operation=op)})
        self.linked = dict(verified=True, actual_build='exe', actual_PE='pe', calls=[
            dict(caller=3, PC=1, end_PC=4, label=self.label, opcode=182, constant=1)])

    def lookup(self, loader, name):
        item = self.members.get(name)
        if item and item.cls['origin']['loader'] == loader:
            return item.cls

    def raw(self, cls):
        return self.members[cls['name']]

    def discover(self, **limits):
        return F.discover(self, self.selection, self.stop, self.linked, 25, **limits)

    def test_anchors_first_and_deduplicates_inherited_receivers(self):
        before = deepcopy(self.selection)
        batch = self.discover()
        self.assertEqual(batch['observed_method'], 11)
        self.assertEqual(batch['sibling_methods'], [10])
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [11, 10])
        self.assertEqual(self.selection, before)
        self.assertFalse(batch['execution_inferred'] or batch['compiled'] or batch['executed'])

    def test_no_sibling_without_its_own_receiver_row(self):
        self.rows.pop(0)
        self.assertEqual(self.discover()['sibling_methods'], [])

    def test_no_sibling_without_pending_diagnostic(self):
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m10')
        self.assertEqual(self.discover()['sibling_methods'], [])

    def test_different_loader_or_archive_and_generated_classes_stay_separate(self):
        original = self.peer.cls['origin']
        for key, value in [('loader', 'platform'), ('source_id', 'other.jar'),
                           ('transformed', True), ('generated', True)]:
            with self.subTest(key=key):
                self.peer.cls['origin'] = dict(original, **{key: value})
                self.assertEqual(self.discover()['sibling_methods'], [])

    def test_failed_receiver_is_not_a_method(self):
        self.rows[0].update(target=None, error=2)
        self.assertEqual(self.discover()['sibling_methods'], [])

    def test_same_name_with_different_signature(self):
        self.peer.methods[0]['descriptor'] = '(I)V'
        self.assertEqual(self.discover()['sibling_methods'], [])

    def test_wrong_receiver_target(self):
        self.rows[0]['target'] = 11
        self.assertRaisesRegex(ValueError, 'Receiver target', self.discover)

    def test_duplicate_receiver(self):
        self.rows.append(dict(self.rows[0]))
        self.assertRaisesRegex(ValueError, 'Duplicate receiver', self.discover)

    def test_rejects_unverified_image_or_truncated_selection(self):
        self.linked['actual_PE'] = 'old'
        self.assertRaises(ValueError, self.discover)
        self.linked['actual_PE'] = 'pe'
        self.selection['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.discover)

    def test_rejects_wrong_call_site(self):
        self.linked['calls'][0]['PC'] += 1
        self.assertRaisesRegex(ValueError, 'linked invoke', self.discover)

    def test_missing_observed_body(self):
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m11')
        self.assertRaisesRegex(ValueError, 'Missing observed', self.discover)

    def test_selection_and_original_parent_disagree(self):
        self.peer.parent = 'Other'
        self.assertRaisesRegex(ValueError, 'Changed superclass', self.discover)

    def test_does_not_silently_truncate_roots(self):
        self.assertRaisesRegex(ValueError, 'too many', self.discover, max_methods=1)


class PredicateClass(ClassFile):
    def code(self, method):
        code = super().code(method)
        if code:
            code['handlers'] = []
        return code


class ConstantPredicates(unittest.TestCase):
    def setUp(self):
        self.members = {}

        def add(name, cid, methods, parent):
            f = PredicateClass(name, cid, methods)
            f.parent = f.cls['superclass'] = parent
            f.cls['origin']['source_id'] = 'classes.jar'
            self.members[name] = f
            return f

        caller = add('Caller', 0, [(3, 'test', '(LBlock;)Z', 9, '2a b60001 ac')], 'Object')
        base = add('Base', 1, [(11, 'test', '()Z', 4, '03ac')], 'Object')
        add('Block', 2, [], 'Base')
        self.peer = add('Peer', 3, [(8, 'test', '()Z', 4, '04ac')], 'Block')
        add('Child', 4, [], 'Peer')
        add('Other', 5, [(9, 'test', '()Z', 1, '2a b40002 ac')], 'Block')
        self.classes = [f.cls for f in self.members.values()]
        member = dict(owner='Block', name='test', descriptor='()Z', interface=False)
        caller.refs[1] = member
        selected = {'3': caller.selection(0)}
        host = F.SOURCE._method(self, caller.cls, 0, selected)[0]
        target = F.SOURCE._method(self, base.cls, 0, selected)[0]
        op = list(F.SOURCE.IR.stream(caller.bodies[0]))[1]
        label = 'boom_batch_call_0_1_182'
        self.site = dict(label=label, class_sha256=host['origin']['sha256'], caller_class=0,
                         caller_methods=[3], descriptor='()Z', opcode=182, constant=1,
                         diagnostic=None, table=35, resolved_method=11,
                         dispatch=dict(symbolic_owner=2, receiver_constraint=2, resolved_owner=1,
                                       resolved_index=0, interface=False))
        self.rows = [dict(receiver=r, target=t, error=0) for r, t in ((2, 11), (3, 8), (4, 8), (5, 9))]
        table = dict(id=35, resolved_method=11, interface=False, diagnostic=None, rows=self.rows)
        self.selection = dict(dispatch_rows_pruned=False, selected_methods=selected,
                              selected_classes=[dict(class_id=i, diagnostic=None) for i in range(6)],
                              selected_dispatch_sites={label: self.site}, selected_dispatch_tables={'35': table},
                              unprovided_diagnostic_symbols=['boom_m8', 'boom_m9', 'boom_m11'])
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True, target=target,
                         actual_build='exe', actual_PE='pe', actual_observation='run',
                         diagnostic=dict(canonical_symbol='boom_m11'),
                         class_failure_locations={'25': dict(original=host, member=member, operation=op)})
        self.linked = dict(verified=True, actual_build='exe', actual_PE='pe',
                           sites={label: self.site}, tables={'35': table}, calls=[
                               dict(caller=3, PC=1, end_PC=4, label=label, opcode=182, constant=1)])

    def raw(self, cls):
        return self.members[cls['name']]

    def lookup(self, loader, name):
        item = self.members.get(name)
        if item and item.cls['origin']['loader'] == loader:
            return item.cls

    def discover(self, **options):
        return F.constant_predicates(self, self.selection, self.stop, self.linked, 25, **options)

    def test_inherited_default_and_override(self):
        before = deepcopy(self.selection)
        batch = self.discover()
        self.assertEqual(batch['direct_method_ids'], [11, 8])
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [11, 8])
        self.assertEqual(batch['predicate_receivers'],
                         [dict(UID=11, receivers=[2]), dict(UID=8, receivers=[3, 4])])
        self.assertEqual(self.selection, before)
        self.assertFalse(batch['execution_inferred'] or batch['compiled'] or batch['linked'] or batch['executed'])

    def test_no_direct_receiver_required_for_base(self):
        self.assertNotIn(1, [r['receiver'] for r in self.rows])
        self.assertEqual(self.discover()['observed_method'], 11)

    def test_stale_linked_table(self):
        self.linked['tables'] = deepcopy(self.linked['tables'])
        self.linked['tables']['35']['rows'].pop()
        self.assertRaises(ValueError, self.discover)

    def test_wrong_inherited_receiver_target(self):
        self.rows[2]['target'] = 11
        self.assertRaises(ValueError, self.discover)

    def test_symbolic_owner_mismatch(self):
        self.site['dispatch']['resolved_owner'] = 2
        self.assertRaises(ValueError, self.discover)

    def test_erred_branches_remain_in_table(self):
        self.rows[1].update(error=14, target=None)
        self.assertEqual(self.discover()['predicate_receivers'][1]['receivers'], [4])
        self.assertEqual(self.rows[1]['error'], 14)

    def test_foreign_method_excluded(self):
        self.peer.cls['origin']['source_id'] = 'other.jar'
        self.assertEqual(self.discover()['direct_method_ids'], [11])

    def test_absent_state(self):
        self.selection['selected_classes'][3]['diagnostic'] = 1
        self.assertEqual(self.discover()['direct_method_ids'], [11])

    def test_unrelated_pending_body(self):
        self.peer.bodies[0] = bytes.fromhex('05ac')
        self.assertEqual(self.discover()['direct_method_ids'], [11])

    def test_static_body_excluded(self):
        self.peer.methods[0]['access'] = 9
        self.assertEqual(self.discover()['direct_method_ids'], [11])

    def test_limit_is_not_silent_truncation(self):
        self.assertRaises(ValueError, self.discover, max_methods=1)

    def test_hierarchy_cycle(self):
        self.members['Block'].cls['superclass'] = self.members['Block'].parent = 'Block'
        self.assertRaises(ValueError, self.discover)

    def test_changed_observed_code(self):
        self.members['Base'].bodies[0] = bytes.fromhex('04ac')
        self.assertRaises(ValueError, self.discover)


if __name__ == '__main__':
    unittest.main()
