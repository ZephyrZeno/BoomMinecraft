"""Check original builder varargs and expansion against an installed virtual table."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


_spec = spec_from_file_location('registrations', Path(__file__).resolve().parents[1] / 'scripts' /
                               'original-array-registration-batch.py')
BATCH = module_from_spec(_spec)
_spec.loader.exec_module(BATCH)


class ArrayRegistrations(unittest.TestCase):
    def setUp(self):
        self.target = dict(UID=9, access=4, descriptor='(LBuilder;)V')
        self.member = dict(owner='Builder', name='add', descriptor='([LKey;)LBuilder;', interface=False)
        self.field = dict(owner='Owner', name='enabled', descriptor='LBoolKey;')
        self.raw = SimpleNamespace(class_name=lambda index: {1: 'Key'}[index],
                                   member=lambda index: {2: self.field, 3: self.member}[index])
        self.site = dict(table=7, diagnostic=None,
                         dispatch=dict(symbolic_owner=6, resolved_owner=6, receiver_constraint=6))
        self.selection = dict(selected_dispatch_sites={'boom_batch_call_6_8_182': self.site},
                              dispatch_rows_pruned=False)
        self.stop = dict(target=self.target, actual_build='image', actual_PE='linked', actual_observation='run')
        self.seed = self.plan([self.target])
        self.location = dict(original=dict(UID=5, ClassID=6),
                             operation=dict(pc=4, opcode=182, operand=dict(Constant=8)))
        self.pending = [dict(self.target, UID=i) for i in (8, 9, 4)]

    @staticmethod
    def code(count=1):
        arg = b''.join(bytes([89, 3 + i, 178, 0, 2, 83]) for i in range(count))
        return dict(handlers=[], max_locals=2, max_stack=5,
                    bytes=bytes([43, count + 3, 189, 0, 1]) + arg + bytes([182, 0, 3, 87, 177]))

    def match(self, **changes):
        return BATCH._registration(self.target, self.raw, dict(self.code(), **changes), self.member)

    def test_indexed_properties_keep_field_identity_and_position(self):
        for size in range(1, 6):
            result = self.match(**self.code(size))
            self.assertEqual(result['PC'], 5 + 6 * size)
            self.assertEqual(result['fields'], [dict(index=i, PC=7 + 6 * i, field=self.field) for i in range(size)])

    @staticmethod
    def varargs(size):
        def literal(value):
            if value <= 5:
                return bytes([3 + value])
            if value <= 127:
                return bytes([16, value])
            return b'\x11' + value.to_bytes(2, 'big')

        stores = b''.join(b'\x59' + literal(i) + b'\xb2\x00\x02\x53' for i in range(size))
        return b'\x2b' + literal(size) + b'\xbd\x00\x01' + stores + b'\xb6\x00\x03\x57\xb1'

    def test_wide_counts_and_indexes_keep_exact_offsets(self):
        for size in (6, 7, 127, 128, 129):
            with self.subTest(size=size):
                body = self.varargs(size)
                result = self.match(bytes=body)
                self.assertEqual(result['PC'], len(body) - 5)
                self.assertEqual([f['index'] for f in result['fields']], list(range(size)))
                self.assertEqual([f['PC'] for f in result['fields']],
                                 [pc for pc in range(len(body)) if body[pc:pc + 3] == b'\xb2\x00\x02'])

    def test_wide_reject_signed_length_and_wrong_last_index(self):
        for size in (7, 129):
            for pc in (2, -10):
                body = bytearray(self.varargs(size))
                body[pc] = 255
                self.assertIsNone(self.match(bytes=bytes(body)))

    def test_reject_malformed_sizes_indexes_and_invocations(self):
        for size in (0, 6):
            self.assertIsNone(self.match(**self.code(size)))
        for pc, value in ((0, 42), (1, 5), (6, 4), (7, 180), (10, 79), (11, 183), (14, 88), (15, 176)):
            code = bytearray(self.code()['bytes'])
            code[pc] = value
            with self.subTest(pc=pc):
                self.assertIsNone(self.match(bytes=bytes(code)))

    def test_reject_different_descriptors_or_field_kind(self):
        for desc in ('I', '[LKey;', 'LBoolKey'):
            self.field['descriptor'] = desc
            self.assertIsNone(self.match())
        self.field.update(descriptor='LKey;', interface=False)
        self.assertIsNone(self.match())
        del self.field['interface']
        for changes in (dict(descriptor='([LObject;)LBuilder;'), dict(name='other'), dict(interface=True)):
            self.assertIsNone(BATCH._registration(self.target, self.raw, self.code(), dict(self.member, **changes)))

    def test_skip_handlers_and_other_method_shapes(self):
        for changes in (dict(handlers=[{}]), dict(max_locals=3), dict(max_stack=6)):
            self.assertIsNone(self.match(**changes))
        for changes in (dict(access=9), dict(descriptor='(Ljava/lang/Object;)V')):
            self.assertIsNone(BATCH._registration(dict(self.target, **changes), self.raw, self.code(), self.member))

    def plan(self, methods):
        ids = [m['UID'] for m in methods]
        calls = [dict(PC=11, opcode=182, constant=3, caller=i, member=self.member,
                      target=18, kind='virtual-dispatch') for i in ids]
        sites = [dict(PC=11, caller=i, member=self.member, table_selected=True, table=2) for i in ids]
        return dict(original_method_roots=methods, direct_method_ids=ids, virtual_sites=sites, calls=calls,
                    additional_virtual_ids=[], deferred_UIDs=[], pending_interface_targets=[],
                    required_interface_sites=[], required_interface_tables=[], compiler_requests=ids)

    def expand(self, limit=3, change=None):
        def partition(*args, **kwargs):
            result = self.plan([self.target, *kwargs['extra_roots']])
            if change:
                change(result)
            return result

        location = (dict(UID=5, PC=4), self.location)
        getters = SimpleNamespace(invocation=lambda stop: location)
        overrides = [(item, self.raw, None, self.code()) for item in self.pending]
        with (patch.object(BATCH.AUTO, '_load', return_value=getters),
              patch.object(BATCH.AUTO, '_pending_overrides', return_value=overrides),
              patch.object(BATCH.B, 'partition', side_effect=partition),
              patch.object(BATCH.D.REPLAY, 'requests', side_effect=lambda stop, plan: plan['direct_method_ids'])):
            return BATCH.expand(None, self.selection, self.stop, self.seed, max_methods=limit)

    def test_preserve_observed_target_before_sorted_peers_and_apply_budget(self):
        before = deepcopy(self.seed)
        self.assertIsNone(self.expand(1))
        self.assertEqual(self.expand(2)['compiler_requests'], [9, 4])
        result = self.expand()
        self.assertEqual(result['compiler_requests'], [9, 4, 8])
        self.assertFalse(result['array_registrations']['execution_inferred'])
        self.assertEqual(before, self.seed)

    def test_no_group_when_witness_pruned_or_unavailable(self):
        self.selection['dispatch_rows_pruned'] = True
        self.assertIsNone(self.expand())
        self.selection['dispatch_rows_pruned'] = False
        self.site['diagnostic'] = 0
        self.assertIsNone(self.expand())
        self.site['diagnostic'] = None
        self.pending.pop(1)
        self.assertIsNone(self.expand())

    def test_decline_incomplete_partition(self):
        self.assertIsNone(self.expand(change=lambda plan: plan.update(deferred_UIDs=[1])))

    def test_reject_retargeted_dispatch_and_wrong_position(self):
        for key, change in [('calls', dict(target=19)), ('virtual_sites', dict(table=9)),
                            ('calls', dict(PC=1)), ('calls', dict(constant=4))]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.expand(change=lambda plan: plan[key][-1].update(change))
        self.location['operation']['pc'] = 7
        self.assertRaises(ValueError, self.expand)

    def test_keep_previous_expansion_and_non_bytecode_results(self):
        for prior in (dict(kind='bytecode', expansion='other'), dict(kind='native')):
            with patch.object(BATCH.ITERATORS, 'prepare', return_value=prior):
                self.assertIs(BATCH.prepare(None, None, None, None, None, None), prior)


class RegistrationOverrides(unittest.TestCase):
    def setUp(self):
        self.base = base = ArrayRegistrations()
        base.setUp()
        base.target.update(ClassID=1)
        base.site.update(label='boom_batch_call_6_8_182')
        base.selection.update(selected_classes=[dict(class_id=1), dict(class_id=2)],
                              selected_methods={'18': dict(class_id=2)})
        self.peer = dict(base.target, UID=4, ClassID=2)
        self.code = base.code()
        body = self.code['bytes']
        self.chain = dict(self.code, bytes=body[:-2] + body[1:])
        self.positions = [11, 24]
        self.active = {2}
        self.super_call = None

    def expand(self, limit=4, change=None):
        f = self.base
        getters = SimpleNamespace(invocation=lambda stop: (dict(UID=5, PC=4), f.location))
        active = SimpleNamespace(_active_uses=lambda *args: self.active)
        declarations = [(self.peer, f.raw, 0, self.chain), (f.target, f.raw, 0, self.code)]

        def partition(*args, **kwargs):
            self.assertEqual(kwargs['extra_roots'], [self.peer])
            self.assertEqual(kwargs['max_methods'], limit)
            plan = f.plan([f.target, self.peer])
            call, site = plan['calls'].pop(), plan['virtual_sites'].pop()
            if self.super_call:
                plan['calls'].append(self.super_call)
            for pc in self.positions:
                plan['calls'].append(dict(call, PC=pc))
                plan['virtual_sites'].append(dict(site, PC=pc))
            plan.update(dispatch_rows_pruned=False, dispatch_sources=[dict(status='selected')])
            if change:
                change(plan)
            return plan

        with (patch.object(BATCH.AUTO, '_load', return_value=getters),
              patch.object(BATCH.AUTO, '_pending_overrides', return_value=declarations),
              patch.object(BATCH.D, '_load', return_value=active),
              patch.object(BATCH.B, 'partition', side_effect=partition),
              patch.object(BATCH.D.REPLAY, 'requests', side_effect=lambda _, p: p['direct_method_ids'])):
            return BATCH.expand_overrides(None, f.selection, f.stop, f.seed, max_methods=limit)

    def test_collect_repeated_builder_calls_without_reordering(self):
        seed = deepcopy(self.base.seed)
        batch = self.expand(2)
        self.assertEqual(batch['compiler_requests'], [9, 4])
        self.assertEqual([(c['caller'], c['PC']) for c in batch['calls']], [(9, 11), (4, 11), (4, 24)])
        self.assertEqual(batch['registration_overrides'], dict(
            site='boom_batch_call_6_8_182', table=7, method_ids=[9, 4], builder_table=2,
            builder_calls=3, dependency_ids=[], execution_inferred=False))
        self.assertEqual(self.base.seed, seed)

    def test_preserve_super_call_before_registration(self):
        self.chain = dict(self.code, bytes=bytes.fromhex('2a2bb70004') + self.code['bytes'])
        self.positions = [16]
        self.super_call = dict(caller=4, target=3, kind='selected', PC=2, opcode=183,
                               member=dict(owner='Base', name='configure', descriptor='(LBuilder;)V'))
        batch = self.expand()
        self.assertEqual(batch['calls'][1], self.super_call)
        self.assertEqual(batch['calls'][2]['PC'], 16)

    def test_fall_back_to_simple_registration_or_single_method(self):
        self.assertIsNone(self.expand(1))
        self.chain = self.code
        self.assertIsNone(self.expand())
        self.chain = dict(self.code, handlers=[{}])
        self.assertIsNone(self.expand())

    def test_decline_unknown_class_or_pending_dispatch(self):
        self.active.add(8)
        self.assertIsNone(self.expand())
        self.active.remove(8)
        self.assertIsNone(self.expand(change=lambda p: p.update(dispatch_sources=[dict(status='retained')])))
        self.assertIsNone(self.expand(change=lambda p: p.update(required_interface_sites=['missing'])))
        self.assertIsNone(self.expand(change=lambda p: p.update(dispatch_rows_pruned=True)))

    def test_reject_changed_positions_or_dispatch(self):
        for key, change in [('calls', dict(PC=17)), ('calls', dict(target=24)),
                            ('virtual_sites', dict(table=9)), ('virtual_sites', dict(table_selected=False))]:
            with self.subTest(key=key, change=change), self.assertRaises(ValueError):
                self.expand(change=lambda p: p[key][-1].update(change))

    def test_decline_unverified_builder_and_unrelated_virtual_call(self):
        self.base.selection['selected_methods'].clear()
        self.assertIsNone(self.expand())
        self.base.selection['selected_methods']['18'] = dict(class_id=2)
        self.base.seed['virtual_sites'][0]['table_selected'] = False
        self.assertIsNone(self.expand())
        self.assertFalse(BATCH._builder_calls(self.peer, self.base.raw, self.chain,
                                             dict(self.base.member, name='other')))

    def test_dependency_budget_includes_indirect_methods(self):
        def dependency(plan):
            plan['original_method_roots'].append(dict(UID=11, ClassID=2))
            plan['direct_method_ids'].append(11)

        self.assertIsNone(self.expand(2, dependency))
        self.assertEqual(self.expand(3, dependency)['registration_overrides']['dependency_ids'], [11])


if __name__ == '__main__':
    unittest.main()
