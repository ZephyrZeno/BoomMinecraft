"""Regression coverage for batching setters without changing the observed stop or dispatch."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / ('original-' + name + '.py')
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load('fluent-setter-batch')
AUTO = load('entry-auto-batch')


class FluentSetters(unittest.TestCase):
    def setUp(self):
        self.name = 'p/Options'
        self.access = 1
        self.fields = [dict(name=name, descriptor=desc, access=0)
                       for name, desc in [('enabled', 'Z'), ('amount', 'F'), ('id', 'Lp/Id;')]]
        self.methods = [
            self.method('amount', 'F', '2a23b500022ab0'),
            self.method('enable', '', '2a04b500012ab0'),
            self.method('id', 'Lp/Id;', '2a2bb500032ab0'),
            self.method('defaultId', '', '2ab20004b500032ab0'),
            self.method('disable', '', '2a03b500012a03b500012ab0'),
        ]
        owner = dict(id=1, name=self.name, access=1, method_ids=[8, 9, 10, 11, 12],
                     origin=dict(loader='vanilla-application', sha256='a' * 64))
        self.sources = SimpleNamespace(raw=lambda cls: self, classes=[None, owner])
        self.selection = dict(dispatch_rows_pruned=False, selected_methods={},
                              selected_dispatch_sites={}, selected_dispatch_tables={},
                              unprovided_diagnostic_symbols=[])
        for slot, uid in enumerate(owner['method_ids']):
            self.selection['unprovided_diagnostic_symbols'].append(f'boom_m{uid}')
            label = f'boom_batch_call_7_{uid}_182'
            self.selection['selected_dispatch_sites'][label] = dict(
                label=label, opcode=182, diagnostic=None, caller_class=7, caller_methods=[70], constant=uid,
                class_sha256='b' * 64, descriptor=self.methods[slot]['descriptor'], table=uid, resolved_method=uid,
                dispatch=dict(interface=False, symbolic_owner=1, resolved_owner=1,
                              resolved_index=slot, receiver_constraint=1))
            self.selection['selected_dispatch_tables'][str(uid)] = dict(
                id=uid, resolved_method=uid, diagnostic=None, interface=False,
                rows=[dict(receiver=1, target=uid, error=0)])
        target = B.CALLS._method(self.sources, owner, 1, {})[0]
        common = dict(verified=True, actual_PE='pe', actual_build='native')
        self.stop = dict(common, next_is_original_Java_Code_gap=True, actual_observation='run', target=target,
                         diagnostic=dict(canonical_symbol='boom_m9'), original_Context=dict(UID=70, PC=13),
                         context_location=dict(original=dict(UID=70, ClassID=7, origin=dict(sha256='b' * 64),
                                                             name='setup'),
                                               operation=dict(pc=13, opcode=182, operand=dict(Constant=9)),
                                               member=dict(owner=self.name, name='enable',
                                                           descriptor='()Lp/Options;', interface=False)))
        self.seed = dict(common, original_method_roots=[dict(target, owner=self.name, loader='vanilla-application')],
                         direct_method_ids=[9], source_only=True, dispatch_rows_pruned=False,
                         compiled=False, linked=False, executed=False, execution_inferred=False,
                         actual_graph_installed=False, entry='run', calls=[], deferred_UIDs=[],
                         additional_virtual_ids=[], pending_interface_targets=[])
        self.seed['compiler_requests'] = B.READERS.REPLAY.requests(self.stop, self.seed)

    def method(self, name, arg, body):
        return dict(name=name, descriptor=f'({arg})L{self.name};', access=1,
                    code=dict(bytes=bytes.fromhex(body), handlers=[], max_stack=2, max_locals=1 + bool(arg)))

    def member(self, index):
        if index == 5:
            return self.forwarded
        if index == 4:
            return dict(owner='p/Id', name='DEFAULT', descriptor='Lp/Id;')
        field = self.fields[index - 1]
        return dict(owner=self.name, name=field['name'], descriptor=field['descriptor'])

    def code(self, method):
        return method['code']

    def void_method(self, arg='Lp/Id;', code='2a2bb50003b1'):
        return dict(self.method('store', arg, code), descriptor=f'({arg})V')

    def test_void_supported_arguments(self):
        for arg, op in [('Lp/Id;', 43), ('[I', 43), ('Z', 27), ('I', 27), ('F', 35)]:
            with self.subTest(arg=arg):
                self.fields[0] = dict(name='value', descriptor=arg, access=2)
                method = self.void_method(arg, f'2a{op:02x}b50001b1')
                self.assertEqual(B.void_write(self, method), [
                    dict(PC=2, field=self.member(1), value_PC=1, value_opcode=op)])
                self.assertIsNone(B.writes(self, method))

    def test_void_requires_exact_store_and_return(self):
        for code in ('2a2bb500032ab0', '2a2bb50003b0', '2a2bb5000300b1', '2b2ab50003b1',
                     '2a2bb30003b1', '2a1bb50003b1', '2a04b50001b1', '2a2bb500012a2bb50003b1'):
            with self.subTest(code=code):
                self.assertIsNone(B.void_write(self, self.void_method(code=code)))
        self.assertIsNone(B.void_write(self, self.void_method('Ljava/lang/Object;')))
        self.assertIsNone(B.void_write(self, self.methods[2]))

    def test_void_rejects_unsafe_field_flags(self):
        for access in (8, 16, 64):
            self.fields[2]['access'] = access
            self.assertIsNone(B.void_write(self, self.void_method()))

    def test_void_rejects_special_methods_and_frames(self):
        method = self.void_method()
        for change in [dict(access=flag) for flag in (0, 9, 33, 257, 1025)] + [dict(name='<init>')]:
            self.assertIsNone(B.void_write(self, dict(method, **change)))
        for change in [dict(handlers=[{}]), dict(max_stack=3), dict(max_locals=1)]:
            self.assertIsNone(B.void_write(self, dict(method, code=dict(method['code'], **change))))

    def group(self, limit=512):
        seed = dict(kind='bytecode', stop=self.stop, request=self.seed)
        return AUTO._group_methods(self.sources, self.selection, seed, None, limit)

    def forwarding_case(self, arg='F', value='0b'):
        target = self.method('amount', arg, '2a2323b60006572ab0' if arg == 'F' else '2a1b1bb60006572ab0')
        target['code']['max_stack'] = 3
        self.methods[0] = target
        self.methods[1] = self.method('minimum', '', '2a' + value + 'b60005b0')
        self.selection['selected_dispatch_sites']['boom_batch_call_7_8_182']['descriptor'] = target['descriptor']
        item = B.CALLS._method(self.sources, self.sources.classes[1], 0, {})[0]
        self.forwarded = dict(owner=self.name, name='amount', interface=False, descriptor=target['descriptor'])
        self.stop['target'] = item
        self.stop['diagnostic']['canonical_symbol'] = 'boom_m8'
        self.stop['context_location']['member'] = self.forwarded.copy()
        self.stop['context_location']['operation']['operand']['Constant'] = 8
        self.seed.update(original_method_roots=[dict(item, owner=self.name, loader='vanilla-application')],
                         direct_method_ids=[8], calls=[dict(caller=8, kind='virtual-dispatch', PC=3,
                                                           opcode=182, target=13)],
                         virtual_sites=[dict(caller=8, PC=3, table=13, table_selected=True)])
        self.seed['compiler_requests'] = B.READERS.REPLAY.requests(self.stop, self.seed)

    def partition(self, sources, selection, stop, **options):
        self.assertTrue(options['reuse_virtual_tables'])
        plan = deepcopy(self.seed)
        for method in options['extra_roots']:
            uid = method['UID']
            plan['direct_method_ids'].append(uid)
            plan['original_method_roots'].append(dict(method, owner=self.name, loader='vanilla-application'))
            plan['calls'].append(dict(caller=uid, PC=2, opcode=182, target=8, defining_class=1,
                                      kind='virtual-dispatch', member=self.forwarded))
            plan['virtual_sites'].append(dict(caller=uid, PC=2, table=8, table_selected=True))
        plan.update(required_interface_sites=[], required_interface_tables=[])
        return plan

    def test_forwarders_keep_observed_method_first(self):
        for arg, value in [('F', '0b'), ('I', '02')]:
            self.forwarding_case(arg, value)
            before = deepcopy((self.seed, self.selection, self.stop))
            with patch.object(AUTO.ENTRY.DIAG.BATCH, 'partition', self.partition):
                result = self.group()
            self.assertEqual(result['expansion'], 'fluent-forwarders')
            batch = result['request']
            self.assertEqual([m['method_id'] for m in batch['compiler_requests']], [8, 9])
            self.assertEqual(batch['calls'][:1], self.seed['calls'])
            self.assertFalse(batch['fluent_forwarders']['execution_inferred'])
            self.assertEqual(before, (self.seed, self.selection, self.stop))

    def test_forwarders_respect_limit_and_declaration_order(self):
        self.forwarding_case()
        self.methods[3] = self.method('maximum', '', '2a0db60005b0')
        with patch.object(AUTO.ENTRY.DIAG.BATCH, 'partition', self.partition):
            self.assertIs(self.group(1)['request'], self.seed)
            self.assertEqual(self.group(2)['request']['direct_method_ids'], [8, 9])
            self.assertEqual(self.group(3)['request']['direct_method_ids'], [8, 9, 11])

    def test_skip_unrelated_forwarders(self):
        for body in ['2a03b60005b0', '2a0bb60004b0', '2a0bb70005b0', '2a0bb60005572ab0']:
            self.forwarding_case()
            self.methods[1]['code']['bytes'] = bytes.fromhex(body)
            self.assertIs(self.group()['request'], self.seed)
        self.forwarding_case()
        self.methods[1]['code']['handlers'] = [dict(start=0, end=5, target=5)]
        self.assertIs(self.group()['request'], self.seed)

    def test_forwarders_require_pending_monomorphic_sites(self):
        self.forwarding_case()
        self.selection['selected_dispatch_tables']['9']['rows'].append(dict(receiver=2, target=14, error=0))
        self.assertIs(self.group()['request'], self.seed)
        self.selection['selected_dispatch_tables']['9']['rows'].pop()
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m9')
        self.assertIs(self.group()['request'], self.seed)

    def test_reject_changed_forwarding_source_or_location(self):
        self.forwarding_case()
        self.stop['target']['Code_SHA256'] = 'f' * 64
        self.assertRaises(ValueError, self.group)
        self.forwarding_case()
        self.stop['context_location']['member']['name'] = 'different'
        self.assertRaises(ValueError, self.group)

    def test_forwarders_recheck_resolved_calls_and_tables(self):
        self.forwarding_case()
        for key, field, value in [('calls', 'target', 12), ('calls', 'PC', 1), ('virtual_sites', 'table', 12)]:
            def changed(*args, **kwargs):
                plan = self.partition(*args, **kwargs)
                plan[key][-1][field] = value
                return plan
            with patch.object(AUTO.ENTRY.DIAG.BATCH, 'partition', changed):
                self.assertRaises(ValueError, self.group)

    def test_priority_and_identity(self):
        before = deepcopy((self.seed, self.selection, self.stop))
        result = self.group()
        self.assertEqual(result['expansion'], 'fluent-setters')
        batch = result['request']
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [9, 8, 10, 11, 12])
        self.assertEqual(batch['compiler_requests'][:1], self.seed['compiler_requests'])
        self.assertEqual([s['value_opcode'] for m in batch['setter_sources'] for s in m['writes']],
                         [4, 35, 43, 178, 3, 3])
        self.assertFalse(batch['execution_inferred'] or batch['linked'])
        self.assertEqual(before, (self.seed, self.selection, self.stop))

    def inherited(self):
        # A subclass inherits a boolean setter. A second call names the base class.
        self.methods[1] = self.method('enabled', 'Z', '2a1bb500012ab0')
        owner = self.sources.classes[1]
        child = dict(id=2, name='p/Child', access=1, method_ids=[], superclass=self.name,
                     origin=dict(loader='vanilla-application', sha256='c' * 64))
        self.child = SimpleNamespace(name=child['name'], access=1, parent=self.name, methods=[])
        self.sources.classes.append(child)
        self.sources.raw = lambda cls: self if cls is owner else self.child
        self.sources.lookup = lambda loader, name: next((c for c in self.sources.classes[1:]
                                                        if (c['origin']['loader'], c['name']) == (loader, name)), None)
        target = B.CALLS._method(self.sources, owner, 1, {})[0]
        self.stop['target'] = target
        self.stop['context_location']['member'] = dict(
            owner=child['name'], name=target['name'], descriptor=target['descriptor'], interface=False)
        self.seed['original_method_roots'] = [dict(target, owner=self.name, loader=owner['origin']['loader'])]
        self.seed['compiler_requests'] = B.READERS.REPLAY.requests(self.stop, self.seed)
        self.selection['unprovided_diagnostic_symbols'] = ['boom_m9', 'boom_m10']
        for uid in (9, 10):
            self.selection['selected_dispatch_tables'][str(uid)]['rows'].append(dict(receiver=2, target=uid, error=0))
        site = self.selection['selected_dispatch_sites']['boom_batch_call_7_9_182']
        site['dispatch'].update(symbolic_owner=2, receiver_constraint=2)
        site['descriptor'] = target['descriptor']
        return child

    def test_inherited_boolean_and_reference(self):
        self.inherited()
        before = deepcopy((self.stop, self.selection, self.seed))
        result = self.group()
        self.assertEqual(result['expansion'], 'fluent-setters')
        plan = result['request']
        self.assertEqual(plan['observed_setter'], 9)
        self.assertEqual(plan['direct_method_ids'], [9, 10])
        self.assertEqual(plan['compiler_requests'][:1], self.seed['compiler_requests'])
        self.assertEqual([s['writes'][0]['value_opcode'] for s in plan['setter_sources']], [27, 43])
        self.assertFalse(plan['linked'] or plan['execution_inferred'])
        self.assertIs(self.group(1)['request'], self.seed)
        self.assertEqual(before, (self.stop, self.selection, self.seed))

    def test_inherited_rejects_shadowed_declaration(self):
        child = self.inherited()
        child['method_ids'].append(31)
        self.child.methods.append(dict(self.methods[1], access=2))
        self.assertIs(self.group()['request'], self.seed)

    def test_inherited_requires_original_subclass(self):
        child = self.inherited()
        for flag in ('transformed', 'generated'):
            child['origin'][flag] = True
            self.assertIs(self.group()['request'], self.seed)
            del child['origin'][flag]
        child['origin']['loader'] = 'other'
        self.assertIs(self.group()['request'], self.seed)

    def test_inherited_requires_parent_match(self):
        self.inherited()
        self.child.parent = 'p/Other'
        self.assertIs(self.group()['request'], self.seed)

    def test_inherited_rejects_invalid_table(self):
        self.inherited()
        rows = self.selection['selected_dispatch_tables']['9']['rows']
        for change in [dict(receiver=1), dict(receiver=3), dict(error=1), dict(target=77)]:
            with self.subTest(change=change):
                rows[1] = dict(dict(receiver=2, target=9, error=0), **change)
                self.assertIs(self.group()['request'], self.seed)
        rows.pop()
        self.assertIs(self.group()['request'], self.seed)

    def test_inherited_checks_symbolic_owner(self):
        self.inherited()
        self.stop['context_location']['member']['owner'] = self.name
        with self.assertRaises(ValueError):
            self.group()

    def test_inherited_requires_boolean_argument(self):
        for arg, field in [('I', '01'), ('', '01'), ('Z', '02'), ('Z', '03')]:
            with self.subTest(arg=arg, field=field):
                self.assertIsNone(B.writes(self, self.method('bad', arg, '2a1bb500' + field + '2ab0')))

    def test_inherited_keeps_forwarder_checks_strict(self):
        self.inherited()
        self.assertEqual(B._sites(self.selection, self.sources.classes[1], {9, 10}), {})

    def nested(self):
        child = self.inherited()
        child['access'] = self.child.access = 32
        grand = dict(id=3, name='p/Leaf', access=32, method_ids=[], superclass=child['name'],
                     origin=dict(loader='vanilla-application', sha256='d' * 64))
        self.leaf = SimpleNamespace(name=grand['name'], access=32, parent=child['name'], methods=[])
        self.sources.classes.append(grand)
        self.sources.raw = lambda cls: (self, self.child, self.leaf)[cls['id'] - 1]
        for uid in (9, 10):
            self.selection['selected_dispatch_tables'][str(uid)]['rows'].insert(0, dict(receiver=3, target=uid, error=0))
        return child, grand

    def test_nested_package_receivers(self):
        self.nested()
        self.assertEqual(self.group()['request']['direct_method_ids'], [9, 10])

    def test_nested_receiver_cycle(self):
        child, grand = self.nested()
        child['superclass'] = self.child.parent = grand['name']
        self.assertIs(self.group()['request'], self.seed)

    def test_nested_receiver_missing_intermediate(self):
        self.nested()
        self.selection['selected_dispatch_tables']['10']['rows'].pop()
        self.assertIs(self.group()['request'], self.seed)

    def test_nested_nonpublic_receiver_outside_package(self):
        _, grand = self.nested()
        grand['name'] = self.leaf.name = 'other/Leaf'
        self.assertIs(self.group()['request'], self.seed)

    def test_nested_shadowed_declaration(self):
        _, grand = self.nested()
        grand['method_ids'].append(17)
        self.leaf.methods.append(self.methods[1].copy())
        self.assertIs(self.group()['request'], self.seed)

    def converted(self):
        self.fields[0].update(name='count', descriptor='I')
        self.methods[1] = self.method('wrap', 'Lp/Value;', '2a2bb80005b500032ab0')
        self.methods[2] = self.method('count', 'I', '2a1bb500012ab0')
        self.forwarded = dict(owner='p/Id', name='of', descriptor='(Ljava/lang/Object;)Lp/Id;', interface=False)
        helper = dict(self.forwarded, code=dict(bytes=bytes.fromhex('01b0')), access=9)
        cls = dict(id=2, name='p/Id', access=1, method_ids=[31],
                   origin=dict(loader='vanilla-application', sha256='c' * 64))
        self.sources.classes.append(cls)
        self.factory = SimpleNamespace(name='p/Id', access=1, methods=[helper], code=self.code)
        self.sources.raw = lambda c: self.factory if c is cls else self
        self.sources.lookup = lambda loader, name: cls if name == cls['name'] else None
        info = B.CALLS._method(self.sources, cls, 0, {})[0]
        self.selection['selected_methods']['31'] = dict(class_id=2, name='of', descriptor=helper['descriptor'],
                                                        code_sha256=info['Code_SHA256'], source_sha256='c' * 64)
        self.selection['unprovided_diagnostic_symbols'] = ['boom_m9', 'boom_m10']
        for uid in (9, 10):
            site = self.selection['selected_dispatch_sites'][f'boom_batch_call_7_{uid}_182']
            site['descriptor'] = self.methods[uid-8]['descriptor']
        target = B.CALLS._method(self.sources, self.sources.classes[1], 1, {})[0]
        self.stop['target'] = target
        self.stop['context_location']['member'].update(name='wrap', descriptor=target['descriptor'])
        self.seed['original_method_roots'] = [dict(target, owner=self.name, loader='vanilla-application')]
        self.seed['calls'] = [dict(caller=9, opcode=184, PC=2, constant=5, member=self.forwarded.copy(),
                                  kind='selected', target=31, defining_class=2)]
        self.seed['compiler_requests'] = B.READERS.REPLAY.requests(self.stop, self.seed)

    def test_converted_reference_and_int(self):
        self.converted()
        before = deepcopy(self.seed)
        plan = self.group()['request']
        self.assertEqual(self.seed, before)
        self.assertEqual(plan['direct_method_ids'], [9, 10])
        self.assertEqual(plan['calls'], before['calls'])
        first, second = plan['setter_sources']
        self.assertEqual(first['writes'][0]['conversion'], before['calls'][0])
        self.assertEqual(second['writes'][0]['field']['descriptor'], 'I')

    def test_converted_missing_selected_helper(self):
        self.converted()
        self.selection['selected_methods'].clear()
        self.assertRaises(ValueError, self.group)

    def test_converted_changed_target(self):
        self.converted()
        self.seed['calls'][0]['target'] += 1
        self.assertRaises(ValueError, self.group)

    def test_converted_wrong_pc(self):
        self.converted()
        self.seed['calls'][0]['PC'] += 1
        self.assertIs(self.group()['request'], self.seed)

    def test_converted_wrong_result(self):
        self.converted()
        self.fields[2]['descriptor'] = 'Lp/Other;'
        self.assertIs(self.group()['request'], self.seed)

    def test_converted_reject_instance_helper(self):
        self.converted()
        self.factory.methods[0]['access'] = 1
        self.assertRaises(ValueError, self.group)

    def test_bounded(self):
        self.assertIs(self.group(1)['request'], self.seed)
        self.assertEqual(self.group(2)['request']['direct_method_ids'], [9, 8])

    def test_skip_ready_missing_and_polymorphic(self):
        self.selection['selected_methods']['10'] = {}
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m11')
        self.selection['selected_dispatch_tables']['8']['rows'].append(dict(receiver=2, target=44, error=0))
        self.assertEqual(self.group()['request']['direct_method_ids'], [9, 12])

    def test_different_observed_member(self):
        self.stop['context_location']['member']['name'] = 'disable'
        with self.assertRaises(ValueError):
            self.group()

    def test_different_code_digest(self):
        self.stop['target']['Code_SHA256'] = 'c' * 64
        with self.assertRaises(ValueError):
            self.group()

    def test_different_table(self):
        self.selection['selected_dispatch_tables']['10']['resolved_method'] = 11
        with self.assertRaises(ValueError):
            self.group()

    def test_unrecognized_bodies(self):
        for arg, code in [('', '2a04b500012bb0'), ('F', '2a23b500012ab0'),
                          ('Lp/Id;', '2a2bb500022ab0'), ('', '2ab20004b500012ab0'),
                          ('', '2a04b600012ab0'), ('', '2a04b500012a04b500022ab0')]:
            with self.subTest(body=code):
                self.assertIsNone(B.writes(self, self.method('bad', arg, code)))

    def test_field_flags_and_handlers(self):
        for flag in (8, 16, 64):
            self.fields[0]['access'] = flag
            self.assertIsNone(B.writes(self, self.methods[1]))
        self.fields[0]['access'] = 0
        self.methods[1]['code']['handlers'] = [dict(start=0, end=5, target=5)]
        self.assertIsNone(B.writes(self, self.methods[1]))

    def test_ambiguous_declaration(self):
        self.fields.append(self.fields[0].copy())
        self.assertIs(self.group()['request'], self.seed)

    def test_transformed_owner(self):
        self.stop['target']['origin']['transformed'] = True
        self.assertIs(self.group()['request'], self.seed)
