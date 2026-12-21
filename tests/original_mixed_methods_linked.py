"""Coverage of mixed entry batches, including static helpers and leaf methods."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location(
    'mixed_methods', Path(__file__).resolve().parents[1] / 'scripts/original-mixed-methods-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


def method(uid, name, access, code, pcs):
    return dict(UID=uid, Class=7, name=name, descriptor='()V', access=access, Class_SHA256='a' * 64,
                Code_hex=code, Code_SHA256=sha256(bytes.fromhex(code)).hexdigest(), emitted_PCs=pcs,
                original_handlers=[])


class ExpandedBinding(unittest.TestCase):
    def setUp(self):
        self.body = dict(UID=12, access=0x1001, name='test', descriptor='(Ljava/lang/Object;)Z')
        member = dict(name='test', descriptor=self.body['descriptor'], interface=True)
        invoke = dict(caller=5, PC=4, end_PC=9, label='invoke', opcode=185, constant=8, member=member)
        site = dict(label='invoke', table=10, resolved_method=2, opcode=185, constant=8,
                    descriptor=member['descriptor'], caller_methods=[5], diagnostic=None)
        original = dict(id=10, resolved_method=2, interface=True, diagnostic=None,
                        rows=[dict(receiver=6, target=12, error=0), dict(receiver=7, target=None, error=14)])
        extra = [dict(receiver=20, target=32, error=0), dict(receiver=21, target=33, error=0)]
        runtime = dict(original, rows=original['rows'] + extra)
        row = dict(caller=5, PC=4, end_PC=9, label='invoke', table=10, incoming=True, outgoing=False)
        self.paths = dict(sites={'invoke': site}, tables={'10': original, '11': {}}, calls=[row],
                          symbols=['boom_m12'], execution_inferred=False)
        self.linked = dict(verified=True, site=site, invoke=invoke, table=runtime, possible_receivers=[6],
                           position=dict(UID=5, PC=4), pending_diagnostic='boom_m12',
                           linked_new_body=False, execution_inferred=False, dispatch=dict(tables=1, sites=1, rows=4))
        self.proof = dict(verified=True, linked_dispatch=self.linked, site=site, table=original,
                          generated=extra, runtime_table=runtime, implementation_observed=False,
                          execution_inferred=False)
        self.extensions = {'10': [dict(r) for r in extra]}

    def check(self):
        return M.expanded_binding([self.body], self.paths, self.proof, self.extensions, 12)

    def test_preserves_original_plan_and_error_rows(self):
        paths, binding = self.check()
        self.assertEqual(paths['tables']['10'], binding['runtime_table'])
        self.assertEqual(paths['tables']['10']['rows'][1]['error'], 14)
        self.assertEqual(paths['symbols'], ['boom_m12', 'boom_m32', 'boom_m33'])
        self.assertEqual(paths['tables']['11'], {})
        self.assertEqual(len(self.paths['tables']['10']['rows']), 2)
        self.assertEqual(self.paths['symbols'], ['boom_m12'])

    def test_receiver_missing_from_current_definitions(self):
        self.extensions['10'].pop()
        self.assertRaises(ValueError, self.check)

    def test_wrong_target_in_previous_image(self):
        self.linked['pending_diagnostic'] = 'boom_m32'
        self.assertRaises(ValueError, self.check)

    def test_changed_original_selection(self):
        self.paths['tables']['10'] = dict(self.proof['table'], rows=self.proof['table']['rows'][:1])
        self.assertRaises(ValueError, self.check)

    def test_generated_receiver_cannot_alias_original_target(self):
        self.extensions['10'][0]['target'] = self.proof['generated'][0]['target'] = 12
        self.assertRaises(ValueError, self.check)

    def test_generated_receiver_must_follow_original_rows(self):
        self.extensions['10'][0]['receiver'] = self.proof['generated'][0]['receiver'] = 7
        self.assertRaises(ValueError, self.check)

    def test_prior_runtime_table_lost_error_row(self):
        self.linked['table']['rows'].pop(1)
        self.assertRaises(ValueError, self.check)

    def test_incorrect_caller_offset(self):
        self.linked['position']['PC'] += 1
        self.assertRaises(ValueError, self.check)

    def test_ambiguous_incoming_call(self):
        self.paths['calls'] *= 2
        self.assertRaises(ValueError, self.check)

    def test_different_parameter_type(self):
        self.body['descriptor'] = '(I)Z'
        self.assertRaises(ValueError, self.check)

    def test_unverified_execution_claim(self):
        self.proof['implementation_observed'] = True
        self.assertRaises(ValueError, self.check)


class MixedMethods(unittest.TestCase):
    def setUp(self):
        self.methods = [
            method(1, 'write', 1, 'b800032ab900050100b1', [0, 3, 4, 9]),
            method(2, 'helper', 8, 'b1', [0]),
            method(3, '<init>', 1, '2ab70002b1', [0, 1, 4]),
        ]
        self.plans = {
            '1': [dict(caller=1, PC=0, end_PC=3, constant=3, opcode=184, label='boom_m2',
                       kind='original-code', target=2, defining_class=7,
                       member=dict(name='helper', descriptor='()V')),
                  dict(caller=1, PC=4, end_PC=9, constant=5, opcode=185, label='boom_batch_call_7_5_185',
                       kind='interface-dispatch')],
            '2': [],
            '3': [dict(caller=3, PC=1, end_PC=4, constant=2, opcode=183, label='boom_m9',
                       kind='selected', target=9)],
        }
        self.selected = {str(m['UID']): dict(class_id=m['Class'], name=m['name'], descriptor=m['descriptor'],
                                              code_sha256=m['Code_SHA256'], source_sha256=m['Class_SHA256'])
                         for m in self.methods}
        self.ctor = dict(owner=7, method=3, available=True, target_emitted=True, modifiers=1,
                         descriptor='()V', code_sha256=self.methods[2]['Code_SHA256'], source_sha256='a' * 64)
        self.constructors = dict(sites=[dict(index=0, row=self.ctor)])

    def check(self):
        return M.check_source(self.methods, self.plans, self.selected, self.constructors)

    def test_mixed_entries(self):
        self.assertEqual(self.check(), dict(ordinary=[1, 2], constructors=[3], leaves=[2]))

    def test_ordered_exception_table_covers_entire_last_instruction(self):
        rows = [dict(start=0, end=9, target=9, catch_type='java/lang/Exception'),
                dict(start=0, end=10, target=3, catch_type=None)]
        self.methods[0]['original_handlers'] = rows
        table = dict(UID=1, handlers=[dict(row, catch_type_id=i) for i, row in enumerate(rows)])

        def check(tables):
            return M.check_source(self.methods, self.plans, self.selected, self.constructors, handlers=tables)

        self.assertEqual(check([table])['ordinary'], [1, 2])
        for tables in ([], [table, table], [dict(table, UID=3)], [dict(table, handlers=table['handlers'][::-1])]):
            self.assertRaises(ValueError, check, tables)
        table['handlers'][0]['catch_type'] = 'java/lang/Throwable'
        self.assertRaises(ValueError, check, [table])

    def test_exception_ranges_must_follow_instruction_boundaries(self):
        for key, pc in [('start', 1), ('end', 2), ('end', 0), ('target', 6), ('target', 10)]:
            row = dict(start=0, end=9, target=9, catch_type=None)
            row[key] = pc
            self.methods[0]['original_handlers'] = [row]
            with self.subTest(field=key, value=pc), self.assertRaises(ValueError):
                M.check_source(self.methods, self.plans, self.selected, self.constructors,
                               handlers=[dict(UID=1, handlers=[row])])

    def test_static_native_requires_both_declaration_and_binding(self):
        call = self.plans['1'][0]
        call.update(kind='native', target=40, label='boom_m40', defining_class=9,
                    member=dict(owner='Host', name='copy', descriptor='()V', interface=False))
        binding = dict(kind='native_declaration', caller_method=1, caller_class=7, constant=3, opcode=184,
                       resolved_method=40, descriptor='()V', label='boom_m40', implemented=False)
        self.methods[0]['bindings'] = [binding]
        decl = dict(UID=40, ClassID=9, Class='Host', access=0x109, Code_SHA256=None, name='copy', descriptor='()V')

        def check(d):
            return M.check_source(self.methods, self.plans, self.selected, self.constructors,
                                  native_declarations={'40': d})

        self.assertEqual(check(decl)['ordinary'], [1, 2])
        self.assertRaises(ValueError, self.check)
        for change in (dict(access=0x101), dict(ClassID=8), dict(descriptor='()I'), dict(Code_SHA256='a')):
            self.assertRaises(ValueError, check, dict(decl, **change))
        for refs in ([], [binding, binding], [dict(binding, constant=4)], [dict(binding, caller_method=2)]):
            self.methods[0]['bindings'] = refs
            self.assertRaises(ValueError, check, decl)

    def with_concat(self):
        label = 'boom_batch_call_7_9_186'
        helper = method(2, 'helper', 8, 'ba0009000057b1', [0, 5, 6])
        site = dict(label=label, caller_class=7, constant=9, opcode=186,
                    class_sha256=helper['Class_SHA256'], descriptor='()Ljava/lang/String;',
                    caller_methods=[2], diagnostic=None)
        helper['bindings'] = [dict(site, kind='invokedynamic', caller_method=2)]
        self.methods[1] = helper
        self.selected['2']['code_sha256'] = helper['Code_SHA256']
        self.plans['2'] = [dict(label=label, caller=2, PC=0, end_PC=5, opcode=186,
                                kind='invokedynamic', operand={'Constant': 9})]
        return {label: site}

    def test_concat_requires_an_original_site(self):
        sites = self.with_concat()
        result = M.check_source(self.methods, self.plans, self.selected, self.constructors, concat_sites=sites)
        self.assertEqual(result, dict(ordinary=[1, 2], constructors=[3], leaves=[]))
        with self.assertRaises(ValueError):
            self.check()

    def with_factory(self):
        label = 'boom_batch_call_7_8_186'
        helper = method(2, 'helper', 8, 'ba0008000057ba0008000057b1', [0, 5, 6, 11, 12])
        binding = dict(label=label, caller_class=7, caller_method=2, constant=8, opcode=186,
                       kind='invokedynamic', implemented=False, resolved_method=None,
                       descriptor='()Lp/Action;')
        helper['bindings'] = [binding.copy(), binding.copy()]
        self.methods[1] = helper
        self.selected['2']['code_sha256'] = helper['Code_SHA256']
        self.plans['2'] = [dict(label=label, caller=2, PC=pc, end_PC=pc+5, opcode=186,
                                kind='invokedynamic', operand={'Constant': 8}) for pc in (0, 6)]
        return {(2, pc): binding.copy() for pc in (0, 6)}

    def check_factories(self, bindings, **kw):
        return M.check_source(self.methods, self.plans, self.selected, self.constructors,
                              factory_bindings=bindings, **kw)

    def test_factory_shared_by_two_original_instructions(self):
        bindings = self.with_factory()
        result = self.check_factories(bindings)
        self.assertEqual(result, dict(ordinary=[1, 2], constructors=[3], leaves=[]))

    def test_every_factory_occurrence_needs_its_own_binding(self):
        bindings = self.with_factory()
        for key in ((1, 6), (2, 5), (2, 0)):
            wrong = {(2, 0): bindings[2, 0], key: bindings[2, 6]}
            self.assertRaises(ValueError, self.check_factories, wrong)
        self.methods[1]['bindings'].pop()
        self.assertRaises(ValueError, self.check_factories, bindings)

    def test_reject_unused_and_duplicate_bindings(self):
        bindings = self.with_factory()
        self.assertRaises(ValueError, self.check_factories, {**bindings, (2, 10): bindings[2, 0]})
        self.methods[1]['bindings'].append(bindings[2, 0])
        self.assertRaises(ValueError, self.check_factories, bindings)

    def test_reject_wrong_factory_contract(self):
        for key, value in [('caller_method', 1), ('caller_class', 8), ('constant', 7),
                           ('implemented', True), ('opcode', 185), ('resolved_method', 17)]:
            bindings = self.with_factory()
            bindings[2, 6][key] = value
            self.methods[1]['bindings'][1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check_factories(bindings)

    def test_callback_and_concat_can_coexist_with_distinct_constants(self):
        bindings = self.with_factory()
        label = 'boom_batch_call_7_9_186'
        helper = method(2, 'helper', 8, 'ba0008000057ba0009000057b1', [0, 5, 6, 11, 12])
        site = dict(label=label, caller_class=7, constant=9, opcode=186,
                    class_sha256=helper['Class_SHA256'], descriptor='()Ljava/lang/String;',
                    caller_methods=[2], diagnostic=None)
        del bindings[2, 6]
        helper['bindings'] = [bindings[2, 0], dict(site, kind='invokedynamic', caller_method=2)]
        self.methods[1] = helper
        self.selected['2']['code_sha256'] = helper['Code_SHA256']
        self.plans['2'][1].update(label=label, operand={'Constant': 9})
        self.check_factories(bindings, concat_sites={label: site})
        with self.assertRaises(ValueError):
            self.check_factories(bindings, concat_sites={label: site, bindings[2, 0]['label']: site})

    def test_callback_plan_requires_the_same_factory_at_each_occurrence(self):
        bindings = self.with_factory()
        first, second = [dict(row, factory=42) for row in self.plans['2']]
        plan = dict(sites=[first, second], receivers=[50],
                    targets=[(41, 'boom_m9'), (42, 'boom_m41'), (43, 'boom_m5')])
        M._factory_sites(bindings, plan)
        for sites in ([first], [first, first], [first, dict(second, factory=43)],
                      [first, dict(second, end_PC=12)], [first, dict(second, label='wrong')]):
            self.assertRaises(ValueError, M._factory_sites, bindings, dict(plan, sites=sites))
        self.assertRaises(ValueError, M._factory_sites, bindings, dict(plan, targets=[]))

    def test_factory_cannot_be_its_constructor_or_bridge(self):
        bindings = self.with_factory()
        targets = [(41, 'boom_m9'), (42, 'boom_m41'), (43, 'boom_m5')]
        for uid in (41, 43):
            plan = dict(sites=[dict(r, factory=uid) for r in self.plans['2']],
                        receivers=[50], targets=targets)
            with self.subTest(uid=uid), self.assertRaises(ValueError):
                M._factory_sites(bindings, plan)

    def test_reject_wrong_constructor_and_unreferenced_factory(self):
        bindings = self.with_factory()
        sites = [dict(r, factory=42) for r in self.plans['2']]
        targets = [(41, 'boom_m9'), (42, 'boom_m41'), (43, 'boom_m5')]
        wrong = [targets[0], (42, 'boom_m40'), targets[2]]
        more = targets + [(51, 'boom_m9'), (52, 'boom_m51'), (53, 'boom_m7')]
        for edges, receivers in ((wrong, [50]), (more, [50, 60]), (targets * 2, [50, 60])):
            with self.subTest(edges=edges), self.assertRaises(ValueError):
                M._factory_sites(bindings, dict(sites=sites, receivers=receivers, targets=edges))

    def test_concat_must_match_the_invokedynamic_instruction(self):
        sites = self.with_concat()
        call, = self.plans['2']
        for key, value in [('operand', {'Constant': 10}), ('kind', 'selected'), ('label', 'boom_m3'),
                           ('end_PC', 3), ('PC', 1), ('caller', 1)]:
            plans = dict(self.plans, **{'2': [dict(call, **{key: value})]})
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.check_source(self.methods, plans, self.selected, self.constructors, concat_sites=sites)

    def test_concat_requires_matching_bindings_and_caller_set(self):
        sites = self.with_concat()
        (label, site), = sites.items()
        for key, value in [('caller_methods', [2, 2]), ('caller_methods', [1, 2]),
                           ('class_sha256', 'b' * 64), ('descriptor', '()V'), ('diagnostic', 'pending')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.check_source(self.methods, self.plans, self.selected, self.constructors,
                               concat_sites={label: dict(site, **{key: value})})
        self.methods[1]['bindings'].clear()
        with self.assertRaises(ValueError):
            M.check_source(self.methods, self.plans, self.selected, self.constructors, concat_sites=sites)

    def test_missing_leaf(self):
        del self.plans['2']
        self.assertRaises(ValueError, self.check)

    def test_duplicate_uid(self):
        self.methods.append(self.methods[0])
        self.assertRaises(ValueError, self.check)

    def test_changed_code(self):
        self.methods[1]['Code_hex'] = '00b1'
        self.assertRaises(ValueError, self.check)

    def test_incomplete_trace(self):
        self.methods[0]['emitted_PCs'].remove(3)
        self.assertRaises(ValueError, self.check)

    def test_missing_call(self):
        self.plans['1'].pop()
        self.assertRaises(ValueError, self.check)

    def test_extra_leaf_call(self):
        self.plans['2'].append(self.plans['1'][0])
        self.assertRaises(ValueError, self.check)

    def test_changed_pool_entry(self):
        self.plans['1'][1]['constant'] = 4
        self.assertRaises(ValueError, self.check)

    def test_wrong_dispatch_site(self):
        self.plans['1'][1]['label'] = 'boom_batch_call_8_5_185'
        self.assertRaises(ValueError, self.check)

    def test_static_target_marked_instance(self):
        self.methods[1]['access'] = 0
        self.assertRaises(ValueError, self.check)

    def test_wrong_direct_entry(self):
        self.plans['1'][0]['label'] = 'boom_m2_body'
        self.assertRaises(ValueError, self.check)

    def test_changed_defining_class(self):
        self.plans['1'][0]['defining_class'] = 8
        self.assertRaises(ValueError, self.check)

    def test_external_target_inside_batch(self):
        self.plans['3'][0]['kind'] = 'original-code'
        self.assertRaises(ValueError, self.check)

    def test_constructor_missing(self):
        self.constructors['sites'].clear()
        self.assertRaises(ValueError, self.check)

    def test_constructor_duplicate(self):
        self.constructors['sites'] *= 2
        self.assertRaises(ValueError, self.check)

    def test_constructor_pending(self):
        self.ctor['target_emitted'] = False
        self.assertRaises(ValueError, self.check)

    def test_changed_constructor_code(self):
        self.ctor['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.check)

    def test_static_constructor(self):
        self.methods[2]['access'] = self.ctor['modifiers'] = 8
        self.assertRaises(ValueError, self.check)

    def test_unchecked_exception_range(self):
        self.methods[0]['original_handlers'] = [dict(start=0, end=9, target=9)]
        self.assertRaises(ValueError, self.check)

    def test_abstract_leaf(self):
        self.methods[1]['access'] |= 0x400
        self.assertRaises(ValueError, self.check)


class DirectBinding(unittest.TestCase):
    def setUp(self):
        self.methods = [method(1, 'run', 1, 'b80003b1', [0, 3]), method(2, 'helper', 8, 'b1', [0])]
        self.plans = {'1': [dict(opcode=184, kind='original-code', target=2)], '2': []}
        self.changes = dict(selected_dispatch_sites={}, selected_dispatch_tables={}, selected_dispatch_data_sha256={})
        site = dict(label='boom_batch_call_5_3_182', table=4, caller_methods=[8], descriptor='()V',
                    opcode=182, constant=3)
        table = dict(id=4, rows=[dict(receiver=7, target=1, error=0),
                                 dict(receiver=9, target=1, error=0),
                                 dict(receiver=12, target=11, error=0)])
        invoke = dict(caller=8, PC=23, end_PC=26, label=site['label'], opcode=182, constant=3,
                      member=dict(name='run', descriptor='()V'))
        self.paths = dict(sites={site['label']: site.copy()}, tables={'4': table.copy()})
        self.binding = dict(verified=True, position=dict(UID=8, PC=23), invoke=invoke, table=table,
                            site=site, pending_diagnostic='boom_m1', possible_receivers=[7, 9],
                            linked_new_body=False, execution_inferred=False)

    def bind(self):
        return M.direct_binding(self.methods, self.plans, self.changes, self.paths, self.binding, 1)

    def test_retain_full_table_and_prior_call(self):
        result = self.bind()
        self.assertEqual(result['runtime_table'], self.paths['tables']['4'])
        self.assertEqual(result['linked_invoke'], self.binding['invoke'])
        self.assertEqual(len(result['runtime_table']['rows']), 3)

    def test_reused_constructor_and_repeated_helper(self):
        self.plans['1'].append(dict(opcode=183, kind='selected', target=17))
        self.plans['1'].append(self.plans['1'][0].copy())
        self.assertTrue(self.bind()['verified'])

    def test_concat_does_not_establish_a_path_to_an_unrelated_helper(self):
        label = 'boom_batch_call_7_12_186'
        self.changes['selected_String_concat_sites'] = {
            label: dict(label=label, diagnostic=None, caller_class=7, caller_methods=[1], opcode=186, constant=12)}
        self.plans['1'].append(dict(opcode=186, kind='invokedynamic', label=label, caller=1,
                                    operand=dict(Constant=12)))
        self.assertTrue(self.bind()['verified'])
        self.plans['1'].pop(0)
        self.assertRaises(ValueError, self.bind)

    def test_unrelated_table_row_changed(self):
        self.paths['tables']['4']['rows'] = self.binding['table']['rows'][:2]
        self.assertRaises(ValueError, self.bind)

    def test_changed_receiver_set(self):
        self.binding['possible_receivers'].pop()
        self.assertRaises(ValueError, self.bind)

    def test_different_pending_method(self):
        self.binding['pending_diagnostic'] = 'boom_m2'
        self.assertRaises(ValueError, self.bind)

    def test_wrong_failing_instruction(self):
        self.binding['position']['PC'] = 17
        self.assertRaises(ValueError, self.bind)

    def test_changed_method_name(self):
        self.binding['invoke']['member']['name'] = 'other'
        self.assertRaises(ValueError, self.bind)

    def test_dispatch_to_static(self):
        self.methods[0]['access'] |= 8
        self.assertRaises(ValueError, self.bind)

    def test_unreachable_recursive_helper(self):
        self.plans['2'] = self.plans['1']
        self.plans['1'] = []
        self.assertRaises(ValueError, self.bind)

    def test_unverified_new_dispatch_data(self):
        self.changes['selected_dispatch_data_sha256']['adapter'] = 'a' * 64
        self.assertRaises(ValueError, self.bind)

    def test_unverified_outgoing_call(self):
        self.plans['2'].append(dict(opcode=185, kind='interface-dispatch'))
        self.assertRaises(ValueError, self.bind)

    def test_already_linked_target(self):
        self.binding['linked_new_body'] = True
        self.assertRaises(ValueError, self.bind)


class RetainedMethods(unittest.TestCase):
    def setUp(self):
        static = dict(name='helper', descriptor='()V')
        ctor = dict(name='<init>', descriptor='(Ljava/lang/Object;)V')
        hashes = dict(code_sha256='a' * 64, source_sha256='b' * 64)
        self.previous = {'2': dict(static, class_id=7, **hashes), '3': dict(ctor, class_id=9, **hashes)}
        self.directory = dict(rows=[[2, 7, 9, 1, 'boom_m2', None]])
        self.ctor = dict(owner=9, method=3, modifiers=1, available=True, target_emitted=True,
                         descriptor=ctor['descriptor'], parameters=[dict(kind=8, type_id=51)], **hashes)
        self.machine = dict(verified=True, complete_COFF_equal=True, all_imports_resolved=True,
                            available_imports=['boom_m2', 'boom_m3'], absent_imports=[], diagnostic_imports=[])
        first = dict(caller=1, PC=0, kind='selected', opcode=184, target=2, label='boom_m2',
                     member=static, defining_class=7)
        self.calls = [first, dict(first, PC=4), dict(caller=1, PC=9, kind='selected', opcode=183,
                                                    target=3, label='boom_m3', member=ctor, defining_class=9)]

    def plan(self):
        return M.retained_plan({'1': self.calls}, self.previous, self.directory,
                               dict(records=[self.ctor]), self.machine)

    @staticmethod
    def unit(uid, imports):
        return dict(UID=uid, complete_COFF_equal=True, imports=imports,
                    exports=[f'boom_m{uid}', f'boom_m{uid}_body'])

    def direct(self, units, plans=None):
        return M.direct_dependencies({'1': self.calls} if plans is None else plans,
                                     self.previous, self.directory, dict(records=[self.ctor]),
                                     dict(self.machine, units=units))

    def test_reused_direct_methods_are_checked_once_per_entry(self):
        unit = self.unit(1, ['boom_trace_enter', 'boom_m2', 'boom_m3'])
        self.assertEqual(self.direct([unit]), self.plan())

    def concat_fixture(self):
        label = 'boom_batch_call_7_12_186'
        site = dict(label=label, diagnostic=None, caller_class=7, caller_methods=[1], opcode=186, constant=12)
        call = dict(caller=1, PC=15, kind='invokedynamic', opcode=186, label=label, operand=dict(Constant=12))
        unit = self.unit(1, ['boom_m2', 'boom_m3', label])
        machine = dict(self.machine, units=[unit], absent_imports=[label], all_imports_resolved=False)
        return dict(plans={'1': [*self.calls, call]}, previous=self.previous, directory=self.directory,
                    constructor_model=dict(records=[self.ctor]), machine=machine, concat_sites={label: site})

    def test_local_concat_and_two_calls_to_the_same_static_method(self):
        args = self.concat_fixture()
        self.assertEqual(M.direct_dependencies(**args), self.plan())
        self.assertEqual(args['machine']['absent_imports'], ['boom_batch_call_7_12_186'])
        self.assertFalse(args['machine']['all_imports_resolved'])

    def test_repeated_concat_uses_one_import_and_no_external_java_method(self):
        args = self.concat_fixture()
        call = args['plans']['1'][-1]
        args['plans']['1'] = [call, dict(call, PC=20)]
        args['machine']['units'][0]['imports'] = [call['label']]
        args['machine']['available_imports'] = []
        self.assertIsNone(M.direct_dependencies(**args))

    def test_rejects_unrelated_unresolved_or_already_provided_concat(self):
        for key, value in (('absent_imports', ['other']), ('diagnostic_imports', ['other']),
                           ('all_imports_resolved', True)):
            with self.subTest(key=key):
                args = self.concat_fixture()
                args['machine'][key] = value
                self.assertRaises(ValueError, M.direct_dependencies, **args)
        args = self.concat_fixture()
        args['machine']['available_imports'].extend(args['concat_sites'])
        self.assertRaises(ValueError, M.direct_dependencies, **args)

    def test_rejects_wrong_concat_import_or_caller(self):
        args = self.concat_fixture()
        args['machine']['units'][0]['imports'].pop()
        self.assertRaises(ValueError, M.direct_dependencies, **args)
        for key, value in (('caller', 2), ('operand', dict(Constant=13)), ('kind', 'selected')):
            with self.subTest(key=key):
                args = self.concat_fixture()
                args['plans']['1'][-1][key] = value
                self.assertRaises(ValueError, M.direct_dependencies, **args)

    def test_unreferenced_concat_cannot_cover_an_absent_import(self):
        args = self.concat_fixture()
        args['plans']['1'].pop()
        args['machine']['units'][0]['imports'].pop()
        self.assertRaises(ValueError, M.direct_dependencies, **args)

    def test_imports_must_match_the_individual_caller(self):
        plans = {'1': self.calls[:2], '4': [dict(self.calls[2], caller=4)]}
        first, other = self.unit(1, ['boom_m2']), self.unit(4, ['boom_m3'])
        self.assertEqual(len(self.direct([first, other], plans)['calls']), 3)
        first['imports'], other['imports'] = other['imports'], first['imports']
        self.assertRaises(ValueError, self.direct, [first, other], plans)

    def test_internal_method_is_not_a_retained_import(self):
        plans = {'1': [dict(self.calls[0], kind='original-code')], '2': []}
        units = [self.unit(1, ['boom_m2']), self.unit(2, ['boom_trace_method2'])]
        self.machine['available_imports'] = ['boom_trace_method2']
        self.assertIsNone(self.direct(units, plans))
        self.machine['available_imports'].append('boom_m2')
        self.assertRaises(ValueError, self.direct, units, plans)

    def test_recursive_entry_does_not_require_an_external(self):
        plans = {'1': [dict(self.calls[0], kind='original-code', label='boom_m1', target=1)]}
        self.machine['available_imports'] = []
        self.assertIsNone(self.direct([self.unit(1, [])], plans))
        self.assertRaises(ValueError, self.direct, [self.unit(1, ['boom_m1'])], plans)

    def test_missing_extra_or_bypassed_java_entry(self):
        for imports in (['boom_m2'], ['boom_m2', 'boom_m3', 'boom_m4'], ['boom_m2_body', 'boom_m3']):
            with self.subTest(imports=imports):
                self.assertRaises(ValueError, self.direct, [self.unit(1, imports)])
        self.machine['available_imports'].append('boom_m4')
        self.assertRaises(ValueError, self.direct, [self.unit(1, ['boom_m2', 'boom_m3'])])

    def test_missing_duplicate_or_unverified_caller(self):
        unit = self.unit(1, ['boom_m2', 'boom_m3'])
        for units in ([], [unit, unit], [dict(unit, complete_COFF_equal=False)],
                      [dict(unit, exports=['boom_m1_body'])]):
            with self.subTest(units=units):
                self.assertRaises(ValueError, self.direct, units)

    def test_direct_only_and_resolved_imports(self):
        unit = self.unit(1, ['boom_m2', 'boom_m3'])
        for changes in [dict(opcode=185), dict(caller=4), dict(kind='original-code')]:
            with self.subTest(changes=changes):
                calls = [dict(self.calls[0], **changes), *self.calls[1:]]
                self.assertRaises(ValueError, self.direct, [unit], {'1': calls})
        self.machine['absent_imports'] = ['boom_class7']
        self.assertRaises(ValueError, self.direct, [unit])

    def test_two_calls_share_one_static_entry(self):
        plan = self.plan()
        self.assertEqual([r['PC'] for r in plan['calls']], [0, 4, 9])
        self.assertEqual(plan['static'], [dict(target=2, label='boom_m2', owner=7)])
        self.assertEqual(plan['sites'], [dict(index=0, row=self.ctor)])
        self.assertTrue({'boom_m2_body', 'boom_m3_body', 'boom_t51', 'boom_layout9'} <= set(plan['symbols']))

    def test_duplicate_position(self):
        self.calls[1]['PC'] = 0
        self.assertRaises(ValueError, self.plan)

    def test_missing_method_import(self):
        self.machine['available_imports'].pop()
        self.assertRaises(ValueError, self.plan)

    def test_unresolved_diagnostic(self):
        self.machine['diagnostic_imports'].append('boom_m3')
        self.assertRaises(ValueError, self.plan)

    def test_incorrect_static_owner(self):
        self.directory['rows'][0][1] = 8
        self.assertRaises(ValueError, self.plan)

    def test_static_method_pending(self):
        self.directory['rows'][0][3:] = [2, None, 'boom_m2']
        self.assertRaises(ValueError, self.plan)

    def test_static_method_is_instance(self):
        self.directory['rows'][0][2] = 1
        self.assertRaises(ValueError, self.plan)

    def test_missing_method_directory_record(self):
        self.directory['rows'].clear()
        self.assertRaises(ValueError, self.plan)

    def test_constructor_source_changed(self):
        self.ctor['source_sha256'] = 'c' * 64
        self.assertRaises(ValueError, self.plan)

    def test_constructor_not_emitted(self):
        self.ctor['target_emitted'] = False
        self.assertRaises(ValueError, self.plan)

    def test_wrong_overload(self):
        self.calls[0]['member']['descriptor'] = '(I)V'
        self.assertRaises(ValueError, self.plan)

    def check_link(self, change):
        plan = self.plan()
        symbols = {s: (i + 1) * 16 for i, s in enumerate(plan['symbols'])}
        calls = [dict(r, call_RVA=1024 + r['PC'] * 8, adapter_RVA=symbols[r['label']]) for r in self.calls]
        change(calls)
        M.verify_retained(None, symbols, plan, calls, self.previous, self.directory)

    def test_link_lost_second_call(self):
        self.assertRaises(ValueError, self.check_link, lambda calls: calls.pop(1))

    def test_link_aliased_calls(self):
        self.assertRaises(ValueError, self.check_link, lambda calls: calls[1].update(call_RVA=calls[0]['call_RVA']))

    def test_link_redirected_second_call(self):
        self.assertRaises(ValueError, self.check_link, lambda calls: calls[1].update(adapter_RVA=calls[2]['adapter_RVA']))
