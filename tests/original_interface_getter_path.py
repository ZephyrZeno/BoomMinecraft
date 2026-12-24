"""Keep each original invokeinterface PC while resolving generated implementations."""
from copy import deepcopy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = spec_from_file_location('getter_path', Path(__file__).resolve().parents[1] /
                               'scripts' / 'original-interface-getter-path.py')
G = module_from_spec(spec)
spec.loader.exec_module(G)


class InterfaceGetterPath(unittest.TestCase):
    def setUp(self):
        self.body = bytes.fromhex('2a b900050100 57 2a b900050100 b0')
        self.label = 'boom_batch_call_12_5_185'
        member = dict(owner='Read', name='value', descriptor='()Ljava/lang/Object;', interface=True)
        self.host = dict(ClassID=12, UID=70, Code_SHA256=sha256(self.body).hexdigest(),
                         origin=dict(sha256='a' * 64))
        self.cls = dict(id=12, method_ids=[70], origin=deepcopy(self.host['origin']))
        self.decl = dict(id=8, name='Read', method_ids=[130])
        self.decl_raw = SimpleNamespace(access=0x601, methods=[dict(name='value', access=0x401,
                                        descriptor=member['descriptor'])], code=lambda m: None)
        self.raw = SimpleNamespace(methods=[{}], member=lambda cp: member if cp == 5 else None,
                                   code=lambda m: dict(bytes=self.body))
        self.sources = SimpleNamespace(classes={12: self.cls, 8: self.decl},
                                       raw=lambda cls: self.raw if cls['id'] == 12 else self.decl_raw)
        op = list(G.READ.FIELDS.IR.stream(self.body))[1]
        self.stop = dict(verified=True, original_Context=dict(UID=70, PC=1),
                         target=dict(UID=30, ClassID=9),
                         context_location=dict(original=self.host, operation=op, member=deepcopy(member)))
        self.calls = dict(caller=70, PCs=[1, 8], table=400, label=self.label)
        root = dict(UID=30, ClassID=9, name=member['name'], descriptor=member['descriptor'])
        self.request = dict(verified=True, observed_getter=30, dispatch_rows_pruned=False, calls=[],
                            direct_method_ids=[30], getter_sources=[dict(root=root, sites=[self.calls])])
        self.site = dict(label=self.label, caller_class=12, caller_methods=[70], opcode=185, diagnostic=None,
                         table=400, descriptor=member['descriptor'], constant=5, resolved_method=130,
                         class_sha256=self.cls['origin']['sha256'],
                         dispatch=dict(interface=True, symbolic_owner=8, resolved_owner=8, resolved_index=0))
        self.table = dict(id=400, resolved_method=130, interface=True, diagnostic=None,
                          rows=[dict(receiver=9, target=30, error=0), dict(receiver=10, target=None, error=14)])
        selected = dict(class_id=12, source_sha256=self.site['class_sha256'], code_sha256=self.host['Code_SHA256'])
        self.selection = dict(selected_methods={'70': selected}, selected_dispatch_sites={self.label: self.site},
                              selected_dispatch_tables={'400': self.table}, dispatch_rows_pruned=False)
        self.namespace = dict(all_slots=[], all_normal_additions=[], all_named_additions=[], type_capacity=16)

    def run_plan(self):
        return G.project(self.sources, self.selection, self.stop, self.request, dict(generated=[]), self.namespace)

    def indexed_calls(self, descriptor, count, *, second=None):
        second = count if second is None else second
        body = bytes([185, 0, 5, count, 0, 185, 0, 5, second, 0, 177])
        raw = SimpleNamespace(methods=[{}], code=lambda _: dict(bytes=body),
                              member=lambda _: dict(descriptor=descriptor, interface=True))
        selected = dict(self.selection['selected_methods']['70'], code_sha256=sha256(body).hexdigest())
        return G.selected_invocations(self.cls, raw, 70, selected, dict(self.site, descriptor=descriptor))

    def test_indexed_reads_count_the_receiver_and_index(self):
        self.assertEqual([r['pc'] for r in self.indexed_calls('(I)D', 2)], [0, 5])
        self.assertRaisesRegex(ValueError, 'argument count', self.indexed_calls, '(I)D', 2, second=1)

    def test_only_scalar_long_and_double_parameters_count_twice(self):
        signature = '(JD[J[[DLjava/lang/String;)V'
        self.assertEqual(len(self.indexed_calls(signature, 8)), 2)
        for count in (6, 7, 9, 10):
            with self.subTest(count=count):
                self.assertRaisesRegex(ValueError, 'argument count', self.indexed_calls, signature, count)

    def test_unrelated_callers_or_changed_descriptors_are_rejected(self):
        selected = self.selection['selected_methods']['70']
        for wrong in (dict(caller_methods=[]), dict(caller_class=13), dict(descriptor='(I)D'), dict(opcode=182)):
            with self.subTest(wrong=wrong):
                self.assertRaises(ValueError, G.selected_invocations, self.cls, self.raw, 70,
                                  selected, dict(self.site, **wrong))

    def test_invalid_interface_slot_counts(self):
        self.assertRaisesRegex(ValueError, 'parameters', self.indexed_calls, '(V)V', 2)
        self.assertRaisesRegex(ValueError, 'parameters', self.indexed_calls, '(' + 'J'*128 + ')V', 1)

    def test_nested_getter_uses_all_inner_invocations(self):
        self.host['already_selected_Code'] = True
        self.stop.update(failures=[dict(kind=0xb001, UID=70, PC=1, depth=2, class_id=45)],
                         class_failure_locations={45: self.stop['context_location']},
                         original_Context=dict(UID=100, PC=11), context_location=dict(operation=None))
        before = deepcopy(self.stop)
        plan = self.run_plan()
        self.assertEqual([(70, 1), (70, 8)], [(r['caller'], r['PC']) for r in plan['calls']])
        self.assertEqual(before, self.stop)

    def test_nested_getter_cannot_reuse_outer_pc(self):
        self.host['already_selected_Code'] = True
        self.stop.update(failures=[dict(kind=0xb001, UID=70, PC=8, depth=2, class_id=45)],
                         class_failure_locations={45: self.stop['context_location']})
        self.assertRaises(ValueError, self.run_plan)

    def as_virtual(self):
        self.body = bytes.fromhex('2a b60005 57 2a b60005 b0')
        digest = sha256(self.body).hexdigest()
        self.host['Code_SHA256'] = self.selection['selected_methods']['70']['code_sha256'] = digest
        self.sources.classes[9] = dict(id=9, name='Row', method_ids=[29, 30])
        member = dict(self.raw.member(5), owner='Row', interface=False)
        self.raw.member = lambda cp: member if cp == 5 else None
        self.stop['context_location'].update(member=deepcopy(member), operation=list(G.READ.FIELDS.IR.stream(self.body))[1])
        self.label = 'boom_batch_call_12_5_182'
        self.calls.update(label=self.label, PCs=[1, 6])
        self.site.update(label=self.label, opcode=182, resolved_method=30,
                         dispatch=dict(interface=False, symbolic_owner=9, resolved_owner=9,
                                       receiver_constraint=9, resolved_index=1))
        self.selection['selected_dispatch_sites'] = {self.label: self.site}
        self.table.update(interface=False, resolved_method=30)

    def test_virtual_reader_keeps_every_pc_and_dispatch_error(self):
        self.as_virtual()
        before = deepcopy(self.selection)
        plan = self.run_plan()
        self.assertEqual([(1, 4), (6, 9)], [(r['PC'], r['end_PC']) for r in plan['calls']])
        self.assertEqual(plan['host']['emitted_PCs'], [0, 1, 4, 5, 6, 9])
        self.assertEqual(plan['tables']['400']['rows'], self.table['rows'])
        self.assertEqual(plan['generated_by_table'], {})
        self.assertEqual(self.selection, before)
        self.assertFalse(plan['execution_inferred'])

    def test_virtual_initializer_uses_inner_caller(self):
        self.as_virtual()
        self.host['already_selected_Code'] = True
        self.stop.update(failures=[dict(kind=0xb001, UID=70, PC=1, depth=3, class_id=47)],
                         class_failure_locations={'47': self.stop['context_location']},
                         original_Context=dict(UID=120, PC=3), context_location=None)
        self.assertEqual(self.run_plan()['host']['UID'], 70)

    def test_virtual_wrong_declaration_slot(self):
        self.as_virtual()
        for slot in (0, -1, 2, True):
            with self.subTest(slot=slot), self.assertRaises(ValueError):
                self.site['dispatch']['resolved_index'] = slot
                self.run_plan()

    def test_virtual_receiver_constraint(self):
        self.as_virtual()
        self.site['dispatch']['receiver_constraint'] = 8
        self.assertRaises(ValueError, self.run_plan)

    def test_virtual_member_cannot_be_interface(self):
        self.as_virtual()
        self.raw.member(5)['interface'] = True
        self.stop['context_location']['member']['interface'] = True
        self.assertRaises(ValueError, self.run_plan)

    def test_virtual_rejects_incomplete_pc_list(self):
        self.as_virtual()
        self.calls['PCs'] = [1]
        self.assertRaises(ValueError, self.run_plan)

    def test_virtual_and_interface_do_not_share_a_constant(self):
        self.as_virtual()
        self.body = bytes.fromhex('2a b60005 57 2a b900050100 b0')
        digest = sha256(self.body).hexdigest()
        self.host['Code_SHA256'] = self.selection['selected_methods']['70']['code_sha256'] = digest
        self.assertRaises(ValueError, self.run_plan)

    def test_virtual_rejects_wrong_target(self):
        self.as_virtual()
        self.table['rows'][0]['target'] = 29
        self.assertRaises(ValueError, self.run_plan)

    def test_repeated_calls_and_error_row(self):
        plan = self.run_plan()
        self.assertEqual([(r['PC'], r['end_PC']) for r in plan['calls']], [(1, 6), (8, 13)])
        self.assertEqual(plan['tables']['400'], self.table)
        self.assertEqual(plan['tables']['400']['rows'][-1]['error'], 14)
        self.assertFalse(plan['execution_inferred'])

    def test_generated_receivers_do_not_mutate_selection(self):
        before = deepcopy(self.selection)
        extra = [dict(receiver=11, target=31, error=0)]
        with patch.object(G.DISPATCH, '_new_interfaces', return_value=({'400': extra}, ['origin'])):
            plan = self.run_plan()
        self.assertEqual(plan['inputs'], ['origin'])
        self.assertEqual(plan['tables']['400']['rows'], self.table['rows'] + extra)
        self.assertEqual(self.selection, before)

    def test_generated_alias_and_duplicate_receiver(self):
        for receiver, target in ((11, 30), (9, 31)):
            extra = [dict(receiver=receiver, target=target, error=0)]
            with self.subTest(receiver=receiver), patch.object(G.DISPATCH, '_new_interfaces',
                    return_value=({'400': extra}, [])), self.assertRaises(ValueError):
                self.run_plan()

    def test_incomplete_or_reordered_invocations(self):
        for pcs in ([1], [8, 1], [1, 8, 8]):
            self.calls['PCs'] = pcs
            with self.subTest(pcs=pcs), self.assertRaises(ValueError):
                self.run_plan()

    def test_wrong_receiver_target(self):
        self.table['rows'][0]['target'] = 31
        with self.assertRaises(ValueError):
            self.run_plan()

    def test_abstract_method_error(self):
        self.table['rows'][0]['error'] = 14
        with self.assertRaises(ValueError):
            self.run_plan()

    def test_different_caller(self):
        self.cls['origin']['sha256'] = 'b' * 64
        with self.assertRaises(ValueError):
            self.run_plan()

    def test_changed_bytecode(self):
        self.body = self.body[:7] + bytes([176])
        with self.assertRaises(ValueError):
            self.run_plan()

    def test_different_interface(self):
        self.decl['method_ids'][0] = 131
        with self.assertRaises(ValueError):
            self.run_plan()

    def test_observed_site_missing(self):
        self.stop['original_Context']['PC'] = 8
        with self.assertRaises(ValueError):
            self.run_plan()

    def test_pruned_table(self):
        self.selection['dispatch_rows_pruned'] = True
        with self.assertRaises(ValueError):
            self.run_plan()

    def test_bad_arity(self):
        self.stop['context_location']['operation']['operand']['Interface']['count'] = 2
        with self.assertRaises(ValueError):
            self.run_plan()

    def add_caller(self):
        other = bytes.fromhex('2b b900050100 b0')
        self.raw.methods.append(dict(body=other))
        self.raw.code = lambda method: dict(bytes=method.get('body', self.body))
        self.cls['method_ids'].append(71)
        self.selection['selected_methods']['71'] = dict(self.selection['selected_methods']['70'],
                                                       code_sha256=sha256(other).hexdigest())
        self.site['caller_methods'].append(71)
        self.request['getter_sources'][0]['sites'].append(dict(self.calls, caller=71, PCs=[1]))

    def test_shared_constant_across_callers(self):
        self.add_caller()
        plan = self.run_plan()
        self.assertEqual([(r['caller'], r['PC']) for r in plan['calls']], [(70, 1), (70, 8), (71, 1)])
        self.assertEqual([h['emitted_PCs'] for h in plan['hosts']], [[0, 1, 6, 7, 8, 13], [0, 1, 6]])
        self.assertEqual(plan['host'], plan['hosts'][0])

    def test_missing_caller_evidence(self):
        self.add_caller()
        self.request['getter_sources'][0]['sites'].pop()
        with self.assertRaises(ValueError):
            self.run_plan()

    def test_changed_additional_caller(self):
        self.add_caller()
        self.raw.methods[1]['body'] = self.body
        with self.assertRaises(ValueError):
            self.run_plan()

    def test_duplicate_caller(self):
        self.site['caller_methods'].append(70)
        with self.assertRaises(ValueError):
            self.run_plan()

    def test_skip_unselected_caller(self):
        self.site['caller_methods'].append(71)
        self.assertEqual(len(self.run_plan()['calls']), 2)

    def test_shared_receiver_evidence_does_not_duplicate_calls(self):
        self.table['rows'][1].update(error=0, target=31)
        peer = deepcopy(self.request['getter_sources'][0])
        peer['root'].update(UID=31, ClassID=10)
        self.request['getter_sources'].append(peer)
        self.request['direct_method_ids'].append(31)
        self.assertEqual(len(self.run_plan()['calls']), 2)
        peer['sites'][0]['PCs'].pop()
        with self.assertRaises(ValueError):
            self.run_plan()

    def test_additional_constant_uses_its_own_table(self):
        self.body = self.body[:-1] + bytes.fromhex('57 2a b900060100 b0')
        digest = sha256(self.body).hexdigest()
        self.selection['selected_methods']['70']['code_sha256'] = self.host['Code_SHA256'] = digest
        second = self.label.replace('_5_', '_6_')
        self.decl['method_ids'].append(131)
        self.decl_raw.methods.append(dict(self.decl_raw.methods[0], name='other'))
        member = self.raw.member(5)
        self.raw.member = lambda cp: member if cp == 5 else dict(member, name='other')
        site = dict(self.site, constant=6, label=second, table=401, resolved_method=131,
                    dispatch=dict(self.site['dispatch'], resolved_index=1))
        self.selection['selected_dispatch_sites'][second] = site
        self.selection['selected_dispatch_tables']['401'] = dict(self.table, id=401, resolved_method=131,
                                                                 rows=[dict(receiver=9, target=31, error=0)])
        root = dict(self.request['getter_sources'][0]['root'], UID=31, name='other')
        call = dict(self.calls, label=second, PCs=[15], table=401)
        self.request['getter_sources'].append(dict(root=root, sites=[call]))
        self.request['direct_method_ids'].append(31)
        plan = self.run_plan()
        self.assertEqual([(r['PC'], r['table']) for r in plan['calls']], [(1, 400), (8, 400), (15, 401)])
        self.assertEqual(set(plan['tables']), {'400', '401'})
        call['table'] = 400
        with self.assertRaises(ValueError):
            self.run_plan()

    def test_link_by_method(self):
        self.add_caller()
        plan = self.run_plan()
        assemblies = {70: 'first', 71: 'second'}
        def check(image, symbols, material, host, assembly, calls):
            self.assertEqual(assemblies[host['UID']], assembly)
            self.assertEqual({r['caller'] for r in calls}, {host['UID']})
            return calls
        with patch.object(G.READ.STEPS, 'verify', side_effect=check):
            self.assertEqual(G._linked_calls(SimpleNamespace(frames=[]), {}, plan, assemblies), plan['calls'])

    def test_missing_or_extra_assembly(self):
        self.add_caller()
        for mapping in ({70: 'first'}, {70: 'first', 71: 'second', 72: 'third'}):
            with self.subTest(mapping=mapping), self.assertRaises(ValueError):
                G._linked_calls(None, {}, self.run_plan(), mapping)

    def test_original_member_name(self):
        self.request['getter_sources'][0]['root']['name'] = 'another'
        with self.assertRaises(ValueError):
            self.run_plan()


if __name__ == '__main__':
    unittest.main()
