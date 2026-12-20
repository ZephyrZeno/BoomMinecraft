"""Nested static, private and interface factories in a single original method batch."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest

from management_library import load


FACTORIES = load('original-captured-factories')
CLOSURE = load('original-callback-closure')
ENTRY = load('original-entry-target-factories')
BATCH = load('original-ready-batch')
STATIC = load('normal-lambda-static-cohort-source')
OBJECT = 'Ljava/lang/Object;'
SET = 'Ljava/util/Set;'
LABEL = 'boom_batch_call_12_7_186'


def consumer(captures=None, args=None):
    captures = [SET, 'Lp/Host;'] if captures is None else captures
    args = ['Lp/Key;', '[Lp/Value;'] if args is None else args
    target = dict(owner='p/Host', name='take', descriptor='(' + ''.join(captures + args) + ')V')
    return dict(rule=STATIC.C.RULE, captures=captures, implementation_arguments=captures + args,
                interface=dict(name='java/util/function/BiConsumer'), generated_name='p/Host$$Capture',
                factory_descriptor='(' + ''.join(captures) + ')Ljava/util/function/BiConsumer;',
                sam_name='accept', sam_arguments=[OBJECT, OBJECT], sam_descriptor='(' + OBJECT * 2 + ')V',
                instantiated_arguments=args, instantiated_descriptor='(' + ''.join(args) + ')V',
                sam_result='V', instantiated_result='V', implementation_result='V',
                implementation=dict(target, reference_kind=6, interface=False),
                implementation_member=dict(target, access=10, method=17, code_sha256='a' * 64),
                source_instruction=dict(method=23, pc=0, code_sha256='c' * 64))


def interface_plan():
    target = dict(name='add', owner='java/util/Set', descriptor='(' + OBJECT + ')Z')
    return dict(rule=FACTORIES.PUBLIC.F.BASE.RULE, captures=[SET], implementation_arguments=[SET, OBJECT],
                interface=dict(name='java/util/function/Consumer'), generated_name='p/Host$$Bound',
                factory_descriptor='(' + SET + ')Ljava/util/function/Consumer;',
                sam_name='accept', sam_arguments=[OBJECT], sam_descriptor='(' + OBJECT + ')V',
                instantiated_arguments=['Lp/Key;'], instantiated_descriptor='(Lp/Key;)V',
                sam_result='V', instantiated_result='V', implementation_result='Z',
                implementation=dict(target, reference_kind=9, interface=True),
                implementation_member=dict(target, access=0x401, method=15, code_sha256=None, class_sha256='b' * 64),
                invocation=dict(opcode=185, reference_kind=9, receiver_source='capture0',
                                direct_declared_Java_body_required=False, declaring_owner_initialization_requested=False),
                ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False, class_sha256='b' * 64))


def operations(blob):
    raw = STATIC.C.I.Source(blob)
    return list(STATIC.C.I.stream(raw.code(raw.methods[-1])['bytes']))


class StaticCallbacks(unittest.TestCase):
    def test_capture_layout_and_casts_precede_static_call(self):
        p = consumer()
        self.assertTrue(STATIC.captured_biconsumer(p))
        self.assertEqual([field['offset'] for field in STATIC.capture_layout(p)['fields']], [0, 8])
        ops = operations(STATIC.generated_class(p))
        self.assertEqual([op['opcode'] for op in ops], [42, 180, 42, 180, 25, 192, 25, 192, 184, 177])
        self.assertEqual([op['operand']['Local'] for op in ops if op['opcode'] == 25], [1, 2])

    def test_equal_types_still_load_distinct_fields_and_arguments(self):
        p = consumer([OBJECT, OBJECT], [OBJECT, OBJECT])
        ops = operations(STATIC.generated_class(p))
        self.assertEqual(len({op['operand']['Constant'] for op in ops if op['opcode'] == 180}), 2)
        self.assertEqual([op['operand']['Local'] for op in ops if op['opcode'] == 25], [1, 2])

    def test_frame_capacity(self):
        for n in (0, 1, 2, 14, 15):
            self.assertEqual(STATIC.captured_biconsumer(consumer([SET] * n)), 1 <= n <= 14)

    def test_reject_primitive_or_reordered_arguments(self):
        p = consumer()
        for bad in (consumer(['I']), consumer(args=[SET, 'I']), consumer(args=[SET]),
                    dict(p, implementation_arguments=p['implementation_arguments'][::-1]),
                    dict(p, instantiated_descriptor='()V'), dict(p, factory_descriptor='()V'),
                    dict(p, sam_result='Z'), dict(p, implementation_result=OBJECT)):
            self.assertFalse(STATIC.captured_biconsumer(bad))

    def test_concrete_static_handle_only(self):
        p = consumer()
        for change in (dict(access=2), dict(access=0x109), dict(access=0x409), dict(code_sha256=None)):
            self.assertFalse(STATIC.captured_biconsumer(dict(p, implementation_member=dict(
                p['implementation_member'], **change))))
        for change in (dict(reference_kind=5), dict(interface=True), dict(descriptor='()V')):
            self.assertFalse(STATIC.captured_biconsumer(dict(p, implementation=dict(p['implementation'], **change))))


class CapturedInterface(unittest.TestCase):
    def test_preserve_dispatch_and_discard_boolean(self):
        p = interface_plan()
        self.assertTrue(FACTORIES.interface(p))
        ops = operations(FACTORIES.PUBLIC.F.BASE.generated_class(p))
        self.assertEqual([op['opcode'] for op in ops], [42, 180, 25, 192, 185, 87, 177])

    def test_reject_different_invoke_contract(self):
        for key, change in (('implementation', dict(reference_kind=5)), ('implementation', dict(interface=False)),
                            ('invocation', dict(opcode=182)), ('invocation', dict(receiver_source='SAM0')),
                            ('invocation', dict(direct_declared_Java_body_required=True)),
                            ('invocation', dict(declaring_owner_initialization_requested=True)),
                            ('implementation_member', dict(access=9)), ('implementation_member', dict(access=2)),
                            ('implementation_member', dict(owner='p/Different')),
                            ('ordinary_target', dict(class_sha256='e' * 64)), ('ordinary_target', dict(CallerSensitive=True))):
            p = interface_plan()
            p[key].update(change)
            self.assertFalse(FACTORIES.interface(p), (key, change))
        self.assertFalse(FACTORIES.interface(dict(interface_plan(), captures=[])))
        self.assertFalse(FACTORIES.interface(dict(interface_plan(), private_access={})))

    def test_abstract_declaration_is_not_a_code_dependency(self):
        expansion = object.__new__(FACTORIES.Expansion)
        expansion.factories = {'iface': dict(contract=interface_plan()),
                               'static': dict(contract=consumer(), target=dict(name='take'))}
        self.assertEqual(expansion._targets(), {17: dict(name='take')})

    def test_unpruned_verified_dispatch_required(self):
        binding = dict(kind='ordinary-original-dispatch', label='table', direct_declaration_body=False,
                       declaring_owner_initialized=False, source_table_and_constraints_replayed=True,
                       receiver_checked_by_original_dispatch=True)
        p, selection = interface_plan(), dict(dispatch_rows_pruned=False)
        with patch.object(FACTORIES.PUBLIC, 'binding', return_value=binding) as resolve:
            self.assertEqual(FACTORIES.route(None, p, selection, {'table'}), binding)
            self.assertRaises(ValueError, FACTORIES.route, None, p, selection, set())
            self.assertRaises(ValueError, FACTORIES.route, None, p, dict(dispatch_rows_pruned=True), {'table'})
            for change in (dict(kind='source-final-normal-entry'), dict(direct_declaration_body=True),
                           dict(source_table_and_constraints_replayed=False), dict(receiver_checked_by_original_dispatch=False)):
                resolve.return_value = dict(binding, **change)
                self.assertRaises(ValueError, FACTORIES.route, None, p, selection, {'table'})


class Callers(unittest.TestCase):
    def setUp(self):
        self.binding = dict(label=LABEL, caller_class=12, caller_method=23, kind='invokedynamic',
                            opcode=186, constant=7, resolved_method=None, descriptor='()V',
                            implemented=False, protocol=ENTRY.PROTOCOL)
        self.bindings = {(23, 0): self.binding}
        self.origin = 'a' * 64
        self.selection = dict(selected_methods={'23': dict(class_id=12, source_sha256=self.origin)},
                              unprovided_diagnostic_symbols=['previous', LABEL, 'unrelated'],
                              selected_function_sha256={})
        self.delta = dict(new_method_ids=[23], new_diagnostic_symbols=[LABEL, 'unrelated'])
        row = dict(symbol=LABEL, binding=self.binding, class_id=12, source_sha256=self.origin, kind='invokedynamic')
        self.frontiers = {key: [deepcopy(row), dict(symbol='unrelated')]
                          for key in ('new_rows', 'rows', 'retained_native_declarations')}
        self.units = [dict(UID=23, imports=[LABEL])]

    def method(self, code=b'\xba\x00\x07\x00\x00\xb1'):
        return dict(UID=23, Class=12, bindings=[self.binding], Code_hex=code.hex(),
                    Code_SHA256=sha256(code).hexdigest())

    def resolve(self):
        with patch.object(ENTRY, 'call_bindings', return_value=self.bindings):
            return ENTRY.resolve(None, self.selection, self.delta, self.frontiers, [], [], {})

    def test_only_new_paired_diagnostics_retire(self):
        before = deepcopy((self.selection, self.frontiers))
        selected, frontiers, bindings = self.resolve()
        self.assertEqual(selected['unprovided_diagnostic_symbols'], ['previous', 'unrelated'])
        self.assertEqual(bindings, self.bindings)
        self.assertTrue(all(rows == [dict(symbol='unrelated')] for rows in frontiers.values()))
        self.assertEqual(before, (self.selection, self.frontiers))

    def test_reject_missing_duplicate_and_stale_diagnostics(self):
        for rows in self.frontiers.values():
            old = deepcopy(rows)
            rows.pop(0)
            self.assertRaises(ValueError, self.resolve)
            rows[:] = old + [old[0]]
            self.assertRaises(ValueError, self.resolve)
            rows[:] = old
        self.frontiers['rows'][0]['binding']['constant'] = 8
        self.assertRaises(ValueError, self.resolve)

    def test_reject_wrong_caller_and_preexisting_entry(self):
        self.selection['selected_methods']['23']['source_sha256'] = 'b' * 64
        self.assertRaises(ValueError, self.resolve)
        self.selection['selected_methods']['23']['source_sha256'] = self.origin
        self.selection['selected_function_sha256'][LABEL] = 'c' * 64
        self.assertRaises(ValueError, self.resolve)
        self.selection['selected_function_sha256'].clear()
        self.delta['new_diagnostic_symbols'].remove(LABEL)
        self.assertRaises(ValueError, self.resolve)

    def test_bind_each_occurrence_of_same_constant(self):
        method = self.method(b'\xba\x00\x07\x00\x00' * 2 + b'\xb1')
        method['bindings'] *= 2
        self.assertRaises(ValueError, BATCH._factory_imports, [method], self.units, self.bindings)
        self.bindings[23, 5] = self.binding
        self.assertEqual(BATCH._factory_imports([method], self.units, self.bindings), {LABEL})

    def test_no_factory_from_different_caller_or_offset(self):
        method = self.method()
        self.assertEqual(BATCH._factory_imports([method], self.units, self.bindings), {LABEL})
        for key in ((23, 1), (24, 0)):
            self.assertRaises(ValueError, BATCH._factory_imports, [method], self.units, {key: self.binding})
        self.assertRaises(ValueError, BATCH._factory_imports, [method], [dict(UID=23, imports=[])], self.bindings)

    def test_reject_malformed_and_unused_import(self):
        for method in (self.method(b'\xb1'), self.method(b'\xba\x00\x08\x00\x00\xb1'),
                       self.method(b'\xba\x00\x07\x00\x01\xb1'), dict(self.method(), Code_SHA256='f' * 64)):
            self.assertRaises(ValueError, BATCH._factory_imports, [method], self.units, self.bindings)


class PrivateFactoryReplay(unittest.TestCase):
    """A batch with only a private method handle must still prove its assembly."""

    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.asm = directory / 'factory.asm'
        self.class_file = directory / 'factory.class'
        self.class_file.write_bytes(b'class')
        self.body = 'call boom_m17\n'
        self.asm.write_text(self.body, encoding='utf8')
        self.method = dict(UID=23, Class=12, Class_SHA256='a'*64, Code_SHA256='b'*64)
        self.caller = dict(selected_original=True,
                           source_instruction=dict(method=23, pc=4, code_sha256='b'*64))
        self.plan = dict(host=dict(class_id=12, origin=dict(sha256='a'*64)),
                         constant=7, binding_label=LABEL, rule=FACTORIES.M.PRIVATE.F.RULE,
                         implementation=dict(reference_kind=5), implementation_member=dict(method=17),
                         factory_descriptor='(Lp/Host;)Ljava/util/function/Function;')
        self.record = dict(type_id=48, contract=self.plan, class_file=self.class_file,
                           methods=[dict(id=i) for i in (31, 32, 33)])
        names = [f'boom_m{i}{suffix}' for i in (31, 32, 33) for suffix in ('', '_body')]
        self.unit = dict(complete_COFF_equal=True, exports=[LABEL, *names],
                         imports=['boom_lambda_failure_root48', 'boom_m17'],
                         assembly=dict(digest='a'), canonical_assembly=dict(digest='a'))
        # Supply the compiler's output independently of the assembled candidate.
        root = 'PUBLIC boom_lambda_failure_root48\nboom_lambda_failure_root48 QWORD ?\n'
        self.enterContext(patch.object(ENTRY, '_load', return_value=FACTORIES))
        for module in (ENTRY.F.M.A, FACTORIES.M.A):
            self.enterContext(patch.object(module, 'checked', side_effect=self.checked))
        for module in (ENTRY.F, FACTORIES.PROFILE):
            self.enterContext(patch.object(module, 'selected_callers', return_value=[self.caller]))
            self.enterContext(patch.object(module, 'generated_class', return_value=b'class'))
        for module in (ENTRY.F.PROFILE, FACTORIES.PROFILE):
            self.enterContext(patch.object(module, 'record_semantics'))
        self.enterContext(patch.object(ENTRY.F.M, 'selected_member'))
        self.enterContext(patch.object(FACTORIES, '_target'))
        self.enterContext(patch.object(FACTORIES, '_runtime', return_value=FACTORIES.M.PRIVATE))
        self.render = self.enterContext(patch.object(FACTORIES.M.PRIVATE_ASM, 'body',
                                                     return_value=(root + self.body, {})))

    def checked(self, item):
        return self.asm if item == self.unit['assembly'] else item

    def replay(self):
        return ENTRY.call_bindings(None, dict(selected_function_sha256={'boom_m17': 'a'}),
                                   [self.method], [self.record], self.unit)

    def test_private_only_batch_replays_body(self):
        self.assertEqual(self.replay()[23, 4]['label'], LABEL)
        self.render.assert_called_once()

    def test_reject_direct_body_call_in_place_of_entry(self):
        self.asm.write_text('call boom_m17_body\n', encoding='utf8')
        self.assertRaises(ValueError, self.replay)

    def test_reject_duplicate_implementation(self):
        self.asm.write_text(2 * self.body, encoding='utf8')
        self.assertRaises(ValueError, self.replay)

    def test_require_implementation_and_failure_root(self):
        for missing in self.unit['imports']:
            with self.subTest(missing=missing), patch.dict(
                    self.unit, imports=[n for n in self.unit['imports'] if n != missing]):
                self.assertRaises(ValueError, self.replay)

    def test_reject_different_canonical_source(self):
        self.unit['canonical_assembly'] = dict(digest='b')
        self.assertRaises(ValueError, self.replay)

    def test_public_virtual_handle_keeps_its_entry_profile(self):
        self.plan['rule'] = ENTRY.F.F.SHARED.RULE
        self.assertEqual(self.replay()[23, 4]['label'], LABEL)
        self.render.assert_not_called()


class CallbackClosure(unittest.TestCase):
    def setUp(self):
        self.sha = 'a' * 64
        self.classes = [dict(id=0, origin=dict(sha256=self.sha), method_ids=[5, 6, 7, 8])]
        self.site = dict(label='site', table=3, caller_class=0, caller_methods=[5], class_sha256=self.sha,
                         opcode=182, resolved_method=6)
        self.table = dict(id=3, interface=False, resolved_method=6, rows=[
            dict(target=6, error=0), dict(target=6, error=0), dict(target=8, error=1), dict(target=9, error=0)])
        self.previous = dict(selected_methods={}, selected_dispatch_sites={}, dispatch_rows_pruned=False,
                             unprovided_diagnostic_symbols=['boom_m6', 'boom_m8', 'boom_m9'],
                             selected_dispatch_tables={'3': deepcopy(self.table)})

    def select(self, ids):
        methods = {uid: dict(name=f'm{uid}', descriptor='()V', class_id=0,
                             source_sha256=self.sha, code_sha256='b' * 64) for uid in ids}
        view = dict(model=dict(records=[]), assembly='boom_provider_constructor_selected_sites LABEL QWORD\n',
                    selection=dict(selected_classes=[], selected_methods={str(k): v for k, v in methods.items()}),
                    projection=dict(verified=True, original_constructor_rows=0, changed_indices=[],
                                    added_ready_indices=[], pending_method_UIDs=[]))
        return dict(methods=methods, selected_sites={'site': self.site}, selected_tables={3: self.table},
                    lazy_targets=[] if 7 in ids else ['boom_m7'], frontiers=[], constructors=view,
                    new_native_selections={})

    def walk(self, **options):
        return CLOSURE.walk(self, self.previous, [5], self.select,
                            diagnostic_symbols={'boom_m6', 'boom_m8', 'boom_m9'}, **options)

    def test_lazy_and_retained_targets_close_together(self):
        plan = self.walk()
        self.assertEqual([row['method_id'] for row in plan['requests']], [5, 6, 7])
        self.assertEqual(plan['retained_virtual_targets'], [[6], []])
        self.assertTrue(plan['fixed_point'])
        self.assertFalse(plan['actual_graph_installed'] or plan['linked'] or plan['executed'])

    def test_only_selected_diagnostics_backed_by_actual_symbols(self):
        plan = CLOSURE.walk(self, self.previous, [5], self.select, diagnostic_symbols={'boom_m8'})
        self.assertEqual([row['method_id'] for row in plan['requests']], [5, 7])
        self.previous['unprovided_diagnostic_symbols'] = []
        self.assertEqual(self.walk()['retained_virtual_targets'], [[], []])

    def test_retained_table_and_caller_must_match(self):
        self.table['rows'].pop()
        self.assertRaises(ValueError, self.walk)
        self.table = deepcopy(self.previous['selected_dispatch_tables']['3'])
        self.site['class_sha256'] = 'c' * 64
        self.assertRaises(ValueError, self.walk)

    def test_expansion_budget_and_receiver_coverage(self):
        self.assertRaises(ValueError, self.walk, max_methods=2)
        self.previous['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.walk)

    def test_unknown_factory_stays_unresolved(self):
        select = self.select
        self.select = lambda ids: dict(select(ids), frontiers=[dict(kind='invokedynamic', symbol='missing')])
        self.assertRaises(ValueError, self.walk)


if __name__ == '__main__':
    unittest.main()
