"""Nested static, private and interface factories in a single original method batch."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
import unittest

from management_library import load


FACTORIES = load('original-captured-factories')
CLOSURE = load('original-callback-closure')
ENTRY = load('original-entry-target-factories')
BATCH = load('original-ready-batch')
STATIC = load('normal-lambda-static-cohort-source')
METADATA = load('original-callback-metadata')
ASSEMBLY = load('normal-lambda-ref-z-static-assembly')
OBJECT = 'Ljava/lang/Object;'
SET = 'Ljava/util/Set;'
LABEL = 'boom_batch_call_12_7_186'


class SharedCallbackTests(unittest.TestCase):
    def setUp(self):
        self.plan = dict(host=dict(class_id=12, origin=dict(sha256='a' * 64)))
        self.rows = [dict(method=uid, name=f'call{uid}', descriptor='()V', code_sha256=f'{uid:064x}', pc=pc)
                     for uid, pc in ((23, 0), (23, 5), (24, 0))]
        self.methods = {r['method']: dict(class_id=12, name=r['name'], descriptor=r['descriptor'],
                                         source_sha256='a' * 64, code_sha256=r['code_sha256'])
                        for r in self.rows}
        replace = patch.object(FACTORIES.PROFILE, 'instructions', return_value=self.rows)
        replace.start()
        self.addCleanup(replace.stop)

    def caller(self, uid):
        return FACTORIES._factory_caller(self.plan, dict(caller_method=uid), self.methods)

    def test_choose_requested_caller_across_repeated_positions(self):
        self.assertEqual(self.caller(24), self.rows[2])
        self.assertEqual(self.caller(23), self.rows[0])
        with self.assertRaisesRegex(ValueError, 'matching caller'):
            self.caller(25)

    def test_all_original_methods_must_match(self):
        self.methods[24]['code_sha256'] = 'f' * 64
        with self.assertRaisesRegex(ValueError, 'caller Code'):
            self.caller(23)
        del self.methods[24]
        with self.assertRaisesRegex(ValueError, 'caller Code'):
            self.caller(23)

    def test_plan_missing_co_caller_without_admitting_factory(self):
        del self.methods[23]
        self.plan['binding_label'] = LABEL
        selection = dict(selected_methods={'24': self.methods[24]})
        units = {24: dict(UID=24, complete_COFF_equal=True, imports=[LABEL])}
        row = dict(symbol=LABEL, binding=dict(caller_method=24))

        def qualify(sources, frontier, methods, *, profile, caller_for_binding):
            self.assertIs(profile, FACTORIES.PROFILE)
            self.assertEqual(caller_for_binding(self.plan, frontier['binding'], methods), self.rows[2])

        with patch.object(FACTORIES.BASE, 'qualify', side_effect=qualify):
            result = FACTORIES.shared_caller_requests(None, selection, units, [row])
            self.assertEqual(result['sites'], {LABEL: [23]})
            self.assertEqual(result['requests'], [dict(class_id=12, method_id=23, class_sha256='a' * 64,
                                                       code_sha256=f'{23:064x}', name='call23', descriptor='()V')])
            self.assertFalse(result['linked'] or result['executed'])
            units[24]['imports'] = []
            self.assertRaises(ValueError, FACTORIES.shared_caller_requests, None, selection, units, [row])
        self.assertRaisesRegex(ValueError, 'caller Code', self.caller, 24)

    def test_missing_caller_cannot_hide_a_changed_or_absent_reported_caller(self):
        del self.methods[23]
        for change in (dict(code_sha256='0' * 64), dict(name='other')):
            with self.subTest(change=change), patch.dict(self.methods[24], change):
                self.assertRaises(ValueError, FACTORIES._caller_dependencies, self.plan,
                                  dict(caller_method=24), self.methods)
        self.assertRaises(ValueError, FACTORIES._caller_dependencies, self.plan, dict(caller_method=23), self.methods)
        self.rows[1]['descriptor'] = '(I)V'
        self.assertRaisesRegex(ValueError, 'Conflicting', FACTORIES._caller_dependencies, self.plan,
                               dict(caller_method=24), self.methods)

    def test_duplicate_pc_is_not_another_invocation(self):
        self.rows.append(self.rows[0].copy())
        with self.assertRaisesRegex(ValueError, 'repeated callback position'):
            self.caller(24)

    def test_revalidate_shared_caller_after_reselection(self):
        walk = object.__new__(FACTORIES.Expansion)
        walk.last, walk.rounds = dict(methods=self.methods, frontiers=[]), []
        walk.factories = {LABEL: dict(contract=self.plan, frontier=dict(binding=dict(caller_method=23)))}
        walk._targets = lambda: {}
        del self.methods[24]
        with self.assertRaisesRegex(ValueError, 'caller Code'):
            walk.proposal()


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


def predicate(captures=None, args=None):
    captures = [SET, 'I', OBJECT, 'I'] if captures is None else captures
    args = ['I'] * 3 if args is None else args
    sam = '(' + ''.join(args) + ')Z'
    impl = dict(owner='p/Host', name='check', descriptor='(' + ''.join(captures + args) + ')Z')
    return dict(rule=STATIC.E.RULE, host=dict(name='p/Host', class_id=10),
                interface=dict(name='p/Predicate', class_id=11), generated_name='p/Host$$Predicate',
                captures=captures, capture_layout=STATIC.E.capture_layout(captures),
                factory_descriptor='(' + ''.join(captures) + ')Lp/Predicate;',
                sam_name='check', sam_arguments=args, sam_descriptor=sam, sam_result='Z',
                instantiated_arguments=list(args), instantiated_descriptor=sam, instantiated_result='Z',
                implementation_arguments=captures + args, implementation_result='Z',
                implementation=dict(impl, reference_kind=6, interface=False),
                implementation_member=dict(impl, access=0x100a, method=17, class_id=10,
                                           code_sha256='c' * 64, class_sha256='d' * 64),
                primitive_type_adaptation='exact_descriptor_identity_only',
                ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False, class_sha256='d' * 64))


def void_consumer(captures, args):
    p = predicate(captures, args)
    sam = '(' + ''.join(args) + ')V'
    full = '(' + ''.join(captures + args) + ')V'
    p.update(sam_name='consume', sam_descriptor=sam, instantiated_descriptor=sam,
             sam_result='V', instantiated_result='V', implementation_result='V')
    p['implementation'].update(name='forward', descriptor=full)
    p['implementation_member'].update(name='forward', descriptor=full)
    return p


class PublicPredicates(unittest.TestCase):
    def test_cross_source_requires_public_target_and_preserves_instantiated_cast(self):
        profile = FACTORIES.M.STATIC.F
        p = predicate([], [OBJECT])
        arg, declared = 'Ljava/lang/String;', 'Ljava/lang/CharSequence;'
        interface = 'java/util/function/Predicate'
        access = dict(mode='same_original_module_or_classpath_unnamed',
                      fixed_original_source_loader_domain=True, custom_dynamic_loader_access_proved=False)
        p.update(sam_name='test', factory_descriptor='()L' + interface + ';',
                 instantiated_descriptor='(' + arg + ')Z', instantiated_arguments=[arg],
                 implementation_arguments=[declared], interface=dict(name=interface, class_id=11),
                 original_static_site_boundary='cross_source_public_static_only',
                 access_proof='public_static_readable_exported_original_module_and_loader_identity',
                 predicate_widening=dict(instantiated=arg, declared=declared),
                 module_access=access, functional_interface_module_access=access,
                 reference_loader_constraints=[dict(descriptor=declared, host_type_id=7, declaring_loader_type_id=7)])
        p['host']['origin'] = dict(source_id='caller')
        for key in ('implementation', 'implementation_member'):
            p[key].update(descriptor='(' + declared + ')Z', owner='p/Other')
        p['implementation_member'].update(access=9, source_id='library', class_id=12)
        self.assertTrue(profile.exact_callback(p))
        blob = FACTORIES.PROFILE.generated_class(p)
        self.assertTrue(FACTORIES.PROFILE.semantics(blob, p)['verified'])
        self.assertEqual([op['opcode'] for op in operations(blob)], [25, 192, 184, 172])
        for key, change in [('implementation_member', dict(access=10)), ('module_access', dict(mode='unknown')),
                            ('predicate_widening', dict(instantiated=declared))]:
            with patch.dict(p[key], change):
                self.assertFalse(profile.exact_callback(p))
        p['reference_loader_constraints'][0]['host_type_id'] = 8
        self.assertFalse(profile.exact_callback(p))


class CapturedVoidConsumers(unittest.TestCase):
    profile = FACTORIES.M.STATIC.F

    def test_static_void_target_preserves_capture_order_and_jvm_slot_widths(self):
        for fields, args, locals_ in [(['[Lp/Host;'], 'DDDDDD', [1, 3, 5, 7, 9, 11]),
                                      ([SET, OBJECT, OBJECT, OBJECT], 'IIIIII', [1, 2, 3, 4, 5, 6]),
                                      ([OBJECT], 'DIDI', [1, 3, 4, 6])]:
            with self.subTest(args=args):
                p = void_consumer(fields, list(args))
                self.assertTrue(self.profile.exact_void_consumer(p))
                self.assertTrue(METADATA._supported(p))
                blob = FACTORIES.PROFILE.generated_class(p)
                self.assertTrue(FACTORIES.PROFILE.semantics(blob, p)['verified'])
                raw, ops = STATIC.C.I.Source(blob), operations(blob)
                self.assertEqual([op['opcode'] for op in ops],
                                 [42, 180] * len(fields) + [24 if t == 'D' else 21 for t in args] + [184, 177])
                self.assertEqual([op['operand']['Local'] for op in ops if op['opcode'] in (21, 24)], locals_)
                self.assertEqual(raw.code(raw.methods[2])['max_locals'], 1 + len(args) + args.count('D'))
                self.assertEqual(raw.member(ops[-2]['operand']['Constant'])['descriptor'],
                                 p['implementation_member']['descriptor'])
                self.assertEqual(ASSEMBLY.marshal_bounds(p)['SAM_target_cells'], len(fields) + len(args))

    def test_bad_dynamic_load_index_or_return_is_rejected(self):
        p = void_consumer([OBJECT], ['D', 'I'])
        blob = FACTORIES.PROFILE.generated_class(p)
        raw, ops = STATIC.C.I.Source(blob), operations(blob)
        code = raw.code(raw.methods[2])['bytes']
        self.assertEqual(blob.count(code), 1)
        for pos, value in ((ops[2]['pc'], 22), (ops[3]['pc'] + 1, 2), (ops[-1]['pc'], 176)):
            bad = bytearray(blob)
            bad[blob.index(code) + pos] = value
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                FACTORIES.PROFILE.semantics(bytes(bad), p)

    def test_only_exact_captured_static_void_signatures_are_accepted(self):
        p = void_consumer([SET], ['D'])
        for bad in [void_consumer([], ['I']), void_consumer(['I'], ['D']), void_consumer([SET], []),
                    void_consumer([SET], ['J']), void_consumer([SET], ['F']), void_consumer([SET], [OBJECT]),
                    dict(p, instantiated_descriptor='(I)V'), dict(p, implementation_result='I'),
                    dict(p, sam_descriptor='(I)V'), dict(p, source_instructions=[]),
                    dict(p, primitive_type_adaptation='box'), dict(p, host_initializer={}),
                    dict(p, implementation=dict(p['implementation'], interface=True)),
                    dict(p, implementation_member=dict(p['implementation_member'], access=0x108)),
                    dict(p, ordinary_target=dict(p['ordinary_target'], CallerSensitive=True))]:
            with self.subTest(descriptor=bad['sam_descriptor']):
                self.assertFalse(self.profile.exact_void_consumer(bad))

    def test_wide_parameters_count_once_against_native_argument_capacity(self):
        for captures, args, ok in [(15, 1, True), (1, 15, True), (15, 2, False), (1, 16, False)]:
            p = void_consumer([OBJECT] * captures, ['D'] * args)
            self.assertEqual(self.profile.exact_void_consumer(p), ok)
            if ok:
                self.assertEqual(ASSEMBLY.marshal_bounds(p)['argv_end_exclusive'], 192)

    def test_scalar_bindings_and_repeated_capture_constraints_are_distinct(self):
        p = void_consumer([SET, SET], ['D', 'I'])
        row = dict(descriptor=SET, host_type_id=2, declaring_loader_type_id=2)
        p['reference_loader_constraints'] = [row, dict(row)]
        layout = p['capture_layout']
        record = dict(type_id=20, contract=p, object_constructor=dict(class_id=1),
                      layout=dict(layout, fields=[dict(f, id=i) for i, f in enumerate(layout['fields'])]))
        ids = {OBJECT: 1, SET: 2, 'I': 3, 'D': 4}
        normal = dict(original_classes=[dict(name='java/lang/Object', type_id=1), dict(name='java/util/Set', type_id=2)],
                      original_array_types=[], per_record={'20': dict(host_type_id=10, interface_type_id=11, type_ids=ids)})
        bindings = {'p/Host$$Predicate': 20, 'java/lang/Object': 1, 'p/Predicate': 11, 'p/Host': 10}
        self.assertEqual(METADATA.check_bindings(record, bindings, normal), bindings)
        for value in (True, -1, None, 1, 2, 3, 11):
            with self.subTest(value=value), patch.dict(ids, D=value), self.assertRaises(ValueError):
                METADATA.check_bindings(record, bindings, normal)
        for constraints in ([row], [row, dict(row, declaring_loader_type_id=3)]):
            with patch.dict(p, reference_loader_constraints=constraints), self.assertRaises(ValueError):
                METADATA.check_bindings(record, bindings, normal)


class ReferenceFactories(unittest.TestCase):
    @staticmethod
    def factory(captures, args, erased):
        plan = predicate(captures, args)
        target = '(' + ''.join(captures + args) + ')' + SET
        params = '(' + ''.join(args) + ')'
        plan.update(sam_descriptor=params + erased, sam_result=erased,
                    instantiated_descriptor=params + SET, instantiated_result=SET, implementation_result=SET)
        plan['implementation']['descriptor'] = plan['implementation_member']['descriptor'] = target
        ids = {OBJECT: 1, SET: 2}
        plan['reference_loader_constraints'] = [
            dict(descriptor=t, host_type_id=ids[t], declaring_loader_type_id=ids[t])
            for t in captures + args + [SET] if t in ids]
        return plan

    def test_mixed_arguments_and_erased_result_preserve_static_descriptor(self):
        for captures, args, erased, loads in [
                ([OBJECT], ['I', 'I'], OBJECT, [42, 180, 21, 21]),
                ([], ['I', SET, OBJECT, SET], SET, [21, 25, 25, 25]),
                ([], ['Z', 'I'], SET, [21, 21])]:
            p = self.factory(captures, args, erased)
            with self.subTest(args=args):
                self.assertTrue(METADATA._supported(p))
                blob = FACTORIES.PROFILE.generated_class(p)
                self.assertTrue(FACTORIES.PROFILE.semantics(blob, p)['verified'])
                ops = operations(blob)
                self.assertEqual([o['opcode'] for o in ops], loads + [184, 176])
                raw = STATIC.C.I.Source(blob)
                self.assertEqual(raw.methods[-1]['descriptor'], p['sam_descriptor'])
                self.assertEqual(raw.member(ops[-2]['operand']['Constant'])['descriptor'],
                                 p['implementation']['descriptor'])

    def test_reject_changed_parameter_order_boxing_and_result_cast(self):
        p = self.factory([OBJECT], ['I', SET], OBJECT)
        for change in (dict(sam_arguments=[SET, 'I']), dict(sam_descriptor='(Z' + SET + ')' + OBJECT),
                       dict(instantiated_arguments=[OBJECT, SET]), dict(implementation_result=OBJECT),
                       dict(sam_result='Lp/Other;', sam_descriptor='(I' + SET + ')Lp/Other;'),
                       dict(implementation_member=dict(p['implementation_member'], access=0x108)),
                       dict(ordinary_target=dict(p['ordinary_target'], CallerSensitive=True))):
            with self.subTest(change=change):
                self.assertFalse(METADATA._supported(dict(p, **change)))

    def test_match_each_reference_position_and_keep_primitive_ids_distinct(self):
        p = self.factory([], ['I', SET, OBJECT, SET], SET)
        bindings = {'p/Host$$Predicate': 20, 'java/lang/Object': 1, 'p/Predicate': 11, 'p/Host': 10}
        ids = {OBJECT: 1, SET: 2, 'I': 3}
        evidence = dict(original_classes=[dict(name='java/lang/Object', type_id=1),
                                          dict(name='java/util/Set', type_id=2)], original_array_types=[],
                        per_record={'20': dict(host_type_id=10, interface_type_id=11, type_ids=ids)})
        record = dict(type_id=20, contract=p, object_constructor=dict(class_id=1), layout=p['capture_layout'])
        self.assertEqual(METADATA.check_bindings(record, bindings, evidence), bindings)
        rows = p['reference_loader_constraints']
        for altered in (rows[:-1], rows[::-1], [dict(rows[0], declaring_loader_type_id=4), *rows[1:]],
                        [rows[0], dict(rows[1], host_type_id=True), *rows[2:]]):
            with self.subTest(rows=altered), patch.dict(p, reference_loader_constraints=altered):
                self.assertRaises(ValueError, METADATA.check_bindings, record, bindings, evidence)
        with patch.dict(ids, I=2):
            self.assertRaises(ValueError, METADATA.check_bindings, record, bindings, evidence)


class PrimitivePredicates(unittest.TestCase):
    profile = FACTORIES.M.STATIC.F

    def test_mixed_captures_keep_declaration_order_and_reference_prefix(self):
        p = predicate()
        self.assertTrue(self.profile.exact_predicate(p))
        self.assertTrue(METADATA._supported(p))
        layout = FACTORIES.PROFILE.capture_layout(p)
        self.assertEqual([f['offset'] for f in layout['fields']], [0, 16, 8, 20])
        self.assertEqual((layout['reference_prefix'], layout['payload_bytes']), (2, 24))
        blob = FACTORIES.PROFILE.generated_class(p)
        self.assertTrue(FACTORIES.PROFILE.semantics(blob, p)['verified'])
        raw, ops = STATIC.C.I.Source(blob), operations(blob)
        self.assertEqual([op['opcode'] for op in ops], [42, 180] * 4 + [21] * 3 + [184, 172])
        self.assertEqual([op['operand']['Local'] for op in ops if op['opcode'] == 21], [1, 2, 3])
        self.assertEqual([raw.member(op['operand']['Constant'])['name'] for op in ops if op['opcode'] == 180],
                         ['c0', 'c1', 'c2', 'c3'])
        self.assertEqual(raw.member(ops[-2]['operand']['Constant'])['descriptor'], p['implementation']['descriptor'])

    def test_exact_boolean_locals_and_field_width(self):
        p = predicate(['Z', OBJECT, 'I'], ['Z', 'I'])
        self.assertTrue(self.profile.exact_predicate(p))
        fields = p['capture_layout']['fields']
        self.assertEqual([(f['storage_bytes'], f['offset']) for f in fields], [(1, 12), (8, 0), (4, 8)])
        self.assertEqual(ASSEMBLY.BASE.field_store(fields[0]), ' and eax,1\n mov BYTE PTR [r14+12],al\n')
        self.assertEqual(ASSEMBLY.BASE.argument_load('Z', 8), ' mov eax,DWORD PTR [r12+8]\n and eax,1\n')
        self.assertTrue(FACTORIES.PROFILE.semantics(FACTORIES.PROFILE.generated_class(p), p)['verified'])

    def test_constructor_and_target_cells_are_bounded_separately(self):
        for captures, args, accepted in [(0, 1, True), (0, 15, True), (0, 16, False), (5, 0, False),
                                          (13, 3, True), (14, 3, False), (15, 1, True), (16, 1, False)]:
            p = predicate([OBJECT] * captures, ['I'] * args)
            with self.subTest(captures=captures, args=args):
                self.assertEqual(self.profile.exact_predicate(p), accepted)
                if accepted:
                    self.assertLessEqual(ASSEMBLY.marshal_bounds(p)['argv_end_exclusive'], 192)

    def test_reject_changed_descriptors_and_primitive_adaptation(self):
        p = predicate()
        for bad in (predicate(['J']), predicate(args=['F']), predicate(args=[OBJECT]),
                    dict(p, sam_descriptor='(IZI)Z'), dict(p, instantiated_descriptor='(III)I'),
                    dict(p, instantiated_arguments=['I', 'Z', 'I']), dict(p, sam_result='I'),
                    dict(p, implementation_result='I'), dict(p, instantiated_result=OBJECT),
                    dict(p, implementation_arguments=p['implementation_arguments'][::-1]),
                    dict(p, primitive_type_adaptation='box'), dict(p, factory_descriptor='()Lp/Predicate;'),
                    dict(p, capture_layout=STATIC.E.capture_layout(['I', SET, OBJECT, 'I']))):
            with self.subTest(descriptor=bad['factory_descriptor']):
                self.assertFalse(self.profile.exact_predicate(bad))
                self.assertFalse(METADATA._supported(bad))

    def test_original_static_body_and_ordinary_lookup_required(self):
        p = predicate()
        for group, key, value in [('implementation', 'reference_kind', 5), ('implementation', 'interface', True),
                                  ('implementation_member', 'owner', 'p/Other'), ('implementation_member', 'name', 'x'),
                                  ('implementation_member', 'access', 2), ('implementation_member', 'access', 0x108),
                                  ('implementation_member', 'access', 0x408), ('implementation_member', 'code_sha256', None),
                                  ('ordinary_target', 'CallerSensitive', True), ('ordinary_target', 'class_sha256', 'other'),
                                  ('ordinary_target', 'signature_polymorphic', True)]:
            with self.subTest(group=group, key=key, value=value):
                self.assertFalse(self.profile.exact_predicate(dict(p, **{group: dict(p[group], **{key: value})})))

    def test_scalar_type_ids_are_distinct_from_reference_bindings(self):
        p = predicate()
        layout = p['capture_layout']
        record = dict(type_id=20, contract=p, object_constructor=dict(class_id=1),
                      layout=dict(layout, fields=[dict(f, id=i) for i, f in enumerate(layout['fields'])]))
        ids = {OBJECT: 1, SET: 2, 'I': 3, 'Z': 4}
        original = [dict(name='java/lang/Object', type_id=1), dict(name='java/util/Set', type_id=2)]
        evidence = dict(original_classes=original, original_array_types=[],
                        per_record={'20': dict(host_type_id=10, interface_type_id=11, type_ids=ids)})
        bindings = {'p/Host$$Predicate': 20, 'java/lang/Object': 1, 'p/Predicate': 11, 'p/Host': 10}
        self.assertEqual(METADATA.check_bindings(record, bindings, evidence), bindings)
        for change in ({'I': None}, {'I': True}, {'I': 2}, {'I': 11}, {'Z': 3}, {'Z': -1}, {SET: 1}):
            with self.subTest(change=change), patch.dict(ids, change), self.assertRaises(ValueError):
                METADATA.check_bindings(record, bindings, evidence)

    def test_return_pc_requires_ireturn(self):
        p = predicate([], ['I', 'Z'])
        blob = FACTORIES.PROFILE.generated_class(p)
        raw = STATIC.C.I.Source(blob)
        code = raw.code(raw.methods[-1])['bytes']
        methods = [dict(id=i, name=m['name'], descriptor=m['descriptor'],
                        code_sha256=sha256(raw.code(m)['bytes']).hexdigest()) for i, m in enumerate(raw.methods, 40)]
        body = (ASSEMBLY.BASE.pc_source(40, 1) + ' jmp lambda_m40_done\n'
                + ASSEMBLY.BASE.pc_source(41, 4) + ' jmp lambda_m41_done\n jmp lambda_m42_done\n')
        with TemporaryDirectory(dir=Path(__file__).resolve().parents[1] / '.boom') as tmp:
            path = Path(tmp) / 'Predicate.class'
            record = dict(contract=p, methods=methods, layout=p['capture_layout'], class_file=dict(path=str(path)))
            path.write_bytes(blob)
            text, proof = ASSEMBLY._all_method_PCs(record, body)
            self.assertTrue(proof['whole_PC_inverse'])
            self.assertIn(ASSEMBLY.BASE.pc_source(42, len(code) - 1) + ' jmp lambda_m42_done', text)
            for opcode in (173, 176, 177):
                path.write_bytes(blob.replace(code, code[:-1] + bytes([opcode])))
                with self.subTest(opcode=opcode), self.assertRaises(ValueError):
                    ASSEMBLY._all_method_PCs(record, body)


def static_callback(interface, name, captures, result, *, argument=None):
    """Model a typed original REF_invokeStatic signature and its erased SAM."""
    erased, actual = ([OBJECT], [argument]) if argument else ([], [])
    owner = 'java/util/function/' + interface
    p = predicate(captures, erased)
    descriptor = '(' + ''.join(captures + actual) + ')' + result
    p.update(interface=dict(name=owner, class_id=11), sam_name=name,
             factory_descriptor='(' + ''.join(captures) + ')L' + owner + ';',
             sam_descriptor='(' + ''.join(erased) + ')' + result, sam_result=result,
             instantiated_descriptor='(' + ''.join(actual) + ')' + result,
             instantiated_arguments=actual, instantiated_result=result,
             implementation_arguments=captures + actual, implementation_result=result)
    p['implementation']['descriptor'] = p['implementation_member']['descriptor'] = descriptor
    return p


class StaticPredicateAndSupplierTests(unittest.TestCase):
    profile = FACTORIES.M.STATIC.F

    def test_argument_pc_belongs_only_to_sam_even_when_constructor_loads_same_slot(self):
        find = FACTORIES.M.STATIC.ASM._argument_offset
        load = ASSEMBLY.BASE.argument_load(OBJECT, 8)
        constructor = 'boom_m40_body PROC FRAME\n' + load + 'boom_m40_body ENDP\n'
        start, end = 'boom_m42_body PROC FRAME\n', 'boom_m42_body ENDP\n'
        text = constructor + start + load + end
        self.assertEqual(find(text, 42, load), len(constructor + start))
        for code in (constructor, constructor + start + end, start + load * 2 + end, text * 2):
            with self.subTest(code=code), self.assertRaises(ValueError):
                find(code, 42, load)

    def checked_class(self, p):
        self.assertTrue(self.profile.exact_callback(p))
        self.assertTrue(METADATA._supported(p))
        blob = FACTORIES.PROFILE.generated_class(p)
        self.assertTrue(FACTORIES.PROFILE.semantics(blob, p)['verified'])
        raw, ops = STATIC.C.I.Source(blob), operations(blob)
        self.assertEqual(raw.member(ops[-2]['operand']['Constant'])['descriptor'], p['implementation']['descriptor'])
        return raw, ops

    def test_reference_predicate_cast_before_direct_call(self):
        for captures in ([], [OBJECT]):
            p = static_callback('Predicate', 'test', captures, 'Z', argument=SET)
            raw, ops = self.checked_class(p)
            self.assertEqual([op['opcode'] for op in ops], [42, 180] * len(captures) + [25, 192, 184, 172])
            self.assertEqual(ops[-4]['operand']['Local'], 1)
            self.assertEqual(raw.class_name(ops[-3]['operand']['Constant']), 'java/util/Set')
        _, ops = self.checked_class(static_callback('Predicate', 'test', [], 'Z', argument=OBJECT))
        self.assertEqual([op['opcode'] for op in ops], [25, 184, 172])

    def test_int_capture_to_int_function_reads_capture_then_casts_argument(self):
        p = static_callback('ToIntFunction', 'applyAsInt', ['I'], 'I', argument=SET)
        raw, ops = self.checked_class(p)
        self.assertEqual([op['opcode'] for op in ops], [42, 180, 25, 192, 184, 172])
        self.assertEqual(raw.member(ops[1]['operand']['Constant'])['descriptor'], 'I')
        self.assertEqual(raw.class_name(ops[3]['operand']['Constant']), 'java/util/Set')
        self.assertEqual(ASSEMBLY.marshal_bounds(p)['SAM_target_cells'], 2)
        self.assertEqual(p['capture_layout']['reference_prefix'], 0)

    def test_int_capture_to_int_function_preserves_erased_object(self):
        p = static_callback('ToIntFunction', 'applyAsInt', ['I'], 'I', argument=OBJECT)
        _, ops = self.checked_class(p)
        self.assertEqual([op['opcode'] for op in ops], [42, 180, 25, 184, 172])

    def interface_int_callback(self):
        p = static_callback('ToIntFunction', 'applyAsInt', ['I'], 'I', argument=SET)
        origin = dict(loader='app', source_id='app.jar')
        p['host']['origin'] = dict(origin, sha256=p['implementation_member']['class_sha256'])
        p['implementation_member'].update(origin)
        p['implementation']['interface'] = True
        return p

    def test_interface_int_callback_retains_interface_methodref_and_static_call(self):
        p = self.interface_int_callback()
        raw, ops = self.checked_class(p)
        self.assertEqual([op['opcode'] for op in ops], [42, 180, 25, 192, 184, 172])
        index = ops[-2]['operand']['Constant']
        self.assertEqual(raw.cp[index][0], 11)
        self.assertTrue(raw.member(index)['interface'])
        self.assertEqual(raw.member(index)['owner'], p['host']['name'])
        self.assertEqual(ASSEMBLY.marshal_bounds(p)['SAM_target_cells'], 2)

    def test_interface_int_callback_rejects_unrelated_owner_or_source(self):
        p = self.interface_int_callback()
        for change in (dict(class_id=14), dict(source_id='other.jar'), dict(loader='other'),
                       dict(class_sha256='e' * 64), dict(access=0x1009), dict(access=0x1002)):
            with self.subTest(change=change):
                member = dict(p['implementation_member'], **change)
                self.assertFalse(self.profile.exact_callback(dict(p, implementation_member=member)))
        p['host']['name'] = 'p/Other'
        self.assertFalse(self.profile.exact_callback(p))

    def test_interface_int_callback_rejects_wrong_handle_and_other_sam(self):
        p = self.interface_int_callback()
        for kind in (5, 7, 9):
            handle = dict(p['implementation'], reference_kind=kind)
            self.assertFalse(self.profile.exact_callback(dict(p, implementation=handle)))
        other = static_callback('Predicate', 'test', ['I'], 'Z', argument=SET)
        other['host'] = p['host']
        other['implementation']['interface'] = True
        other['implementation_member'].update(loader='app', source_id='app.jar')
        self.assertFalse(self.profile.exact_callback(other))

    def test_int_capture_to_int_function_requires_one_int_and_exact_signatures(self):
        for captures in ([], ['Z'], ['J'], [SET], ['I', 'I']):
            with self.subTest(captures=captures):
                p = static_callback('ToIntFunction', 'applyAsInt', captures, 'I', argument=SET)
                self.assertFalse(self.profile.exact_callback(p))
        p = static_callback('ToIntFunction', 'applyAsInt', ['I'], 'I', argument=SET)
        for change in (dict(sam_name='apply'), dict(sam_result='Z'), dict(instantiated_result=OBJECT),
                       dict(implementation_arguments=[SET, 'I']), dict(capture_layout={}),
                       dict(primitive_type_adaptation='box'), dict(sam_descriptor='(I)I')):
            with self.subTest(change=change):
                self.assertFalse(self.profile.exact_callback(dict(p, **change)))

    def test_no_argument_suppliers_return_the_exact_type(self):
        for interface, name, capture, result, opcode in (
                ('IntSupplier', 'getAsInt', 'I', 'I', 172),
                ('BooleanSupplier', 'getAsBoolean', SET, 'Z', 172),
                ('Supplier', 'get', 'J', OBJECT, 176)):
            with self.subTest(interface=interface):
                p = static_callback(interface, name, [capture], result)
                raw, ops = self.checked_class(p)
                self.assertEqual([op['opcode'] for op in ops], [42, 180, 184, opcode])
                self.assertEqual(raw.code(raw.methods[2])['max_locals'], 1)
                self.assertEqual(raw.code(raw.methods[1])['max_locals'], 2 if capture == 'J' else 1)
                self.assertEqual(p['capture_layout']['reference_prefix'], int(capture == SET))

    def test_long_occupies_two_jvm_locals_and_one_native_cell(self):
        p = static_callback('Supplier', 'get', ['I', 'J', SET, 'Z'], OBJECT)
        raw, ops = self.checked_class(p)
        layout = p['capture_layout']
        self.assertEqual(layout['physical_field_order'], [2, 1, 0, 3])
        self.assertEqual([f['offset'] for f in layout['fields']], [16, 8, 0, 20])
        self.assertEqual(ASSEMBLY.BASE.field_load(layout['fields'][1]), ' mov rax,QWORD PTR [r14+8]\n')
        self.assertEqual(ASSEMBLY.marshal_bounds(p)['SAM_target_cells'], 4)
        self.assertEqual([raw.member(op['operand']['Constant'])['name'] for op in ops if op['opcode'] == 180],
                         ['c0', 'c1', 'c2', 'c3'])
        for m, first in zip(raw.methods[:2], (1, 0)):
            loads = [op for op in STATIC.C.I.stream(raw.code(m)['bytes']) if op['opcode'] in (21, 22, 25)]
            self.assertEqual([(op['opcode'], op['operand']['Local'] - first) for op in loads],
                             [(21, 0), (22, 1), (25, 3), (21, 4)])

    def test_reject_conversion_wrong_arity_or_modified_target(self):
        p = static_callback('Predicate', 'test', [OBJECT], 'Z', argument=SET)
        for bad in (dict(p, sam_name='wrong'), dict(p, sam_arguments=[SET]), dict(p, instantiated_arguments=[]),
                    dict(p, instantiated_arguments=['I']), dict(p, implementation_arguments=[SET, OBJECT]),
                    dict(p, instantiated_descriptor='(Ljava/lang/Object;)Z'), dict(p, primitive_type_adaptation='box'),
                    dict(p, implementation=dict(p['implementation'], interface=True)),
                    dict(p, implementation_member=dict(p['implementation_member'], access=0x108)),
                    dict(p, ordinary_target=dict(p['ordinary_target'], CallerSensitive=True)),
                    static_callback('Predicate', 'test', [SET] * 16, 'Z', argument=SET),
                    static_callback('BooleanSupplier', 'getAsBoolean', ['D'], 'Z'),
                    static_callback('IntSupplier', 'getAsInt', ['J'], 'J'),
                    static_callback('IntSupplier', 'getAsInt', ['I'], 'I', argument=SET),
                    static_callback('Supplier', 'get', ['J'], 'I')):
            with self.subTest(descriptor=bad['factory_descriptor']):
                self.assertFalse(self.profile.exact_callback(bad))
                self.assertFalse(METADATA._supported(bad))

    def test_long_scalar_type_cannot_alias_any_class_or_another_scalar(self):
        p = static_callback('Supplier', 'get', ['J', 'I'], OBJECT)
        layout = p['capture_layout']
        g = dict(type_id=20, contract=p, object_constructor=dict(class_id=1),
                 layout=dict(layout, fields=[dict(f, id=i) for i, f in enumerate(layout['fields'])]))
        ids = {OBJECT: 1, 'J': 2, 'I': 3}
        proof = dict(original_classes=[dict(name='java/lang/Object', type_id=1)], original_array_types=[],
                     per_record={'20': dict(host_type_id=10, interface_type_id=11, type_ids=ids)})
        bindings = {p['generated_name']: 20, 'java/lang/Object': 1, p['interface']['name']: 11, 'p/Host': 10}
        self.assertEqual(METADATA.check_bindings(g, bindings, proof), bindings)
        for value in (True, -1, 1, 3, 10, 11, 20, None):
            with self.subTest(value=value), patch.dict(ids, J=value), self.assertRaises(ValueError):
                METADATA.check_bindings(g, bindings, proof)

    def test_int_supplier_checks_actual_return_opcode_and_erased_method(self):
        p = static_callback('IntSupplier', 'getAsInt', [], 'I')
        raw, ops = self.checked_class(p)
        blob = FACTORIES.PROFILE.generated_class(p)
        code = raw.code(raw.methods[2])['bytes']
        methods = [dict(id=i, name=m['name'], descriptor=m['descriptor'],
                        code_sha256=sha256(raw.code(m)['bytes']).hexdigest()) for i, m in enumerate(raw.methods, 40)]
        body = (ASSEMBLY.BASE.pc_source(40, 1) + ' jmp lambda_m40_done\n'
                + ASSEMBLY.BASE.pc_source(41, 4) + ' jmp lambda_m41_done\n jmp lambda_m42_done\n')
        with TemporaryDirectory(dir=Path(__file__).resolve().parents[1] / '.boom') as tmp:
            path = Path(tmp) / 'IntSupplier.class'
            record = dict(contract=p, methods=methods, layout=p['capture_layout'], class_file=dict(path=str(path)))
            path.write_bytes(blob)
            text, proof = ASSEMBLY._all_method_PCs(record, body)
            self.assertTrue(proof['whole_PC_inverse'])
            self.assertIn(ASSEMBLY.BASE.pc_source(42, ops[-1]['pc']) + ' jmp lambda_m42_done', text)
            with patch.dict(p['interface'], name='p/Other'), self.assertRaises(ValueError):
                ASSEMBLY._all_method_PCs(record, body)
            path.write_bytes(blob.replace(code, code[:-1] + b'\xb0'))
            with self.assertRaises(ValueError):
                ASSEMBLY._all_method_PCs(record, body)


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


def captured_single(captures=None):
    refs = ['Lp/Host;', OBJECT, 'Lp/Codec;', 'Ljava/util/Map;', 'Ljava/util/List;']
    p = consumer(refs if captures is None else captures, ['Ljava/util/List;'])
    p['interface']['name'] = 'java/util/function/Consumer'
    p['factory_descriptor'] = p['factory_descriptor'].replace('BiConsumer', 'Consumer')
    p.update(sam_arguments=[OBJECT], sam_descriptor='(' + OBJECT + ')V')
    return p


def comparator_sources():
    def original(i, name, methods):
        raw = SimpleNamespace(methods=[dict(name=k, descriptor=d, access=a) for k, d, a in methods],
                              code=lambda m: None if m['access'] & 0x400 else dict(bytes=b'\x03\xac'))
        return dict(id=i, name=name, method_ids=list(range(i * 10, i * 10 + len(methods))), raw=raw,
                    origin=dict(loader='bootstrap', source_id='jdk:java.base', sha256=str(i) * 64))

    interface = original(3, 'java/util/Comparator', [(*STATIC._COMPARE, 0x401), (*STATIC._EQUALS, 0x401)])
    root = original(1, 'java/lang/Object', [(*STATIC._EQUALS, 1)])
    sources = SimpleNamespace(lookup=lambda loader, name: root, raw=lambda cl: cl['raw'])
    return sources, interface, root


def comparator(captures=None):
    sources, interface, _ = comparator_sources()
    proof = STATIC._comparator_declarations(sources, interface, {STATIC._COMPARE, STATIC._EQUALS}, *STATIC._COMPARE)
    captures = ['Ljava/util/Comparator;'] if captures is None else captures
    p = consumer(captures, ['Ljava/util/Map$Entry;'] * 2)
    p.update(interface=dict(name=interface['name'], class_id=3, source_sha256='3' * 64),
             factory_descriptor='(' + ''.join(captures) + ')Ljava/util/Comparator;',
             sam_name='compare', sam_descriptor='(' + OBJECT * 2 + ')I', sam_result='I',
             implementation_result='I', instantiated_result='I', comparator_declarations=proof)
    p['instantiated_descriptor'] = p['instantiated_descriptor'][:-1] + 'I'
    for key in ('implementation', 'implementation_member'):
        p[key]['descriptor'] = p[key]['descriptor'][:-1] + 'I'
    return p


def bound_comparator():
    p = comparator(['Lp/Host;'])
    origin = dict(loader='app', source_id='fixture.jar', sha256='a' * 64)
    lookup = dict(id=2, name='p/Host', access=0x20, origin=origin)
    ordinary = dict(CallerSensitive=False, signature_polymorphic=False, class_sha256=origin['sha256'])
    p['implementation'].update(reference_kind=7, descriptor=p['instantiated_descriptor'])
    p['implementation_member'].update(descriptor=p['instantiated_descriptor'], class_id=2, access=0x1002,
                                      class_sha256=origin['sha256'], loader='app', source_id='fixture.jar')
    bound = FACTORIES.BASE.F.F
    p.update(rule=bound.RULE, normalized_invocation_kind=5, host=dict(class_id=2, name='p/Host', origin=origin),
             object_overrides=[list(STATIC._EQUALS)], capture_layout=bound.EXACT.capture_layout(p['captures']),
             ordinary_target=ordinary, private_access=dict(lookup_host=lookup, declaring_Class=origin,
                 target_method=17, ordinary_target=ordinary, private_method_non_overridable=True,
                 hidden_nestmate=True, STRONG=True, raw_NestHost_invented=False),
             invocation=dict(reference_kind=7, normalized_reference_kind=5, opcode=182,
                 receiver_source='capture0', exact_original_normal_member_entry_required=True,
                 virtual_override_selection_required=False, direct_declared_Java_body_required=False,
                 declaring_owner_initialization_requested=False, declared_arguments=p['instantiated_arguments'][:],
                 effective_arguments=p['implementation_arguments'][:]))
    p['reference_loader_constraints'] = [dict(descriptor=d, host_type_id=i, declaring_loader_type_id=i)
                                         for d, i in zip(p['implementation_arguments'], (2, 4, 4), strict=True)]
    return p


def virtual_comparator():
    plan = comparator([])
    impl = dict(owner='p/Base', name='order', descriptor='(Lp/Base;)I')
    args = ['Lp/Base;', 'Lp/Base;']
    plan.update(rule=FACTORIES.PUBLIC.F.BASE.RULE,
                implementation=dict(impl, reference_kind=5, interface=False),
                implementation_member=dict(impl, method=15, class_id=2, access=1, class_sha256='b' * 64,
                                           code_sha256='c' * 64),
                invocation=dict(opcode=182, reference_kind=5, receiver_source='SAM0',
                                direct_declared_Java_body_required=False, declaring_owner_initialization_requested=False,
                                declared_arguments=args[1:], effective_arguments=args),
                implementation_arguments=args, instantiated_arguments=['Lp/Child;'] * 2,
                instantiated_descriptor='(Lp/Child;Lp/Child;)I',
                ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False, class_sha256='b' * 64))
    return plan


class SharedIntFunction(unittest.TestCase):
    profile = FACTORIES.M.STATIC.F

    @staticmethod
    def factory():
        plan = predicate([], ['I'])
        rows = [dict(method=42, name='<clinit>', descriptor='()V', pc=pc, code_sha256='b' * 64)
                for pc in (3, 19)]
        plan.update(interface=dict(name='java/util/function/IntFunction', class_id=11),
                    factory_descriptor='()Ljava/util/function/IntFunction;',
                    sam_name='apply', sam_descriptor='(I)' + OBJECT, sam_result=OBJECT,
                    instantiated_descriptor='(I)Ljava/util/List;', instantiated_result='Ljava/util/List;',
                    implementation_result='Lp/ListImpl;', constant=7, source_instruction=deepcopy(rows[0]),
                    source_instructions=rows)
        for key in ('implementation', 'implementation_member'):
            plan[key]['descriptor'] = '(I)Lp/ListImpl;'
        return plan

    def test_two_initializer_positions_generate_one_int_call_and_reference_cast(self):
        plan = self.factory()
        self.assertTrue(self.profile.shared_int_function(plan))
        self.assertFalse(self.profile.shared_int_callback(plan))
        self.assertTrue(METADATA._supported(plan))
        self.assertEqual(FACTORIES.PROFILE.instruction_origin(plan)['host_instructions'], plan['source_instructions'])
        blob = FACTORIES.PROFILE.generated_class(plan)
        self.assertEqual([op['opcode'] for op in operations(blob)], [21, 184, 192, 176])
        self.assertTrue(FACTORIES.PROFILE.semantics(blob, plan)['verified'])

    def test_assignability_uses_host_loader_and_actual_direction(self):
        plan = self.factory()
        host = dict(origin=dict(loader='app'))
        sources = SimpleNamespace(assignable=lambda loader, actual, exposed:
                                  (loader, actual, exposed) == ('app', 'Lp/ListImpl;', 'Ljava/util/List;'))
        with patch.object(self.profile, '_shared_int_site', return_value=plan):
            parse = self.profile._shared_function_site
            self.assertEqual(parse(sources, host, 7, plan['source_instructions']), plan)
            host['origin']['loader'] = 'other'
            self.assertRaises(ValueError, parse, sources, host, 7, plan['source_instructions'])
            host['origin']['loader'] = 'app'
            self.assertRaises(ValueError, parse, sources, host, 7, plan['source_instructions'][1:])

    def test_capture_boxing_wrong_return_or_duplicate_pc_rejected(self):
        for change in ('duplicate', 'capture', 'boxing', 'method', 'interface', 'target', 'descriptor', 'label'):
            plan = self.factory()
            if change == 'duplicate':
                plan['source_instructions'][1] = plan['source_instruction']
            elif change == 'capture':
                plan['captures'] = [OBJECT]
            elif change == 'boxing':
                plan['instantiated_arguments'] = ['Ljava/lang/Integer;']
            elif change == 'method':
                plan['implementation_member']['access'] = 1
            elif change == 'interface':
                plan['interface']['name'] = 'p/IntFunction'
            elif change == 'target':
                plan['implementation_result'] = 'I'
            elif change == 'descriptor':
                plan['implementation']['descriptor'] = '(I)Ljava/util/List;'
            else:
                plan['sam_name'] = 'other'
            with self.subTest(change=change):
                self.assertFalse(self.profile.domain(plan))
                self.assertRaises(ValueError, self.profile.instructions, plan)


class InheritedCallbacks(unittest.TestCase):
    profile = FACTORIES.M.STATIC.F

    def test_comparison_preserves_virtual_receiver_and_two_erased_casts(self):
        plan = virtual_comparator()
        self.assertTrue(FACTORIES.public_comparator(plan))
        self.assertTrue(METADATA._supported(plan))
        blob = FACTORIES.PROFILE.generated_class(plan)
        raw, ops = STATIC.C.I.Source(blob), operations(blob)
        self.assertEqual([op['opcode'] for op in ops], [25, 192, 25, 192, 182, 172])
        self.assertEqual([raw.class_name(op['operand']['Constant']) for op in ops if op['opcode'] == 192],
                         ['p/Child', 'p/Child'])
        call = raw.member(ops[-2]['operand']['Constant'])
        self.assertEqual((call['owner'], call['name'], call['descriptor']), ('p/Base', 'order', '(Lp/Base;)I'))

    def test_virtual_comparison_requires_original_object_equals_and_public_target(self):
        for key, name, value in [('invocation', 'receiver_source', 'capture0'),
                                 ('invocation', 'direct_declared_Java_body_required', True),
                                 ('implementation', 'reference_kind', 9), ('implementation_member', 'access', 2),
                                 ('ordinary_target', 'CallerSensitive', True)]:
            plan = virtual_comparator()
            plan[key][name] = value
            self.assertFalse(FACTORIES.public_comparator(plan))
        plan = virtual_comparator()
        plan['comparator_declarations']['inherited']['owner'] = 'p/Impostor'
        self.assertFalse(FACTORIES.public_comparator(plan))
        self.assertFalse(METADATA._supported(plan))

    def shared(self):
        p = predicate([], ['I', OBJECT])
        descriptor = '(I' + OBJECT + ')I'
        rows = [dict(method=uid, name='<init>', descriptor='(I)V', pc=5, code_sha256=str(uid) * 64)
                for uid in (1, 2, 3)]
        p.update(sam_descriptor=descriptor, instantiated_descriptor=descriptor, sam_result='I',
                 instantiated_result='I', implementation_result='I', constant=7,
                 source_instruction=deepcopy(rows[0]), source_instructions=rows)
        for key in ('implementation', 'implementation_member'):
            p[key]['descriptor'] = descriptor
        return p

    def test_shared_callback_retains_every_source_and_uses_two_typed_locals(self):
        plan = self.shared()
        self.assertTrue(self.profile.shared_int_callback(plan))
        self.assertTrue(METADATA._supported(plan))
        origin = FACTORIES.PROFILE.instruction_origin(plan)
        self.assertEqual(origin['host_instructions'], plan['source_instructions'])
        blob = FACTORIES.PROFILE.generated_class(plan)
        self.assertEqual([op['opcode'] for op in operations(blob)], [21, 25, 184, 172])
        self.assertTrue(FACTORIES.PROFILE.semantics(blob, plan)['verified'])

    def test_duplicate_or_incomplete_shared_position_rejected(self):
        for change in ('duplicate', 'primary', 'single', 'descriptor', 'missing'):
            plan = self.shared()
            rows = plan['source_instructions']
            if change == 'duplicate':
                rows[-1] = rows[0]
            elif change == 'primary':
                plan['source_instruction']['pc'] += 1
            elif change == 'single':
                del rows[1:]
            elif change == 'descriptor':
                plan['implementation']['descriptor'] = '(JLjava/lang/Object;)I'
            else:
                del rows[1]['code_sha256']
            self.assertFalse(self.profile.domain(plan))
            self.assertRaises(ValueError, self.profile.instructions, plan)

    def long_function(self):
        profile = self.profile
        owners = {}
        parents = {profile._LONG_FUNCTION: [profile._FUNCTION, profile._JAVA_LONG],
                   profile._FUNCTION: [profile._JAVA_FUNCTION], profile._JAVA_FUNCTION: [], profile._JAVA_LONG: []}
        for i, (name, bases) in enumerate(parents.items(), 1):
            methods = [dict(name=n, descriptor=d, access=a)
                       for o, n, d, a in profile._LONG_MEMBERS.values() if o == name]
            raw = SimpleNamespace(name=name, methods=methods, interfaces=bases, access=0x601,
                                  code=lambda m: None if m['access'] & 0x400 else dict(bytes=b'\x01\xb0'))
            java = name.startswith('java/')
            origin = dict(loader='bootstrap' if java else 'app', source_id='jdk:java.base' if java else 'fixture.jar',
                          sha256=str(i) * 64)
            owners[name] = dict(id=i, name=name, method_ids=list(range(i * 10, i * 10 + len(methods))),
                                origin=origin, raw=raw)
        sources = SimpleNamespace(raw=lambda cl: cl['raw'], lookup=lambda loader, name: owners.get(name))
        abstract = {(n, d) for _, n, d, a in profile._LONG_MEMBERS.values() if a == 0x401}
        interface = owners[profile._LONG_FUNCTION]
        args = (sources, interface, abstract, 'get', profile._WIDE)
        p = predicate([], ['J'])
        p.update(sam_name='get', sam_descriptor=profile._WIDE, instantiated_descriptor='(J)Lp/Value;',
                 sam_result=OBJECT, instantiated_result='Lp/Value;', implementation_result='Lp/Value;',
                 interface=dict(class_id=1, source_sha256='1' * 64, name=profile._LONG_FUNCTION),
                 factory_descriptor='()L' + profile._LONG_FUNCTION + ';',
                 long_function_declarations=profile._long_declarations(*args))
        for key in ('implementation', 'implementation_member'):
            p[key]['descriptor'] = p['instantiated_descriptor']
        return p, args

    def test_default_methods_do_not_consume_a_second_sam(self):
        plan, _ = self.long_function()
        self.assertTrue(self.profile.long_function(plan))
        self.assertTrue(METADATA._supported(plan))
        blob = FACTORIES.PROFILE.generated_class(plan)
        raw = STATIC.C.I.Source(blob)
        self.assertEqual(len(raw.methods), 3)
        self.assertEqual(raw.code(raw.methods[2])['max_locals'], 3)
        self.assertEqual([op['opcode'] for op in operations(blob)], [22, 184, 176])
        self.assertTrue(FACTORIES.PROFILE.semantics(blob, plan)['verified'])

    def test_default_method_must_really_override_the_parent_declaration(self):
        for change in ('edge', 'reabstract', 'module', 'mask'):
            _, args = self.long_function()
            sources, interface = args[:2]
            if change == 'edge':
                sources.raw(interface).interfaces.pop()
            elif change == 'reabstract':
                sources.raw(interface).methods[-1]['access'] = 0x401
            elif change == 'module':
                sources.lookup('bootstrap', self.profile._JAVA_LONG)['origin']['loader'] = 'app'
            else:
                sources.raw(interface).methods.append(dict(name='apply', descriptor=self.profile._GENERIC, access=0x401))
            self.assertRaises(ValueError, self.profile._long_declarations, *args)

    def test_default_proof_and_exact_long_signature_required(self):
        for change in ('code', 'erased', 'argument'):
            plan, _ = self.long_function()
            members = plan['long_function_declarations']
            if change == 'code':
                members['default_get']['code_sha256'] = None
            elif change == 'erased':
                members['erased']['access'] = 1
            else:
                plan['instantiated_arguments'] = ['I']
            self.assertFalse(self.profile.domain(plan))


class ComparatorBridges(unittest.TestCase):
    def test_static_initialization_has_a_class_entry_and_a_method_body(self):
        api = FACTORIES.PROFILE
        p = comparator([])
        p.update(host=dict(class_id=0))
        p['source_instruction'].update(name='<clinit>', descriptor='()V')
        member = dict(name='<clinit>', descriptor='()V', access=8, method=23, class_id=0,
                      owner='p/Host', class_sha256='a' * 64, code_sha256='c' * 64)
        state = dict(class_id=0, name='p/Host', diagnostic=None, source_sha256='a' * 64,
                     initializer=dict(method=23, code_sha256='c' * 64, assembly_emitted=True))
        selected = dict(selected_classes=[state], selected_methods={'23': FACTORIES.BASE._method(member)},
                        selected_function_sha256={'boom_batch_initialize_0': '1' * 64, 'boom_m23_body': '2' * 64})
        callers = api.clone(api.selected_callers, verify_contract=lambda *_: True,
                            C=SimpleNamespace(source_member=lambda *_: member))
        sources = SimpleNamespace(classes=[{}])
        row, = callers(sources, p, selected)
        self.assertEqual(row['selected_original']['entry'], 'boom_batch_initialize_0')
        self.assertEqual(row['selected_original']['body'], 'boom_m23_body')
        self.assertRaises(ValueError, api.selected_member, member, selected)
        for name in selected['selected_function_sha256']:
            bad = deepcopy(selected)
            del bad['selected_function_sha256'][name]
            bad['selected_function_sha256']['boom_m23'] = '3' * 64
            self.assertRaises(ValueError, callers, sources, p, bad)
        state['initializer']['method'] = 24
        self.assertRaises(ValueError, callers, sources, p, selected)

    def test_stateless_comparison_casts_two_arguments_without_reading_a_field(self):
        p = comparator([])
        self.assertTrue(STATIC.static_comparator(p))
        self.assertFalse(STATIC.captured_comparator(p))
        self.assertTrue(METADATA._supported(p))
        blob = FACTORIES.PROFILE.generated_class(p)
        self.assertTrue(FACTORIES.PROFILE.semantics(blob, p)['verified'])
        self.assertEqual(FACTORIES.PROFILE.capture_layout(p)['fields'], [])
        self.assertEqual([op['opcode'] for op in operations(blob)], [25, 192, 25, 192, 184, 172])

    def test_private_compare_uses_captured_receiver_and_two_casts(self):
        p = bound_comparator()
        self.assertTrue(FACTORIES.bound_comparator(p) and METADATA._supported(p))
        self.assertFalse(STATIC.static_comparator(p))
        blob = FACTORIES.PROFILE.generated_class(p)
        ops = operations(blob)
        self.assertEqual([op['opcode'] for op in ops], [42, 180, 25, 192, 25, 192, 182, 172])
        self.assertEqual([op['operand']['Local'] for op in ops if op['opcode'] == 25], [1, 2])
        proof = FACTORIES.PROFILE.semantics(blob, p)
        self.assertEqual((proof['implementation_kind'], proof['invocation_opcode']), (7, 182))
        self.assertEqual(FACTORIES.PROFILE.capture_layout(p), p['capture_layout'])
        self.assertRaises(ValueError, FACTORIES.PROFILE.semantics, blob[:-1], p)

    def test_compare_receivers_cannot_change_the_invocation_or_lookup(self):
        for key, change in (('implementation', dict(reference_kind=5)),
                            ('implementation_member', dict(access=1)),
                            ('private_access', dict(target_method=123)),
                            ('private_access', dict(hidden_nestmate=False)),
                            ('invocation', dict(virtual_override_selection_required=True)),
                            ('invocation', dict(receiver_source='SAM0')),
                            ('invocation', dict(declaring_owner_initialization_requested=True)),
                            ('ordinary_target', dict(signature_polymorphic=True))):
            with self.subTest(key=key, change=change):
                p = bound_comparator()
                p[key].update(change)
                self.assertFalse(FACTORIES.bound_comparator(p))
                self.assertFalse(METADATA._supported(p))

    def test_compare_preserves_original_object_equals_and_int_signature(self):
        for p in (bound_comparator(), comparator([])):
            for key, value in (('sam_result', 'Z'), ('instantiated_arguments', [OBJECT]),
                               ('factory_descriptor', '()V'), ('instantiated_result', 'V'),
                               ('sam_descriptor', '(II)I'), ('comparator_declarations', {})):
                with self.subTest(key=key):
                    self.assertFalse(METADATA._supported(dict(p, **{key: value})))
            p['comparator_declarations']['inherited']['owner'] = 'foreign/Object'
            self.assertFalse(METADATA._supported(p))
        self.assertFalse(FACTORIES.bound_comparator(dict(bound_comparator(), object_overrides=[])))

    def test_mixed_comparators_keep_independent_profiles(self):
        plans = [bound_comparator(), comparator([]), comparator()]
        self.assertEqual(FACTORIES.PROFILE.rule_counts([dict(contract=p) for p in plans]),
                         {'bound_comparator_REF7': 1, 'typed_static': 2})
        for p in plans:
            self.assertTrue(FACTORIES.PROFILE._members.__globals__['PROFILE'].domain(p))
            self.assertEqual(FACTORIES.PROFILE.instructions(p), [p['source_instruction']])


class WidenedConsumer(unittest.TestCase):
    def setUp(self):
        self.narrow, self.wide = 'Lp/Flag;', 'Lp/Property;'
        self.plan = captured_single(['Lp/Builder;'])
        self.plan.update(host=dict(origin=dict(loader='app')), instantiated_arguments=[self.narrow],
                         instantiated_descriptor='(' + self.narrow + ')V',
                         implementation_arguments=['Lp/Builder;', self.wide])
        for name in ('implementation', 'implementation_member'):
            self.plan[name]['descriptor'] = '(Lp/Builder;Lp/Property;)V'
        types = {self.narrow: dict(id=31, ancestors=[12]), self.wide: dict(id=12, ancestors=[])}
        self.sources = SimpleNamespace(ty=lambda loader, t: types[t],
                                       assignable=lambda loader, a, b: (loader, a, b) == ('app', self.narrow, self.wide))

    def test_cast_uses_instantiated_type_before_wider_call(self):
        self.assertFalse(STATIC.captured_consumer(self.plan))
        p = STATIC._consumer_site(self.sources, self.plan)
        self.assertTrue(STATIC.domain(p))
        self.assertTrue(METADATA._supported(p))
        blob = STATIC.generated_class(p)
        raw, ops = STATIC.C.I.Source(blob), operations(blob)
        self.assertEqual([op['opcode'] for op in ops], [42, 180, 25, 192, 184, 177])
        self.assertEqual(raw.class_name(ops[-3]['operand']['Constant']), 'p/Flag')
        self.assertEqual(raw.member(ops[-2]['operand']['Constant'])['descriptor'], '(Lp/Builder;Lp/Property;)V')

    def test_missing_ancestor_prevents_admission(self):
        self.sources.ty('app', self.narrow)['ancestors'] = []
        self.assertRaises(ValueError, STATIC._consumer_site, self.sources, self.plan)

    def test_loader_must_resolve_the_conversion(self):
        self.plan['host']['origin']['loader'] = 'other'
        self.assertRaises(ValueError, STATIC._consumer_site, self.sources, self.plan)

    def test_stale_widening_cannot_change_cast_or_target(self):
        p = STATIC._consumer_site(self.sources, self.plan)
        for key, value in [('source', OBJECT), ('target', OBJECT), ('loader', 'other'), ('target_id', 31)]:
            with self.subTest(key=key):
                wrong = deepcopy(p)
                wrong['consumer_widening'][key] = value
                self.assertFalse(STATIC.domain(wrong))

    def test_mismatched_capture_prefix_stays_unsupported(self):
        self.plan['implementation_arguments'][0] = OBJECT
        p = STATIC._consumer_site(self.sources, self.plan)
        self.assertNotIn('consumer_widening', p)
        self.assertFalse(STATIC.domain(p))

    def test_identical_types_keep_the_original_contract(self):
        exact = captured_single()
        self.assertIs(STATIC._consumer_site(self.sources, exact), exact)
        self.assertTrue(STATIC.captured_consumer(exact))


class CapturedStaticArguments(unittest.TestCase):
    def test_uncaptured_consumer_in_mixed_batch_keeps_static_target_check(self):
        p = captured_single([])
        self.assertTrue(METADATA._supported(p))
        self.assertFalse(STATIC.captured_consumer(p))
        p['implementation_member']['owner'] = 'unrelated/Host'
        self.assertFalse(METADATA._supported(p))

    def test_five_references_precede_the_single_sam_argument(self):
        p = captured_single()
        self.assertTrue(STATIC.captured_consumer(p))
        self.assertTrue(METADATA._supported(p))
        blob = STATIC.generated_class(p)
        raw = STATIC.C.I.Source(blob)
        ops = operations(blob)
        self.assertEqual([op['opcode'] for op in ops], [42, 180] * 5 + [25, 192, 184, 177])
        self.assertEqual([raw.member(op['operand']['Constant'])['name'] for op in ops if op['opcode'] == 180],
                         ['c0', 'c1', 'c2', 'c3', 'c4'])
        self.assertEqual(raw.class_name(ops[-3]['operand']['Constant']), 'java/util/List')
        self.assertEqual(raw.member(ops[-2]['operand']['Constant'])['descriptor'], p['implementation']['descriptor'])

    def test_both_erased_operands_are_cast_before_comparison(self):
        p = comparator()
        self.assertTrue(STATIC.captured_comparator(p))
        self.assertTrue(METADATA._supported(p))
        blob = STATIC.generated_class(p)
        raw = STATIC.C.I.Source(blob)
        ops = operations(blob)
        self.assertEqual([m['name'] for m in raw.methods], ['<init>', '$capture', 'compare'])
        self.assertEqual([op['opcode'] for op in ops], [42, 180, 25, 192, 25, 192, 184, 172])
        self.assertEqual([op['operand']['Local'] for op in ops if op['opcode'] == 25], [1, 2])
        self.assertEqual([raw.class_name(op['operand']['Constant']) for op in ops if op['opcode'] == 192],
                         ['java/util/Map$Entry'] * 2)
        self.assertTrue(FACTORIES.PROFILE.semantics(blob, p)['verified'])

    def test_argument_capacity_includes_every_capture_and_operand(self):
        for size in (0, 1, 5, 14, 15, 16):
            self.assertEqual(STATIC.captured_consumer(captured_single([SET] * size)), 1 <= size <= 15)
            self.assertEqual(STATIC.captured_comparator(comparator([SET] * size)), 1 <= size <= 14)

    def test_comparison_machine_return_maps_to_ireturn(self):
        p = comparator()
        blob = STATIC.generated_class(p)
        raw = STATIC.C.I.Source(blob)
        methods = [dict(id=i, name=m['name'], descriptor=m['descriptor'],
                        code_sha256=sha256(raw.code(m)['bytes']).hexdigest()) for i, m in enumerate(raw.methods, 40)]
        layout = STATIC.capture_layout(p)
        field, = layout['fields']
        backend = ASSEMBLY.BASE
        text = (backend.pc_source(40, 1) + backend.field_store(field) + ' jmp lambda_m40_done\n'
                + backend.pc_source(41, 6) + ' jmp lambda_m41_done\n'
                + backend.field_load(field) + ' jmp lambda_m42_done\n')
        with TemporaryDirectory(dir=Path(__file__).resolve().parents[1] / '.boom') as tmp:
            path = Path(tmp) / 'Comparison.class'
            path.write_bytes(blob)
            record = dict(contract=p, methods=methods, layout=layout, class_file=dict(path=str(path)))
            mapped, proof = ASSEMBLY._all_method_PCs(record, text)
            self.assertTrue(proof['whole_PC_inverse'])
            self.assertIn(backend.pc_source(42, operations(blob)[-1]['pc']) + ' jmp lambda_m42_done', mapped)
            code = raw.code(raw.methods[-1])['bytes']
            for op in (0xb0, 0xb1, 0xad):
                path.write_bytes(blob.replace(code, code[:-1] + bytes([op])))
                self.assertRaises(ValueError, ASSEMBLY._all_method_PCs, record, text)
            path.write_bytes(blob)
            methods[-1]['descriptor'] = '(' + OBJECT + ')I'
            self.assertRaises(ValueError, ASSEMBLY._all_method_PCs, record, text)

    def test_wrong_arity_return_or_capture_type_rejected(self):
        for build, accepts in ((captured_single, STATIC.captured_consumer), (comparator, STATIC.captured_comparator)):
            p = build()
            for key, value in (('captures', ['I']), ('instantiated_arguments', [OBJECT] * 3),
                               ('sam_result', 'J'), ('instantiated_result', 'Z'), ('implementation_result', OBJECT),
                               ('implementation_arguments', p['implementation_arguments'][::-1]),
                               ('factory_descriptor', '()V'), ('sam_descriptor', '(I)I')):
                with self.subTest(callback=p['sam_name'], key=key):
                    self.assertFalse(accepts(dict(p, **{key: value})))

    def test_wrong_static_target_rejected(self):
        for p in (captured_single(), comparator()):
            for key, change in (('implementation', dict(reference_kind=9)), ('implementation', dict(interface=True)),
                                ('implementation_member', dict(owner='other/Host')),
                                ('implementation_member', dict(name='another')),
                                ('implementation_member', dict(access=0x108)),
                                ('implementation_member', dict(code_sha256=None))):
                bad = dict(p, **{key: dict(p[key], **change)})
                self.assertFalse(STATIC.domain(bad))
                self.assertFalse(METADATA._supported(bad))

    def test_unrelated_object_or_extra_abstract_method_is_never_ignored(self):
        sources, interface, _ = comparator_sources()
        for other in (('equals', '(I)Z'), ('hashCode', '()I'), ('other', '()V')):
            for abstract in ({STATIC._COMPARE, other}, {STATIC._COMPARE, STATIC._EQUALS, other}):
                self.assertRaises(ValueError, STATIC._comparator_declarations, sources, interface,
                                  abstract, *STATIC._COMPARE)

    def test_require_bootstrap_origin_for_both_declarations(self):
        for key, value in (('loader', 'app'), ('source_id', 'replacement'), ('generated', True), ('transformed', True)):
            for role in ('interface', 'root'):
                sources, interface, root = comparator_sources()
                (root if role == 'root' else interface)['origin'][key] = value
                self.assertRaises(ValueError, STATIC._comparator_declarations, sources, interface,
                                  {STATIC._COMPARE, STATIC._EQUALS}, *STATIC._COMPARE)

    def test_only_public_instance_equals_with_code_can_be_inherited(self):
        for flags in (0, 2, 9, 0x11, 0x401):
            sources, interface, root = comparator_sources()
            root['raw'].methods[0]['access'] = flags
            self.assertRaises(ValueError, STATIC._comparator_declarations, sources, interface,
                              {STATIC._COMPARE, STATIC._EQUALS}, *STATIC._COMPARE)

    def test_metadata_rejects_changed_or_missing_comparator_declarations(self):
        for key in ('compare', 'equals', 'inherited'):
            for changed in ({'loader': 'app'}, {'descriptor': '()V'}, {'owner': 'other/Type'}, {'access': 8}):
                p = comparator()
                p['comparator_declarations'][key].update(changed)
                self.assertFalse(METADATA._supported(p))
            p = comparator()
            del p['comparator_declarations'][key]
            self.assertFalse(STATIC.domain(p))

    def test_object_constructor_and_inherited_equals_must_agree(self):
        p = comparator()
        record = dict(contract=p, object_constructor=dict(class_id=1, class_sha256='1' * 64))
        for altered in ({'class_id': 10}, {'class_sha256': '2' * 64}):
            bad = dict(record, object_constructor=dict(record['object_constructor'], **altered))
            with patch.object(METADATA.M, 'member_layout'):
                with self.assertRaisesRegex(ValueError, 'same Object class'):
                    METADATA.check_bindings(bad, {}, {})


class BoundIntFunction(unittest.TestCase):
    def setUp(self):
        p = self.plan = interface_plan()
        owner, receiver, descriptor = 'Ljava/util/List;', 'Lp/Items;', '(I)' + OBJECT
        p.update(rule=FACTORIES.BOUND_INT.RULE, captures=[receiver], implementation_arguments=[owner, 'I'],
                 interface=dict(name='java/util/function/IntFunction'), sam_name='apply',
                 factory_descriptor='(' + receiver + ')Ljava/util/function/IntFunction;',
                 sam_arguments=['I'], instantiated_arguments=['I'], sam_descriptor=descriptor,
                 instantiated_descriptor=descriptor, sam_result=OBJECT, instantiated_result=OBJECT,
                 implementation_result=OBJECT)
        for key in ('implementation', 'implementation_member'):
            p[key].update(owner='java/util/List', name='get', descriptor=descriptor)
        p['invocation'].update(declared_arguments=['I'], effective_arguments=[owner, 'I'])

    def test_captured_subtype_uses_int_local_and_interface_call(self):
        self.assertTrue(FACTORIES.BOUND_INT.domain(self.plan))
        self.assertTrue(METADATA._supported(self.plan))
        self.assertFalse(FACTORIES.interface(self.plan))
        blob = FACTORIES.PROFILE.generated_class(self.plan)
        ops = operations(blob)
        self.assertEqual([o['opcode'] for o in ops], [42, 180, 21, 185, 176])
        self.assertEqual(ops[2]['operand']['Local'], 1)
        self.assertEqual(ops[3]['operand']['Interface']['count'], 2)
        self.assertEqual(ops[3]['pc'], 6)
        self.assertTrue(FACTORIES.PROFILE.semantics(blob, self.plan)['verified'])

    def test_reject_reference_load_or_different_index(self):
        blob = FACTORIES.PROFILE.generated_class(self.plan)
        for replacement in (b'\x19\x01\xb9', b'\x15\x00\xb9'):
            changed = blob.replace(b'\x15\x01\xb9', replacement)
            self.assertNotEqual(changed, blob)
            with self.assertRaises(ValueError):
                FACTORIES.PROFILE.semantics(changed, self.plan)

    def test_only_accept_exact_sam_and_abstract_interface(self):
        for key, value in (('captures', []), ('captures', ['I']), ('sam_arguments', [OBJECT]),
                           ('instantiated_arguments', ['J']), ('implementation_arguments', [SET, 'I']),
                           ('sam_result', 'I'), ('private_access', {}), ('rule', 'other')):
            self.assertFalse(FACTORIES.BOUND_INT.domain(dict(self.plan, **{key: value})))
        for key, change in (('implementation', dict(interface=False)), ('implementation', dict(reference_kind=5)),
                            ('implementation_member', dict(access=1)), ('implementation_member', dict(access=0x409)),
                            ('implementation_member', dict(code_sha256='a' * 64)),
                            ('invocation', dict(receiver_source='SAM0')), ('invocation', dict(opcode=182)),
                            ('ordinary_target', dict(CallerSensitive=True))):
            with patch.dict(self.plan[key], change):
                self.assertFalse(FACTORIES.BOUND_INT.domain(self.plan))

    def test_require_complete_original_dispatch(self):
        route = dict(kind='ordinary-original-dispatch', label='table', direct_declaration_body=False,
                     declaring_owner_initialized=False, source_table_and_constraints_replayed=True,
                     receiver_checked_by_original_dispatch=True)
        with patch.object(FACTORIES.INT_INTERFACE, 'binding', return_value=route):
            selection = dict(dispatch_rows_pruned=False)
            self.assertEqual(FACTORIES.route(None, self.plan, selection, {'table'}), route)
            for pruned, symbols in ((True, {'table'}), (False, {'boom_m15'})):
                with self.assertRaises(ValueError):
                    FACTORIES.route(None, self.plan, dict(dispatch_rows_pruned=pruned), symbols)
            with patch.dict(route, direct_declaration_body=True), self.assertRaises(ValueError):
                FACTORIES.route(None, self.plan, selection, {'table'})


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


def private_supplier():
    origin = dict(loader='app', source_id='test.jar', sha256='b' * 64)
    receiver = 'Lp/Api;'
    target = dict(name='describe', owner='p/Api', descriptor='(' + SET + ')' + OBJECT)
    plan = interface_plan()
    plan.update(rule=FACTORIES.OWN.F.RULE, host=dict(name='p/Api', class_id=2, origin=origin),
                interface=dict(name='java/util/function/Supplier'), captures=[receiver, SET],
                factory_descriptor='(' + receiver + SET + ')Ljava/util/function/Supplier;',
                sam_name='get', sam_arguments=[], sam_descriptor='()' + OBJECT, sam_result=OBJECT,
                instantiated_arguments=[], instantiated_descriptor='()' + OBJECT, instantiated_result=OBJECT,
                implementation=dict(target, reference_kind=9, interface=True),
                implementation_arguments=[receiver, SET], implementation_result=OBJECT,
                implementation_member=dict(target, method=15, class_id=2, access=0x1002, loader='app',
                                           source_id='test.jar', class_sha256='b' * 64, code_sha256='c' * 64),
                private_access=dict(lookup_host=dict(id=2, name='p/Api', access=0x601, origin=origin),
                                    declaring_Class=origin, target_method=15, hidden_nestmate=True, STRONG=True,
                                    raw_NestHost_invented=False, private_method_non_overridable=True))
    plan['invocation'].update(declared_arguments=[SET], effective_arguments=[receiver, SET],
                              exact_original_normal_member_entry_required=True,
                              virtual_override_selection_required=False)
    return plan


def getter():
    target = dict(name='value', owner='p/Box', descriptor='()' + OBJECT)
    plan = interface_plan()
    plan.update(interface=dict(name='java/util/function/Function'), captures=[],
                source_instruction=dict(method=23, name='read', descriptor='()V', pc=0, code_sha256='c' * 64),
                factory_descriptor='()Ljava/util/function/Function;', sam_name='apply',
                sam_descriptor='(' + OBJECT + ')' + OBJECT, sam_result=OBJECT,
                instantiated_arguments=['Lp/Box;'], instantiated_descriptor='(Lp/Box;)' + OBJECT,
                instantiated_result=OBJECT, implementation_arguments=['Lp/Box;'], implementation_result=OBJECT,
                implementation=dict(target, reference_kind=5, interface=False),
                implementation_member=dict(target, method=15, class_id=2, access=1,
                                           class_sha256='b' * 64, code_sha256='c' * 64))
    plan['invocation'].update(opcode=182, reference_kind=5, receiver_source='SAM0',
                              declared_arguments=[], effective_arguments=['Lp/Box;'])
    return plan


def bound_getter(result=OBJECT):
    p = getter()
    owner = 'Lp/Box;'
    iface = 'java/util/function/BooleanSupplier' if result == 'Z' else 'java/util/function/Supplier'
    sam = 'Z' if result == 'Z' else OBJECT
    p.update(captures=[owner], interface=dict(name=iface), factory_descriptor='(' + owner + ')L' + iface + ';',
             sam_name='getAsBoolean' if result == 'Z' else 'get', sam_arguments=[], sam_descriptor='()' + sam,
             sam_result=sam, instantiated_arguments=[], instantiated_result=result,
             instantiated_descriptor='()' + result, implementation_result=result)
    p['invocation']['receiver_source'] = 'capture0'
    for k in ('implementation', 'implementation_member'):
        p[k]['descriptor'] = '()' + result
    return p


def bound_transformer():
    plan = bound_comparator()
    plan.pop('comparator_declarations')
    args = [OBJECT, 'Ljava/util/Collection;']
    descriptor = '(' + ''.join(args) + ')' + args[1]
    plan.update(interface=dict(name='p/Transform'), object_overrides=[], sam_name='transform',
                factory_descriptor='(Lp/Host;)Lp/Transform;', sam_descriptor='(' + OBJECT * 2 + ')' + OBJECT,
                sam_result=OBJECT, instantiated_arguments=args, instantiated_descriptor=descriptor,
                implementation_arguments=plan['captures'] + args, instantiated_result=args[1],
                implementation_result=args[1])
    plan['invocation'].update(declared_arguments=args[:], effective_arguments=plan['implementation_arguments'][:])
    for key in ('implementation', 'implementation_member'):
        plan[key]['descriptor'] = descriptor
    return plan


class CallbackRequests(unittest.TestCase):
    def setUp(self):
        self.selection = dict(selected_methods={'21': {}, '22': {}})
        self.units = {i: dict(UID=i, complete_COFF_equal=True, imports=[LABEL]) for i in (21, 22)}
        self.rows = [dict(symbol=LABEL, binding=dict(caller_method=i)) for i in self.units]
        self.static = dict(predicate([], ['I']), binding_label=LABEL)
        self.target = FACTORIES.BASE._method(self.static['implementation_member'])

    def collect(self, plan=None):
        plan = self.static if plan is None else plan
        proof = dict(contract=plan, target=FACTORIES.BASE._method(plan['implementation_member']))
        with patch.object(METADATA.CAPTURED.Expansion, 'qualify', return_value=proof) as qualify:
            result = METADATA.implementation_requests(None, self.selection, self.units, self.rows)
            self.assertEqual(qualify.call_count, len(self.rows))
            return result

    def test_shared_site_preserves_callers_and_compiles_once(self):
        result = self.collect()
        self.assertEqual(result['caller_count'], 2)
        self.assertEqual(result['targets'], {LABEL: 17})
        self.assertEqual(result['requests'], [dict(method_id=17, class_id=10, name='check', descriptor='(I)Z',
                                                   code_sha256='c' * 64, class_sha256='d' * 64)])
        self.assertFalse(result['linked'] or result['executed'])

    def test_public_virtual_body_does_not_replace_dispatch(self):
        result = self.collect(dict(bound_getter('Z'), binding_label=LABEL))
        self.assertEqual(result['dispatch'], {LABEL: 15})
        self.assertEqual(result['targets'], {})
        self.assertEqual(result['requests'], [])

    def test_previously_compiled_target_requires_unchanged_code(self):
        self.selection['selected_methods']['17'] = self.target
        self.assertEqual(self.collect()['requests'], [])
        self.target['code_sha256'] = 'f' * 64
        self.assertRaisesRegex(ValueError, 'implementation changed', self.collect)

    def test_missing_import_duplicate_caller_or_unpaired_object_stops_batch(self):
        for change in (dict(imports=[]), dict(UID=21), dict(complete_COFF_equal=False)):
            with self.subTest(change=change), patch.dict(self.units[22], change):
                self.assertRaisesRegex(ValueError, 'paired caller', self.collect)
        self.rows.append(self.rows[0])
        self.assertRaisesRegex(ValueError, 'paired caller', self.collect)


class ReceiverReferences(unittest.TestCase):
    def test_bound_getter_reads_only_the_captured_receiver(self):
        for result, opcode in (('Z', 172), ('Ljava/lang/String;', 176)):
            with self.subTest(result=result):
                p = bound_getter(result)
                self.assertTrue(FACTORIES.public_getter(p) and METADATA._supported(p))
                blob = FACTORIES.PROFILE.generated_class(p)
                self.assertEqual([op['opcode'] for op in operations(blob)], [42, 180, 182, opcode])
                self.assertEqual(FACTORIES.PROFILE.capture_layout(p)['reference_prefix'], 1)

    def test_unbound_long_getter_casts_without_boxing(self):
        p = getter()
        p.update(interface=dict(name='java/util/function/ToLongFunction'), sam_name='applyAsLong',
                 factory_descriptor='()Ljava/util/function/ToLongFunction;', sam_descriptor='(' + OBJECT + ')J',
                 sam_result='J', instantiated_result='J', implementation_result='J',
                 instantiated_descriptor='(Lp/Box;)J')
        for key in ('implementation', 'implementation_member'):
            p[key]['descriptor'] = '()J'
        self.assertTrue(FACTORIES.public_getter(p) and METADATA._supported(p))
        blob = FACTORIES.PROFILE.generated_class(p)
        self.assertEqual([op['opcode'] for op in operations(blob)], [25, 192, 182, 173])
        raw = STATIC.C.I.Source(blob)
        methods = [dict(id=i, name=m['name'], descriptor=m['descriptor'],
                        code_sha256=sha256(raw.code(m)['bytes']).hexdigest()) for i, m in enumerate(raw.methods, 40)]
        body = (ASSEMBLY.BASE.pc_source(40, 1) + ' jmp lambda_m40_done\n'
                + ASSEMBLY.BASE.pc_source(41, 4) + ' jmp lambda_m41_done\n jmp lambda_m42_done\n')
        with TemporaryDirectory(dir=Path(__file__).resolve().parents[1] / '.boom') as tmp:
            path = Path(tmp) / 'ToLongFunction.class'
            record = dict(contract=p, methods=methods, layout=FACTORIES.PROFILE.capture_layout(p),
                          class_file=dict(path=str(path)))
            path.write_bytes(blob)
            mapper = FACTORIES.PUBLIC._all_method_PCs
            text, proof = mapper(record, body)
            self.assertTrue(proof['whole_PC_inverse'])
            self.assertIn(ASSEMBLY.BASE.pc_source(42, operations(blob)[-1]['pc']) + ' jmp lambda_m42_done', text)
            with patch.dict(methods[-1], descriptor='()J'), self.assertRaises(ValueError):
                mapper(record, body)
            with patch.dict(p['invocation'], receiver_source='capture0'), self.assertRaises(ValueError):
                mapper(record, body)
            code = raw.code(raw.methods[-1])['bytes']
            path.write_bytes(blob.replace(code, code[:-1] + b'\xac'))
            with self.assertRaises(ValueError):
                mapper(record, body)
        p['sam_result'] = OBJECT
        self.assertFalse(FACTORIES.public_getter(p))

    def test_getter_does_not_infer_a_missing_receiver_or_convert_a_result(self):
        for key, change in [('invocation', dict(receiver_source='SAM0')),
                            ('invocation', dict(effective_arguments=[OBJECT])),
                            ('invocation', dict(declaring_owner_initialization_requested=True)),
                            ('implementation_member', dict(access=9)), ('implementation', dict(reference_kind=7)),
                            ('ordinary_target', dict(CallerSensitive=True))]:
            p = bound_getter('Z')
            p[key].update(change)
            self.assertFalse(FACTORIES.public_getter(p))
        for change in (dict(captures=[OBJECT]), dict(sam_descriptor='()I'),
                       dict(instantiated_result=OBJECT), dict(factory_descriptor='()Lp/Getter;')):
            p = bound_getter('Z')
            p.update(change)
            self.assertFalse(FACTORIES.public_getter(p))

    def test_private_bound_action_and_single_argument_function(self):
        for runnable in (False, True):
            p = bound_transformer()
            args, result = ([], 'V') if runnable else ([OBJECT], OBJECT)
            descriptor = '(' + ''.join(args) + ')' + result
            interface = 'java/lang/Runnable' if runnable else 'p/Function'
            p.update(interface=dict(name=interface), sam_name='run' if runnable else 'apply',
                     object_overrides=[] if runnable else [list(STATIC._EQUALS)],
                     factory_descriptor='(Lp/Host;)L' + interface + ';', sam_descriptor=descriptor,
                     sam_arguments=args, sam_result=result, instantiated_arguments=args,
                     instantiated_descriptor=descriptor, implementation_arguments=p['captures'] + args,
                     instantiated_result=result, implementation_result=result)
            p['invocation'].update(declared_arguments=args, effective_arguments=p['implementation_arguments'])
            for key in ('implementation', 'implementation_member'):
                p[key]['descriptor'] = descriptor
            self.assertTrue(FACTORIES.bound_function_or_action(p) and METADATA._supported(p))
            blob = FACTORIES.PROFILE.generated_class(p)
            self.assertEqual(operations(blob)[-1]['opcode'], 177 if runnable else 176)
            proof = FACTORIES.PROFILE.semantics(blob, p)
            self.assertEqual((proof['implementation_kind'], proof['invocation_opcode']), (7, 182))
            for change in (dict(sam_name='other'), dict(object_overrides=[['different', '()V']]),
                           dict(sam_result='J'), dict(instantiated_descriptor='()I')):
                self.assertFalse(FACTORIES.bound_function_or_action(dict(p, **change)))

    def test_bound_guava_function_records_both_apply_methods_and_object_equals(self):
        from normal_lambda_function_dispatch import Sources

        bound = FACTORIES.BASE.F.F
        f, sources = bound.FUNCTION, Sources()
        p = bound_transformer()
        args, descriptor = [OBJECT], f.APPLY[1]
        p.update(interface=dict(name=f.FUNCTION, class_id=3, source_sha256='3' * 64),
                 sam_name='apply', sam_descriptor=descriptor, sam_arguments=args, sam_result=OBJECT,
                 object_overrides=[list(f.EQUALS)], factory_descriptor='(Lp/Host;)L' + f.FUNCTION + ';',
                 instantiated_arguments=args, instantiated_descriptor=descriptor, instantiated_result=OBJECT,
                 implementation_arguments=p['captures'] + args, implementation_result=OBJECT)
        p['invocation'].update(declared_arguments=args, effective_arguments=p['implementation_arguments'])
        for key in ('implementation', 'implementation_member'):
            p[key]['descriptor'] = descriptor
        self.assertFalse(bound.domain(p))
        with patch.object(bound, 'implementation_kind', return_value=7), \
                patch.object(bound, '_read_site', return_value=p), \
                patch.object(bound.SHARED, 'occurrences', return_value=[p['source_instruction']]):
            plan = bound.site(sources, sources.classes[1], 42)
        self.assertTrue(FACTORIES.bound_function_or_action(plan))
        self.assertEqual({k: v['method'] for k, v in plan['function_declarations'].items()},
                         dict(apply=30, parent=20, equals=31, inherited=10))
        self.assertEqual(operations(bound.generated_class(plan))[-1]['opcode'], 176)
        self.assertFalse(bound.domain(dict(plan, object_overrides=[])))
        self.assertFalse(bound.domain(dict(plan, comparator_declarations={})))
        with patch.dict(plan['function_declarations']['parent'], method=30):
            self.assertFalse(bound.domain(plan))
        with patch.dict(plan['function_declarations']['inherited'], loader='app'):
            self.assertFalse(bound.domain(plan))
        with patch.dict(plan['interface'], name=f.PARENT):
            self.assertFalse(bound.domain(plan))

    def test_private_two_argument_reference_preserves_cast_and_result(self):
        p = bound_transformer()
        self.assertTrue(FACTORIES.bound_reference(p) and METADATA._supported(p))
        self.assertFalse(FACTORIES.bound_comparator(p))
        blob = FACTORIES.PROFILE.generated_class(p)
        ops = operations(blob)
        self.assertEqual([op['opcode'] for op in ops], [42, 180, 25, 25, 192, 182, 176])
        self.assertEqual([op['operand']['Local'] for op in ops if op['opcode'] == 25], [1, 2])
        proof = FACTORIES.PROFILE.semantics(blob, p)
        self.assertEqual((proof['implementation_kind'], proof['invocation_opcode']), (7, 182))

    def test_private_reference_rejects_overrides_and_incompatible_return(self):
        for key, change in [('invocation', dict(virtual_override_selection_required=True)),
                            ('invocation', dict(receiver_source='SAM0')),
                            ('private_access', dict(hidden_nestmate=False)),
                            ('implementation_member', dict(access=1))]:
            p = bound_transformer()
            p[key].update(change)
            self.assertFalse(FACTORIES.bound_reference(p))
        for change in (dict(object_overrides=[list(STATIC._EQUALS)]), dict(sam_result='I'),
                       dict(instantiated_result=OBJECT), dict(sam_descriptor='()' + OBJECT)):
            p = bound_transformer()
            p.update(change)
            self.assertFalse(FACTORIES.bound_reference(p))


class MixedReferenceCallbacks(unittest.TestCase):
    def test_private_interface_uses_its_original_entry_and_both_captures(self):
        p = private_supplier()
        self.assertTrue(METADATA._supported(p))
        self.assertFalse(FACTORIES.public_instance(p))
        self.assertIs(FACTORIES._runtime(p), FACTORIES.PRIVATE_INTERFACE)
        self.assertEqual([op['opcode'] for op in operations(FACTORIES.PROFILE.generated_class(p))],
                         [42, 180, 42, 180, 185, 176])
        walk = object.__new__(FACTORIES.Expansion)
        walk.factories = {'supplier': dict(contract=p, target=p['implementation_member'])}
        self.assertEqual(walk._targets(), {15: p['implementation_member']})

    def test_reject_private_interface_with_different_lookup_access_or_call(self):
        for key, change in [('host', dict(class_id=3)), ('private_access', dict(hidden_nestmate=False)),
                            ('private_access', dict(target_method=16)), ('private_access', dict(STRONG=False)),
                            ('implementation', dict(interface=False)), ('implementation_member', dict(loader='boot')),
                            ('implementation_member', dict(class_sha256='f' * 64)),
                            ('implementation_member', dict(code_sha256=None)),
                            ('invocation', dict(virtual_override_selection_required=True)),
                            ('invocation', dict(declared_arguments=[])), ('invocation', dict(opcode=182))]:
            p = private_supplier()
            p[key].update(change)
            self.assertFalse(FACTORIES.private_interface(p), (key, change))
        for flags in (1, 10, 0x102, 0x402):
            p = private_supplier()
            p['implementation_member']['access'] = flags
            self.assertFalse(FACTORIES.private_interface(p))
        self.assertFalse(FACTORIES.private_interface(dict(private_supplier(), captures=['Lp/Api;', OBJECT])))
        self.assertFalse(FACTORIES.private_interface(dict(private_supplier(), sam_arguments=[OBJECT])))

    def test_getter_requires_receiver_cast_and_verified_final_entry(self):
        p = getter()
        self.assertTrue(METADATA._supported(p))
        self.assertEqual([op['opcode'] for op in operations(FACTORIES.PROFILE.generated_class(p))],
                         [25, 192, 182, 176])
        binding = dict(kind='source-final-normal-entry', label='boom_m15', normal_entry_not_body=True,
                       final_member=True, final_owner=False)
        with patch.object(FACTORIES.PUBLIC, 'binding', return_value=binding):
            args = (None, p, dict(dispatch_rows_pruned=False), {'boom_m15'})
            self.assertEqual(FACTORIES.route(*args), binding)
            binding['final_member'] = False
            self.assertRaises(ValueError, FACTORIES.route, *args)
        p['invocation']['effective_arguments'] = [OBJECT]
        self.assertFalse(FACTORIES.public_getter(p))

    def test_getter_closure_only_follows_pending_concrete_overrides(self):
        p = getter()
        rows = [dict(target=i, error=int(i == 18)) for i in (15, 16, 16, 17, 18, 19, None)]
        table = dict(id=4, interface=False, resolved_method=15, rows=rows)
        previous = dict(selected_dispatch_tables={'4': table}, selected_methods={'17': {}},
                        selected_function_sha256={'adapter': 'd' * 64})
        owner = dict(access=1)
        args = (SimpleNamespace(classes={2: owner}), previous, {'boom_m' + str(i) for i in range(15, 19)},
                {15}, {'get': dict(contract=p)})
        with patch.object(CLOSURE.CALLBACKS, 'route', return_value=dict(ordinary_dispatch=dict(table=table))) as route:
            self.assertEqual(CLOSURE._getter_targets(*args), {16})
            previous['selected_dispatch_tables']['4'] = dict(table, rows=rows[:1])
            self.assertRaises(ValueError, CLOSURE._getter_targets, *args)
            route.reset_mock()
            owner['access'] |= 0x10
            self.assertEqual(CLOSURE._getter_targets(*args), set())
            route.assert_not_called()

    def test_static_object_target_requires_consistent_loader_ids(self):
        p = getter()
        result = 'Lp/Result;'
        target = dict(owner='p/Result', name='of', descriptor='(' + OBJECT + ')' + result)
        p.pop('invocation')
        p.update(rule=METADATA.M.STATIC.F.OLD.F.H.MODULE.RULE,
                 implementation=dict(target, reference_kind=6, interface=False),
                 implementation_member=dict(target, access=9, class_sha256='b' * 64, code_sha256='c' * 64),
                 implementation_arguments=[OBJECT], implementation_result=result, instantiated_result=result,
                 instantiated_descriptor='(Lp/Box;)' + result,
                 reference_loader_constraints=[dict(descriptor=d, host_type_id=i, declaring_loader_type_id=i)
                                               for i, d in enumerate((OBJECT, result))])
        self.assertTrue(METADATA._static_object_argument(p))
        self.assertFalse(METADATA._static_object_argument(dict(p, captures=[SET])))
        self.assertFalse(METADATA._static_object_argument(dict(p, instantiated_arguments=['I'])))
        p['reference_loader_constraints'][1]['declaring_loader_type_id'] = 3
        self.assertFalse(METADATA._static_object_argument(p))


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

    def test_comparators_use_the_initializer_aware_caller(self):
        self.plan.update(interface=dict(name='java/util/Comparator'), rule='normal-lambda-static-reference-v1')
        self.caller['source_instruction']['name'] = '<clinit>'
        with patch.object(ENTRY.F, 'selected_callers', side_effect=AssertionError('ordinary caller')):
            for kind in (6, 7):
                self.plan['implementation']['reference_kind'] = kind
                self.assertEqual(self.replay()[23, 4]['label'], LABEL)
        self.assertEqual(self.render.call_count, 2)

    def test_static_comparator_must_match_assembled_target(self):
        self.plan.update(interface=dict(name='java/util/Comparator'), rule='normal-lambda-static-reference-v1',
                         implementation=dict(reference_kind=6))
        self.asm.write_text('call boom_m19\n', encoding='utf8')
        self.assertRaises(ValueError, self.replay)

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
