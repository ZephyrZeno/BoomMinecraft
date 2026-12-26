"""Regression tests for the original unbound Integer Function adapters."""
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from management_library import load

LINK = load('original-callback-linked')
META, CHECK = LINK.META, LINK.INTEGER
CAP = META.CAPTURED
ASM = CAP.INTEGER
F = ASM.F
INTEGER, OBJECT, VALUE = F.INTEGER, F.OBJECT, 'Lsample/Value;'


def member(owner, cid, uid, name, descriptor, static):
    return dict(owner=owner, class_id=cid, method=uid, name=name, descriptor=descriptor,
                access=9 if static else 1, code_sha256='b' * 64, class_sha256=str(cid) * 64)


def proof(decl):
    return dict(CallerSensitive=False, signature_polymorphic=False, class_sha256=decl['class_sha256'])


def constraint(descriptor, cid):
    return dict(descriptor=descriptor, host_type_id=cid, declaring_loader_type_id=cid)


def fixture(static):
    host = dict(class_id=3, name='sample/Value', origin=dict(sha256='3' * 64, loader='app'))
    impl = (member(host['name'], 3, 21, 'of', '(I)' + VALUE, True) if static else
            member(host['name'], 3, 22, 'value', '()I', False))
    wrapper = (member('java/lang/Integer', 2, 11, 'intValue', '()I', False) if static else
               member('java/lang/Integer', 2, 12, 'valueOf', '(I)' + INTEGER, True))
    arg, result = (INTEGER, VALUE) if static else (VALUE, INTEGER)
    handle = dict(owner=host['name'], name=impl['name'], descriptor=impl['descriptor'],
                  reference_kind=6 if static else 5, interface=False)
    p = dict(rule=F.RULE, host=host, captures=[], factory_descriptor=F.FACTORY,
             interface=dict(class_id=4, name=F.FUNCTION), generated_name='sample/Value$$Lambda',
             binding_label='boom_batch_call_3_10_186', bootstrap_member=dict(class_id=5),
             sam_name='apply', sam_descriptor=F.SAM, sam_arguments=[OBJECT], sam_result=OBJECT,
             instantiated_arguments=[arg], instantiated_result=result, instantiated_descriptor='(' + arg + ')' + result,
             implementation=handle, implementation_member=impl, ordinary_target=proof(impl),
             implementation_arguments=['I'] if static else [VALUE], implementation_result=VALUE if static else 'I',
             integer_adapter=dict(member=wrapper, annotations=proof(wrapper), final_wrapper=True,
                                  loader_constraints=[constraint(INTEGER, 2)]),
             reference_loader_constraints=[constraint(VALUE, 3)])
    if not static:
        p['invocation'] = dict(reference_kind=5, opcode=182, receiver_source='SAM0',
                               effective_arguments=[VALUE], declared_arguments=[],
                               virtual_override_selection_required=True,
                               declaring_owner_initialization_requested=False, direct_declared_Java_body_required=False)
    return p


def record(plan):
    blob = F.generated_class(plan)
    raw = F.C.I.Source(blob)
    methods = []
    for i, m in enumerate(raw.methods):
        code = raw.code(m)['bytes']
        methods.append(dict(id=40 + i, class_id=10, name=m['name'], descriptor=m['descriptor'],
                            code_sha256=sha256(code).hexdigest(), code_length=len(code)))
    return dict(contract=plan, type_id=10, class_id=10, type=dict(ancestors=[1, 4], parent_component=1),
                object_constructor=dict(class_id=1, method=7), methods=methods,
                layout=META.M.capture_layout(plan), origin=dict(generated=dict(generator=F.RULE))), blob


def bindings(g):
    types = {VALUE: 3, INTEGER: 2, OBJECT: 1, 'I': 6}
    original = [dict(name=d[1:-1], type_id=cid) for d, cid in types.items() if d != 'I']
    proof = dict(host_type_id=3, interface_type_id=4, type_ids=types)
    cp = {r['name']: r['type_id'] for r in original}
    cp.update({g['contract']['generated_name']: 10, F.FUNCTION: 4})
    return cp, dict(per_record={'10': proof}, original_classes=original, original_array_types=[])


class IntegerFunction(unittest.TestCase):
    def test_both_directions_have_a_checked_generated_class(self):
        for static in (True, False):
            p = fixture(static)
            self.assertTrue(CAP.domain(p))
            self.assertEqual(CAP.public_instance(p), not static)
            g, blob = record(p)
            self.assertTrue(META.M.record_semantics(g, blob)['verified'])
            cp, normal = bindings(g)
            self.assertEqual(META.check_bindings(g, cp, normal), cp)

    def test_reject_a_number_widening_or_a_capture(self):
        for static in (True, False):
            for key, value in (('sam_arguments', [INTEGER]), ('instantiated_result', 'Ljava/lang/Number;'),
                               ('implementation_arguments', ['J']), ('captures', [OBJECT])):
                p = fixture(static)
                p[key] = value
                self.assertFalse(META._supported(p))
                self.assertRaises(ValueError, META.M.generated_class, p)

    def test_reject_another_wrapper_or_access_mode(self):
        for field, value in (('owner', 'java/lang/Long'), ('name', 'shortValue'),
                             ('descriptor', '()J'), ('access', 9)):
            p = fixture(True)
            p['integer_adapter']['member'][field] = value
            self.assertFalse(F.domain(p))

    def test_reject_different_loader_or_caller_binding(self):
        p = fixture(True)
        p['integer_adapter']['loader_constraints'][0]['declaring_loader_type_id'] = 99
        self.assertFalse(F.domain(p))
        p = fixture(False)
        p['ordinary_target']['CallerSensitive'] = True
        self.assertFalse(F.domain(p))

    def test_cast_and_primitive_must_keep_their_original_identities(self):
        for static in (True, False):
            g, _ = record(fixture(static))
            for desc in (INTEGER, VALUE, 'I'):
                cp, normal = bindings(g)
                normal['per_record']['10']['type_ids'][desc] = 1
                self.assertRaises(ValueError, META.check_bindings, g, cp, normal)
            cp, normal = bindings(g)
            del cp['java/lang/Integer']
            self.assertRaises(ValueError, META.check_bindings, g, cp, normal)

    def test_virtual_method_cannot_become_a_direct_declaration_call(self):
        for key, value in (('opcode', 184), ('receiver_source', 'capture0'),
                           ('virtual_override_selection_required', False), ('direct_declared_Java_body_required', True)):
            p = fixture(False)
            p['invocation'][key] = value
            self.assertFalse(ASM.virtual(p))
            self.assertRaises(ValueError, CAP._runtime, p)

    def test_no_dispatch_pruning_or_uncompiled_overrides(self):
        table = dict(rows=[dict(target=22), dict(target=23), dict(target=None)], array_target=None)
        route = dict(kind='ordinary-original-dispatch', label='boom_batch_call_4_12_182',
                     ordinary_dispatch=dict(table=table))
        selected = dict(dispatch_rows_pruned=False, selected_methods={'22': {}, '23': {}},
                        unprovided_diagnostic_symbols=[])
        available = {'boom_m22', 'boom_m23', route['label']}
        args = None, fixture(False), selected, available
        with patch.object(ASM, '_binding', return_value=route):
            self.assertEqual(ASM.binding(*args), route)
            selected['dispatch_rows_pruned'] = True
            self.assertRaises(ValueError, ASM.binding, *args)
            selected['dispatch_rows_pruned'] = False
            selected['unprovided_diagnostic_symbols'].append('boom_m23')
            self.assertRaises(ValueError, ASM.binding, *args)
            selected['unprovided_diagnostic_symbols'].clear()
            available.remove('boom_m22')
            self.assertRaises(ValueError, ASM.binding, *args)

    def test_changed_wrapper_callee_in_classfile(self):
        for static, name in ((True, b'intValue'), (False, b'valueOf')):
            g, blob = record(fixture(static))
            self.assertEqual(blob.count(name), 1)
            self.assertRaises(ValueError, F.semantics, blob.replace(name, b'X' + name[1:]), g['contract'])

    def test_changed_generated_method_digest(self):
        g, blob = record(fixture(True))
        g['methods'][2]['code_sha256'] = 'a' * 64
        self.assertRaises(ValueError, META.M.record_semantics, g, blob)

    def emit(self, static, *, final=False):
        plan = fixture(static)
        g, blob = record(plan)
        types = {VALUE: 3, INTEGER: 2}
        by_name = {m['name']: m for m in (plan['implementation_member'], plan['integer_adapter']['member'])}
        sources = SimpleNamespace(lookup=lambda loader, name: dict(name=name),
                                  ty=lambda loader, desc: dict(id=types[desc]),
                                  types={1: dict(kind=1), 4: dict(kind=2)}, classes={4: {}},
                                  raw=lambda cls: SimpleNamespace(methods=[]))
        route = None if static else dict(kind='ordinary-original-dispatch', label='boom_batch_call_4_12_182')
        if final:
            route = dict(kind='source-final-normal-entry', label='boom_m22')
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'Generated.class'
            path.write_bytes(blob)
            g['class_file'] = dict(path=str(path), digest=dict(size=len(blob), sha256=sha256(blob).hexdigest()))
            with (patch.object(F, 'verify_contract', return_value=True),
                  patch.object(F.C, 'source_member', side_effect=lambda s, c, n, d: by_name[n]),
                  patch.object(ASM, 'binding', return_value=route)):
                text, report = ASM.body(g, sources, {}, set())
        dest = 'boom_m21' if static else route['label']
        return text, report, CHECK.specification(plan, g['methods'][2], dest)

    def test_signed_integer_survives_class_initialization(self):
        for static in (True, False):
            text, report, spec = self.emit(static)
            self.assertEqual([c['label'] for c in report['original_calls']], [spec['first'], spec['second']])
            self.assertEqual([c['PC'] for c in report['actual_program']], [0, 2, 5, 8, 11])
            body = text.split('boom_m42_body PROC FRAME')[1].split('boom_m42_body ENDP')[0]
            positions = [body.index(x) for x in (' call boom_runtime_cast\n', ' jz lambda_m42_null\n mov QWORD',
                         ' call ' + spec['first'] + '\n', ' movsxd rax,eax\n', ' lea rcx,' + spec['initialize'] + '\n',
                         ' call boom_class_ensure32\n', ' call ' + spec['second'] + '\n',
                         ' mov QWORD PTR [rsp+320],rax\n')]
            self.assertEqual(sorted(positions), positions)
            self.assertNotIn(' call boom_m22\n', body)
            for label in ('boom_runtime_cast', spec['first'], 'boom_class_ensure32', spec['second']):
                self.assertIn(' call ' + label + '\n cmp DWORD PTR [rbx],0\n jne lambda_m42_throw\n'
                              ' cmp QWORD PTR [rbx+16],0\n jne lambda_m42_throw\n', body)

    def test_final_getter_guards_receiver_then_boxes_signed_result(self):
        text, report, spec = self.emit(False, final=True)
        self.assertEqual((spec['first'], spec['second'], spec['initialize']), ('boom_m22', 'boom_m12', 'boom_class2'))
        self.assertEqual(report['target_original_normal_entry'], spec['first'])
        self.assertFalse(report['virtual_override_selection_required'])
        self.assertTrue(report['original_calls'][0]['direct_normal_envelope'])
        self.assertFalse(report['original_calls'][0]['declaring_owner_initialized'])
        body = text.split('boom_m42_body PROC FRAME')[1].split('boom_m42_body ENDP')[0]
        self.assertNotIn('call boom_m22_body', body)
        self.assertNotIn('lea rcx,boom_class3', body)
        self.assertNotIn('boom_batch_call_', body)
        order = ['call boom_heap_contains', 'call boom_runtime_cast', 'jz lambda_m42_null\n mov QWORD',
                 'call boom_m22\n', 'movsxd rax,eax', 'lea rcx,boom_class2', 'call boom_class_ensure32',
                 'call boom_m12\n']
        positions = [body.index(instruction) for instruction in order]
        self.assertEqual(positions, sorted(positions))
        for callee in ('boom_runtime_cast', 'boom_m22', 'boom_class_ensure32', 'boom_m12'):
            self.assertIn(f' call {callee}\n cmp DWORD PTR [rbx],0\n jne lambda_m42_throw\n'
                          ' cmp QWORD PTR [rbx+16],0\n jne lambda_m42_throw\n', body)

    def test_machine_verifier_requires_one_frame_and_one_argument_load(self):
        spec = self.emit(True)[2]
        begin = CHECK._pc(42, 0) + bytes.fromhex('49 8b 44 24 08')
        for body in (b'', begin, begin * 2):
            self.assertRaises(ValueError, CHECK.path, body, spec, None)
        self.assertRaises(ValueError, CHECK.verify_linked, None, {'boom_m42_body': 5}, [], spec)


class FinalIntegerGetter(unittest.TestCase):
    def setUp(self):
        self.plan = fixture(False)
        self.member = self.plan['implementation_member']
        code = bytes.fromhex('2a b4 00 01 ac')
        self.member['code_sha256'] = sha256(code).hexdigest()
        self.owner = dict(access=0x31, origin=self.plan['host']['origin'], method_ids=[22])
        self.raw = SimpleNamespace(access=0x31, methods=[dict(access=1)], code=lambda _: dict(bytes=code))
        self.sources = SimpleNamespace(classes={3: self.owner}, raw=lambda _: self.raw)
        self.available = {'boom_m22', 'boom_m22_body'}
        selected = dict(class_id=3, name='value', descriptor='()I', code_sha256=self.member['code_sha256'],
                        source_sha256=self.member['class_sha256'])
        self.selection = dict(dispatch_rows_pruned=False, selected_dispatch_sites={}, selected_dispatch_tables={},
                              selected_methods={'22': selected}, unprovided_diagnostic_symbols=[],
                              selected_function_sha256={name: 'a' * 64 for name in self.available})

    def bind(self):
        with patch.object(F, 'verify_contract', return_value=True):
            return CAP.route(self.sources, self.plan, self.selection, self.available)

    def test_final_class_allows_only_the_normal_envelope(self):
        binding = self.bind()
        self.assertEqual((binding['kind'], binding['label']), ('source-final-normal-entry', 'boom_m22'))
        self.assertTrue(binding['final_owner'])
        self.assertFalse(binding['final_member'])
        self.assertTrue(binding['transformation_or_loader_replacement_requires_revalidation'])
        self.assertFalse(binding['declaring_owner_initialized'])

    def test_final_method_also_prevents_overrides(self):
        self.owner['access'] = self.raw.access = 0x21
        self.member['access'] = self.raw.methods[0]['access'] = 0x11
        binding = self.bind()
        self.assertTrue(binding['final_member'])
        self.assertFalse(binding['final_owner'])

    def test_overridable_receiver_requires_dispatch(self):
        self.owner['access'] = self.raw.access = 0x21
        self.assertRaises(ASM.PUBLIC.A.MissingDispatch, self.bind)

    def test_original_flags_must_match_the_class(self):
        self.raw.access = 0x21
        self.assertRaises(ValueError, self.bind)
        self.raw.access = self.owner['access']
        self.member['access'] = 0x11
        self.assertRaises(ValueError, self.bind)

    def test_original_code_cannot_change(self):
        self.raw.code = lambda _: dict(bytes=bytes.fromhex('03 ac'))
        self.assertRaises(ValueError, self.bind)

    def test_changed_selection_requires_revalidation(self):
        self.selection['selected_methods']['22']['source_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.bind)

    def test_both_halves_of_final_entry_must_be_available(self):
        for label in sorted(self.available):
            self.available.remove(label)
            self.assertRaises(ValueError, self.bind)
            self.available.add(label)
            self.selection['unprovided_diagnostic_symbols'] = [label]
            self.assertRaises(ValueError, self.bind)
            self.selection['unprovided_diagnostic_symbols'] = []

    def test_pruned_dispatch_disallowed_even_if_class_is_final(self):
        self.selection['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.bind)


class SharedIntegerFunction(unittest.TestCase):
    def setUp(self):
        self.rows = [dict(method=uid, pc=pc, name='make', descriptor='()V',
                          code_sha256=sha256(bytes([uid])).hexdigest()) for uid, pc in [(17, 3), (20, 9)]]
        self.plan = dict(fixture(False), constant=10, source_instruction=self.rows[0], source_instructions=self.rows)

    def test_shared_origin_records_every_method_and_pc(self):
        origin = F.instruction_origin(self.plan)
        self.assertEqual(origin['host_instructions'], self.rows)
        self.assertEqual((origin['host_method'], origin['pc']), (17, 3))
        origin['host_instructions'][1]['pc'] = 0
        self.assertEqual(self.rows[1]['pc'], 9)

    def test_calls_from_the_same_method_are_distinct(self):
        self.rows[1] = dict(self.rows[0], pc=9)
        self.assertEqual(F.instructions(self.plan), self.rows)

    def test_repeated_pc_is_not_a_second_occurrence(self):
        self.rows[1] = dict(self.rows[0])
        self.assertRaises(ValueError, F.instructions, self.plan)

    def test_wrong_primary_instruction(self):
        self.plan['source_instruction'] = self.rows[1]
        self.assertRaises(ValueError, F.instructions, self.plan)

    def test_incomplete_code_hash(self):
        self.rows[1]['code_sha256'] = 'ff'
        self.assertRaises(ValueError, F.instructions, self.plan)

    def test_single_site_representation_unchanged(self):
        del self.plan['source_instructions']
        self.assertEqual(F.instructions(self.plan), [self.rows[0]])
        self.assertEqual(F.instruction_origin(self.plan), F.R.F.SHARED.instruction_origin(self.plan))

    def test_changed_secondary_pc_fails_reverification(self):
        sources = SimpleNamespace(classes={3: object()})
        changed = dict(self.plan, source_instructions=[self.rows[0], dict(self.rows[1], pc=12)])
        with patch.object(F, 'site', return_value=changed):
            self.assertRaisesRegex(ValueError, 'changed', F.verify_contract, sources, self.plan)

    def test_occurrences_do_not_change_boxing_or_unboxing(self):
        for static in (True, False):
            single = dict(fixture(static), constant=10, source_instruction=self.rows[0])
            multiple = dict(single, source_instructions=self.rows)
            self.assertEqual(F.generated_class(single), F.generated_class(multiple))
            self.assertTrue(F.semantics(F.generated_class(multiple), multiple)['verified'])


if __name__ == '__main__':
    unittest.main()
