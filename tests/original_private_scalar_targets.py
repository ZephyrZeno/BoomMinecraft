"""Private scalar callbacks keep Java local slots separate from heap offsets."""
from copy import deepcopy
from hashlib import sha256
import unittest
from unittest.mock import patch

from management_library import load
import normal_lambda_bound_private as bound


M = load('original-private-scalar-targets')
META = load('original-callback-metadata')
CAP = META.CAPTURED
ASM = CAP.SCALAR


def contract(*types):
    plan = bound.plan()
    captures = ['Lp/Host;', *types]
    result = plan['implementation_result']
    plan.update(rule=M.RULE, captures=captures, implementation_arguments=captures,
                capture_layout=M.F.EXACT.capture_layout(captures),
                factory_descriptor='(' + ''.join(captures) + ')L' + plan['interface']['name'] + ';',
                instantiated_descriptor='()' + result)
    plan['implementation']['reference_kind'] = 5
    for key in ('implementation', 'implementation_member'):
        plan[key]['descriptor'] = '(' + ''.join(types) + ')' + result
    plan['invocation'].update(reference_kind=5, declared_arguments=list(types), effective_arguments=captures)
    return plan


class PrivateScalarTargets(unittest.TestCase):
    def test_long_slots_and_reference_prefix(self):
        p = contract('J', 'Ljava/lang/String;', 'I', 'Z')
        before = deepcopy(p)
        proof = M.semantics(M.generated_class(p), p)
        self.assertEqual(proof['constructor_factory_SAM_max_locals'], [7, 6, 1])
        self.assertEqual(proof['primitive_captures'], ['J', 'I', 'Z'])
        self.assertEqual(proof['invocation_opcode'], 182)
        self.assertEqual(proof['original_handle_kind'], 5)
        self.assertEqual([f['offset'] for f in p['capture_layout']['fields']], [0, 16, 8, 24, 28])
        self.assertEqual(p, before)
        self.assertFalse(M.F.domain(p))

    def test_double_capture_keeps_two_locals_and_one_64_bit_cell(self):
        p = contract('D', 'Ljava/lang/String;')
        p['private_access']['lookup_host'].setdefault('access', 1)
        self.assertTrue(M.domain(p))
        proof = M.semantics(M.generated_class(p), p)
        self.assertEqual(proof['constructor_factory_SAM_max_locals'], [5, 4, 1])
        self.assertEqual(proof['primitive_captures'], ['D'])
        field = p['capture_layout']['fields'][1]
        self.assertEqual((field['offset'], field['storage_bytes'], field['reference']), (16, 8, False))
        self.assertEqual(ASM._field_read(field).strip(), 'mov rax,QWORD PTR [rax+16]')
        for change in (dict(offset=10), dict(storage_bytes=4), dict(reference=True)):
            with self.assertRaises(ValueError):
                ASM._field_read(dict(field, **change))
        p['implementation']['descriptor'] = '(JLjava/lang/String;)' + p['implementation_result']
        self.assertFalse(M.domain(p))

    def test_exact_int_sam_argument_after_bound_long(self):
        p = contract('J')
        p.update(sam_name='accept', sam_descriptor='(I)V', sam_arguments=['I'], sam_result='V',
                 instantiated_descriptor='(I)V', instantiated_arguments=['I'], instantiated_result='V',
                 implementation_result='V', implementation_arguments=[*p['captures'], 'I'],
                 factory_descriptor='(Lp/Host;J)Ljava/util/function/IntConsumer;')
        p['interface']['name'] = 'java/util/function/IntConsumer'
        for key in ('implementation', 'implementation_member'):
            p[key]['descriptor'] = '(JI)V'
        p['invocation'].update(declared_arguments=['J', 'I'], effective_arguments=p['implementation_arguments'])
        proof = M.semantics(M.generated_class(p), p)
        self.assertEqual(proof['primitive_SAM_arguments'], ['I'])
        self.assertEqual(proof['constructor_factory_SAM_max_locals'], [4, 3, 2])
        p.update(sam_descriptor='(Z)V', sam_arguments=['Z'])
        self.assertRaises(ValueError, M.generated_class, p)

    def test_java_slot_tampering_fails_independent_decode(self):
        p = contract('J', 'Ljava/lang/String;')
        good = M.generated_class(p)
        # The reference following a long starts at local 4 in the constructor.
        self.assertIn(bytes([0x19, 4, 0xb5]), good)
        bad = good.replace(bytes([0x19, 4, 0xb5]), bytes([0x19, 3, 0xb5]), 1)
        self.assertRaises(ValueError, M.semantics, bad, p)

    def test_mismatched_handle_owner_or_access_fails(self):
        for key, field, value in [('implementation', 'reference_kind', 7),
                                  ('implementation_member', 'owner', 'p/Other'),
                                  ('implementation_member', 'access', 1),
                                  ('private_access', 'hidden_nestmate', False),
                                  ('invocation', 'virtual_override_selection_required', True)]:
            with self.subTest(field=field):
                plan = contract('I')
                plan[key][field] = value
                self.assertRaises(ValueError, M.generated_class, plan)

    def test_unsupported_capture_and_descriptor_changes_fail(self):
        for types in [('Z',), ('F',), ('F', 'I'), ()]:
            self.assertRaises(ValueError, M.generated_class, contract(*types))
        p = contract('I')
        p['factory_descriptor'] = '(Lp/Host;J)Ljava/util/function/Supplier;'
        self.assertRaises(ValueError, M.generated_class, p)

    def test_two_factories_one_original_implementation(self):
        p = contract('I')
        rows = [dict(symbol=label, binding=dict(caller_method=10)) for label in ('first', 'second')]
        units = {10: dict(UID=10, complete_COFF_equal=True, imports=['first', 'second'])}
        target = M.BATCH._method(p['implementation_member'])
        selection = dict(selected_methods={})
        def collect(items):
            return M.implementation_requests(None, selection, units, items)
        with patch.object(M.BATCH, 'qualify', return_value=dict(contract=p, target=target)):
            result = collect(rows)
            self.assertEqual([r['method_id'] for r in result['requests']], [11])
            self.assertFalse(result['factory_installed'])
            self.assertRaises(ValueError, collect, rows * 2)
            selection['selected_methods']['11'] = target
            self.assertEqual(collect(rows)['requests'], [])
            selection['selected_methods']['11'] = dict(target, name='changed')
            self.assertRaises(ValueError, collect, rows)
            selection['selected_methods'].clear()
            units[10]['imports'].pop()
            self.assertRaises(ValueError, collect, rows)


class ScalarAssembly(unittest.TestCase):
    def setUp(self):
        self.p = contract('J', 'Ljava/lang/String;', 'I', 'Z')
        self.p['private_access']['lookup_host'].setdefault('access', 1)
        self.blob = M.generated_class(self.p)
        self.raw = M.C.I.Source(self.blob)
        self.layout = deepcopy(self.p['capture_layout'])
        for i, field in enumerate(self.layout['fields']):
            field['id'] = i + 40
        self.record = dict(contract=self.p, layout=self.layout, origin=dict(generated=dict(generator=M.RULE)),
                           methods=[dict(id=i + 100, code_length=len(code), code_sha256=sha256(code).hexdigest())
                                    for i, m in enumerate(self.raw.methods)
                                    for code in [self.raw.code(m)['bytes']]])

    def test_scalar_record_and_mixed_producer_agree(self):
        self.assertTrue(META._supported(self.p))
        self.assertIs(CAP._runtime(self.p), ASM)
        self.assertEqual(CAP.PROFILE.generated_class(self.p), self.blob)
        self.assertEqual(CAP.PROFILE.capture_layout(self.p), self.p['capture_layout'])
        self.assertEqual(CAP._counts([self.record]), {'own_private_scalar_REF5': 1})
        self.assertTrue(CAP.PROFILE.record_semantics(self.record, self.blob)['verified'])
        CAP.PROFILE.member_layout(self.record)
        self.assertFalse(M.F.domain(self.p))

    def test_getfield_and_call_follow_declaration_order(self):
        code = self.raw.code(self.raw.methods[2])['bytes']
        text, proof = ASM._lower(self.record, None, self.raw, code)
        expected = ['mov rax,QWORD PTR [rax+0]', 'mov rax,QWORD PTR [rax+16]',
                    'mov rax,QWORD PTR [rax+8]', 'mov eax,DWORD PTR [rax+24]',
                    'movzx eax,BYTE PTR [rax+28]', 'cmp QWORD PTR [rsp+64],0', 'call boom_m11\n']
        positions = [text.index(op) for op in expected]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(proof['maximum_operand_stack_cells'], 5)
        self.assertEqual(proof['original_calls'][0]['opcode'], 182)
        self.assertIn('cmp QWORD PTR [rbx+16],0', text)
        self.assertNotIn('boom_m11_body', text)

    def test_private_record_rejects_changed_heap_offsets_and_code(self):
        for item, changes in [(self.layout, dict(reference_prefix=3)), (self.layout['fields'][1], dict(offset=8)),
                              (self.layout['fields'][4], dict(storage_bytes=8)),
                              (self.record['methods'][2], dict(code_sha256='0' * 64))]:
            with self.subTest(change=changes), patch.dict(item, changes):
                self.assertRaises(ValueError, ASM.record_semantics, self.record, self.blob)

    def test_primitive_fields_must_keep_width_alignment_and_reference_bit(self):
        for index, change in [(1, dict(offset=12)), (1, dict(storage_bytes=4)), (1, dict(reference=True)),
                              (4, dict(storage_bytes=4)), (4, dict(descriptor='B')), (0, dict(reference=False))]:
            with self.subTest(index=index, change=change):
                self.assertRaises(ValueError, ASM._field_read, dict(self.layout['fields'][index], **change))

    def test_int_sam_local_cannot_alias_receiver_or_reference(self):
        p = dict(sam_arguments=['I', 'Ljava/lang/String;'], instantiated_arguments=['I', 'Ljava/lang/String;'])
        self.assertEqual(ASM._int_argument(p, 1, 'dest'), ' mov eax,DWORD PTR [r12+8]\n mov dest,rax\n')
        for index in [0, True, 2, 3, -1]:
            self.assertRaises(ValueError, ASM._int_argument, p, index, 'dest')
        p['instantiated_arguments'][0] = 'Z'
        self.assertRaises(ValueError, ASM._int_argument, p, 1, 'dest')

    def test_source_rule_cannot_admit_transformed_or_sensitive_targets(self):
        for target, change in [(self.p['host']['origin'], dict(transformed=True)),
                               (self.p['private_access']['lookup_host'], dict(access=0x200)),
                               (self.p['ordinary_target'], dict(CallerSensitive=True)),
                               (self.p['ordinary_target'], dict(signature_polymorphic=True)),
                               (self.p['implementation'], dict(reference_kind=7))]:
            with self.subTest(change=change), patch.dict(target, change):
                self.assertFalse(M.domain(self.p))
                self.assertRaises(ValueError, CAP._runtime, self.p)


if __name__ == '__main__':
    unittest.main()
