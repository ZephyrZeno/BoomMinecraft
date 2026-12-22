"""Private scalar callbacks keep Java local slots separate from heap offsets."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from management_library import load
import normal_lambda_bound_private as bound


M = load('original-private-scalar-targets')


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
        for types in [('Z',), ('D',), ('F', 'I'), ()]:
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


if __name__ == '__main__':
    unittest.main()
