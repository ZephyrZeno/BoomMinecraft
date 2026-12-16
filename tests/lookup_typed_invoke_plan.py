"""Check automatic invokeBasic planning for qualified bound and composed entries."""
import copy
import unittest

from lookup_field_flow_linked import load


API = load('lookup-typed-invoke-plan')


def program():
    sites = [dict(constant=28, invocation_descriptor='(Ljava/lang/Object;D)V', invoke_PCs=[36]),
             dict(constant=22, invocation_descriptor='(Ljava/lang/Object;)Ljava/lang/Object;', invoke_PCs=[17])]
    ops = [dict(pc=pc, opcode=op, operand=dict(Constant=cp))
           for pc, op, cp in [(6, 180, 16), (17, 182, 22), (23, 180, 25), (36, 182, 28)]]
    return dict(verified=True, invoke_declaration=dict(holder=4941, declared_slot=4, declaration_uid=46746),
                entry_shape=dict(program=ops, invoke_sites=sites, invoke_PCs=[17, 36]))


class InvokePlan(unittest.TestCase):
    def setUp(self):
        self.proof = program()
        self.shape = self.proof['entry_shape']
        self.source = dict(path='original.json')

    def build(self, caller=600):
        return API.plan(self.proof, caller, self.source)

    def test_first_use_order_and_wide_argument_counts(self):
        before = copy.deepcopy(self.proof)
        first, second = self.build()
        self.assertEqual(before, self.proof)
        self.assertEqual(first[2]['constant'], 22)
        self.assertEqual(first[2]['return_type_id'], 4591)
        witness, binding, site = second
        self.assertEqual(witness['original_source'], self.source)
        self.assertEqual(witness['source_PC_occurrences'], [36])
        self.assertEqual(binding['kind'], 'SignaturePolymorphic')
        self.assertEqual(binding['label'], site['label'])
        self.assertEqual(site['raw_parameter_type_ids'], [4941, 4591, 109943])
        self.assertEqual((site['raw_argument_count'], site['user_argument_count']), (3, 2))
        self.assertEqual(site['return_type_id'], 109944)

    def test_repeated_constant_has_one_binding_and_all_pcs(self):
        self.shape['program'].append(dict(pc=39, opcode=182, operand=dict(Constant=22)))
        self.shape['invoke_PCs'].append(39)
        self.shape['invoke_sites'][1]['invoke_PCs'].append(39)
        first, second = self.build()
        self.assertEqual(first[0]['source_PC_occurrences'], [17, 39])
        self.assertEqual([r['PC'] for r in first[2]['occurrences']], [17, 39])
        self.assertEqual(second[0]['source_PC_occurrences'], [36])

    def test_same_constant_in_two_callers_has_independent_labels(self):
        for a, b in zip(self.build(), self.build(601), strict=True):
            self.assertNotEqual(a[1]['label'], b[1]['label'])
            self.assertEqual(b[0]['label'], b[2]['label'])

    def test_no_user_arguments_still_passes_receiver(self):
        self.shape['invoke_sites'][0]['invocation_descriptor'] = '()D'
        site = self.build()[1][2]
        self.assertEqual(site['raw_parameter_type_ids'], [4941])
        self.assertEqual(site['user_parameter_type_ids'], [])
        self.assertEqual(site['return_type_id'], 109943)

    def test_unqualified_or_wrong_declaration(self):
        self.proof['verified'] = False
        with self.assertRaises(ValueError):
            self.build()
        self.proof['verified'] = True
        self.proof['invoke_declaration']['declaration_uid'] += 1
        with self.assertRaises(ValueError):
            self.build()

    def test_wrong_caller(self):
        for caller in (True, 0, -1, 1 << 32):
            with self.subTest(caller=caller), self.assertRaises(ValueError):
                self.build(caller)

    def test_swapped_or_missing_site(self):
        self.shape['invoke_sites'][0]['invoke_PCs'] = [17]
        with self.assertRaises(ValueError):
            self.build()
        self.shape['invoke_sites'].pop(0)
        with self.assertRaises(ValueError):
            self.build()

    def test_duplicated_descriptor_row(self):
        self.shape['invoke_sites'].append(self.shape['invoke_sites'][0])
        with self.assertRaises(ValueError):
            self.build()

    def test_nonmonotone_instruction_positions(self):
        self.shape['program'][-1]['pc'] = 17
        self.shape['invoke_PCs'][-1] = 17
        self.shape['invoke_sites'][0]['invoke_PCs'] = [17]
        with self.assertRaises(ValueError):
            self.build()

    def test_separate_type_domain_required(self):
        self.shape['invoke_sites'][0]['invocation_descriptor'] = '(J)V'
        with self.assertRaises(ValueError):
            self.build()


if __name__ == '__main__':
    unittest.main()
