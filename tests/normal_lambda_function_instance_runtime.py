"""Win64 assembly and metadata admission of an unbound Guava Function."""
from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from management_library import load
import normal_lambda_function_instance_source as fixtures


L = load('normal-lambda-function-instance-runtime')


class UnboundFunction(unittest.TestCase):
    def setUp(self):
        case = fixtures.FunctionInterface()
        self.addCleanup(case.doCleanups)
        with patch.object(fixtures, 'L', L.SOURCE):
            case.setUp()
        self.sources = case.sources
        for method in self.sources.files[4].methods:
            method['access'] = 9
        self.sources.files[5].access = self.sources.classes[5]['access']
        ordinary = dict(CallerSensitive=False, signature_polymorphic=False, class_sha256='5' * 64)
        checks = patch.dict(L.SOURCE._instance.__globals__, ordinary_instance_target=lambda *args: ordinary)
        checks.start()
        self.addCleanup(checks.stop)
        self.plan = L.site(self.sources, case.host, 1)
        self.record = dict(contract=self.plan, type_id=80, class_id=80, object_constructor=dict(
            class_id=1, class_sha256='1' * 64), layout=L.capture_layout(self.plan))
        self.record['methods'] = [
            dict(class_id=80, id=90+i, name=name, descriptor=desc)
            for i, (name, desc) in enumerate([('<init>', '()V'), ('$capture', self.plan['factory_descriptor']),
                                              ('apply', self.plan['sam_descriptor'])])]
        self.normal = dict(per_record={'80': dict(host_type_id=4, interface_type_id=3, type_ids={
            'Ljava/lang/Object;': 1, 'LImpl;': 7, 'LValue;': 5})}, original_array_types=[],
            original_classes=[dict(name=name, type_id=i) for i, name in ((1, 'java/lang/Object'),
                                                                        (7, 'Impl'), (5, 'Value'))])
        self.bindings = {self.plan['generated_name']: 80, 'java/lang/Object': 1, 'Value': 5, 'Impl': 7,
                         L.SOURCE.FUNCTION.FUNCTION: 3}
        self.old = dict(type_capacity=80, method_capacity=90, field_capacity=42)
        self.new = dict(old_type_capacity=80, old_method_capacity=90, old_field_capacity=42,
                        type_capacity=81, method_capacity=93, field_capacity=42, new_capture_fields=0,
                        new_reference_fields=0, new_scalar_fields=0)
        self.label = 'boom_batch_call_4_10_185'
        self.dispatch = dict(label=self.label, caller_class=4, constant=10, opcode=185, diagnostic=None,
                             descriptor='()Ljava/lang/Object;', resolved_method=50, table=3, dispatch=dict(
                                 symbolic_owner=5, receiver_constraint=5, resolved_owner=5, interface=True))
        self.table = dict(id=3, resolved_method=50, rows=[dict(receiver=7, target=70, error=0)])
        self.selection = dict(selected_dispatch_sites={self.label: self.dispatch},
                              selected_dispatch_tables={'3': self.table}, selected_methods={},
                              selected_function_sha256={self.label: '9' * 64})
        self.select(40)
        self.index = SimpleNamespace(site=lambda label: deepcopy(self.dispatch),
                                     table=lambda key: deepcopy(self.table))

    def select(self, uid):
        row, = [r for r in L.instructions(self.plan) if r['method'] == uid]
        self.selection['selected_methods'][str(uid)] = dict(
            class_id=4, name=row['name'], descriptor=row['descriptor'],
            code_sha256=row['code_sha256'], source_sha256='4' * 64)
        for suffix in ('', '_body'):
            self.selection['selected_function_sha256'][f'boom_m{uid}{suffix}'] = '7' * 64

    def route(self, symbols=None):
        with patch.object(L.ASM, 'dispatch_reader', return_value=self.index):
            return L.binding(self.sources, self.plan, self.selection, {self.label} if symbols is None else symbols)

    def validate_metadata(self):
        self.plan['reference_loader_constraints'] = [
            dict(descriptor=d, host_type_id=i, declaring_loader_type_id=i)
            for d, i in [('LValue;', 5), ('Ljava/lang/Object;', 1)]]
        return L.check_bindings(self.record, self.bindings, self.normal)

    def test_dispatch_without_abstract_code(self):
        recipe = self.route()
        self.assertEqual(recipe['kind'], 'ordinary-original-dispatch')
        self.assertEqual(recipe['ordinary_dispatch']['table'], self.table)
        self.assertFalse(recipe['direct_declaration_body'] or recipe['declaring_owner_initialized'])
        code = L.ASM.call_source(self.record, recipe)
        self.assertIn(' call ' + self.label + '\n', code)
        self.assertIn(' jne lambda_m92_throw\n', code)
        self.assertNotIn('boom_m50', code)

    def test_missing_interface_cannot_use_declared_body(self):
        self.assertRaises(L.ASM.A.MissingDispatch, self.route, {'boom_m50'})

    def test_constraint_must_identify_declaring_interface(self):
        self.dispatch['dispatch']['receiver_constraint'] = 7
        self.assertRaises(L.ASM.A.MissingDispatch, self.route)

    def test_different_receiver_table(self):
        self.index.table = lambda key: dict(self.table, rows=[])
        self.assertRaisesRegex(ValueError, 'receiver pruning', self.route)

    def test_every_original_call_is_recorded(self):
        result = L.selected_callers(self.sources, self.plan, self.selection)
        self.assertEqual([r['original_method_selected'] for r in result], [True, False])
        self.select(41)
        result = L.selected_callers(self.sources, self.plan, self.selection)
        self.assertTrue(all(r['original_method_selected'] for r in result))

    def test_orphan_caller_body(self):
        self.selection['selected_function_sha256']['boom_m41_body'] = 'b' * 64
        self.assertRaisesRegex(ValueError, 'Unselected', L.selected_callers, self.sources, self.plan, self.selection)

    def test_factory_has_no_selected_caller(self):
        self.selection.update(selected_methods={}, selected_function_sha256={})
        self.assertRaisesRegex(ValueError, 'No selected', L.selected_callers, self.sources, self.plan, self.selection)

    def test_missing_shared_origin(self):
        self.plan['source_instructions'].pop()
        self.assertRaisesRegex(ValueError, 'contract changed', L.verify_contract, self.sources, self.plan)

    def test_duplicate_instruction_identity(self):
        self.plan['source_instructions'].append(self.plan['source_instruction'])
        self.assertRaisesRegex(ValueError, 'duplicate', L.instructions, self.plan)

    def test_normal_namespace_and_rule_counts(self):
        self.assertEqual(L.check_tail([self.record], self.old, self.new), [80])
        self.assertEqual(L.PROFILE.rule_counts([self.record]), {'interface_function': 1})
        self.assertEqual(L.F.instruction_origin(self.plan)['host_instructions'], self.plan['source_instructions'])
        self.assertIsNot(L.PROFILE.rule_counts, L.M.rule_counts)

    def test_changed_sam_id(self):
        self.record['methods'][2]['id'] += 1
        self.assertRaisesRegex(ValueError, 'method range', L.check_tail, [self.record], self.old, self.new)

    def test_capture_field_not_permitted(self):
        self.record['layout']['payload_bytes'] = 8
        self.assertRaisesRegex(ValueError, 'capture layout', L.check_tail, [self.record], self.old, self.new)

    def test_different_interface_and_cast_types(self):
        self.assertEqual(self.validate_metadata(), self.bindings)

    def test_changed_loader_domain(self):
        self.validate_metadata()
        self.plan['reference_loader_constraints'][0]['declaring_loader_type_id'] = 7
        self.assertRaisesRegex(ValueError, 'loader constraint', L.check_bindings,
                               self.record, self.bindings, self.normal)

    def test_missing_concrete_receiver(self):
        self.normal['original_classes'].pop(1)
        self.assertRaisesRegex(ValueError, 'cast type', self.validate_metadata)

    def test_invalid_receiver_type(self):
        self.normal['per_record']['80']['type_ids']['LValue;'] = 7
        self.assertRaisesRegex(ValueError, 'declaring interface', self.validate_metadata)

    def test_generated_sam_semantics(self):
        blob = L.generated_class(self.plan)
        self.assertEqual(L.semantics(blob, self.plan)['invocation_opcode'], 185)
        self.assertRaisesRegex(ValueError, 'class changed', L.semantics, blob[:-1], self.plan)


if __name__ == '__main__':
    unittest.main()
