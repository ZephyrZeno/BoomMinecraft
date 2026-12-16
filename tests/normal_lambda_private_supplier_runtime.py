"""Exercise the REF7 metadata path independently of a game installation."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

import normal_lambda_supplier_linked_source as linked
import original_captured_supplier_source as fixtures


path = Path(__file__).resolve().parents[1] / 'scripts' / 'normal-lambda-private-supplier-runtime.py'
spec = importlib.util.spec_from_file_location('private_supplier_runtime_tests', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Runtime(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.CapturedSupplier()
        fixture.setUp()
        host = fixture.host.cls
        origin = host['origin']
        origin['source_id'] = 'fixture'
        proof = dict(CallerSensitive=False, signature_polymorphic=False, class_sha256=origin['sha256'])
        self.plan = fixture.plan
        self.plan['implementation_member'].update(access=2, loader='bootstrap', source_id='fixture')
        self.plan.update(host=dict(class_id=0, name=host['name'], origin=origin),
                         bootstrap_member=dict(class_id=12), implementation_arguments=['Lp/Host;'],
                         ordinary_target=proof, private_access=dict(
                             mode='original_lookup_host_hidden_nestmate_own_private', lookup_host=host,
                             declaring_Class=origin, target_method=11, ordinary_target=proof,
                             private_method_non_overridable=True, hidden_nestmate=True, STRONG=True,
                             raw_NestHost_invented=False),
                         invocation=dict(reference_kind=7, normalized_reference_kind=5, opcode=182,
                                         exact_original_normal_member_entry_required=True,
                                         virtual_override_selection_required=False,
                                         direct_declared_Java_body_required=False,
                                         declaring_owner_initialization_requested=False,
                                         receiver_source='capture0'))

    def test_preserve_original_kind_and_normalize_call(self):
        before = deepcopy(self.plan)
        self.assertTrue(M.check(self.plan))
        blob, _ = M.SOURCE.generate(self.plan)
        self.assertTrue(M.semantics(blob, self.plan)['verified'])
        self.assertEqual(self.plan, before)

    def test_isolated_from_public_and_static_rules(self):
        self.assertTrue(M.PROFILE.domain(self.plan))
        self.assertFalse(M.MIXED.domain(self.plan))
        self.assertEqual(M.PROFILE.rule_counts([dict(contract=self.plan)]), {'own_private_REF7': 1})

    def test_original_handle_cannot_be_relabelled(self):
        self.plan['implementation']['reference_kind'] = 5
        self.assertRaises(ValueError, M.check, self.plan)

    def test_private_only(self):
        self.plan['implementation_member']['access'] = 1
        self.assertRaises(ValueError, M.check, self.plan)

    def test_no_special_super_call(self):
        self.plan['implementation_member']['owner'] = 'p/Super'
        self.assertRaises(ValueError, M.check, self.plan)

    def test_no_receiver_substitution(self):
        self.plan['invocation']['receiver_source'] = 'SAM0'
        self.assertRaises(ValueError, M.check, self.plan)

    def test_exact_reference_layout(self):
        self.plan['capture_layout']['reference_prefix'] = 0
        self.assertRaises(ValueError, M.check, self.plan)

    def test_no_return_adaptation(self):
        self.plan['instantiated_result'] = 'Ljava/lang/Object;'
        self.assertRaises(ValueError, M.check, self.plan)

    def test_no_invocation_of_override(self):
        self.plan['invocation']['virtual_override_selection_required'] = True
        self.assertRaises(ValueError, M.check, self.plan)

    def private_dispatch(self):
        fixture = linked.LinkedSupplierTests()
        fixture.setUp()
        self.plan['interface']['class_id'] = 2
        fixture.g['contract'] = self.plan
        fixture.normal['per_record']['5']['host_type_id'] = self.plan['host']['class_id']
        for row in fixture.inherited:
            row.update(host=self.plan['host']['class_id'], CP=self.plan['constant'])
        return linked.L.project_private(fixture.g, fixture.normal, fixture.changes, fixture.inherited,
                                        fixture.selection, fixture.before, fixture.after)

    def test_dispatch_uses_a_reference_without_boxing(self):
        plan = self.private_dispatch()
        self.assertEqual(set(plan['entries']), {self.plan['binding_label'], 'boom_m11', 'boom_m11_body',
                                                'boom_m15', 'boom_m16'})
        image = linked.Image(plan)
        self.assertEqual(len(linked.L.verify(image, image.symbols, plan)), 3)

    def test_dispatch_rejects_a_boxing_helper(self):
        self.plan['boxing_member'] = dict(method=12)
        self.assertRaises(ValueError, self.private_dispatch)

    def test_only_get_calls_the_lazy_implementation(self):
        blob, model = M.SOURCE.generate(self.plan)
        raw = M.C.I.Source(blob)
        methods = [dict(name=m['name'], descriptor=m['descriptor'], id=i + 20,
                        code_length=len(raw.code(m)['bytes']), code_sha256=sha256(raw.code(m)['bytes']).hexdigest())
                   for i, m in enumerate(raw.methods)]
        fields = [dict(self.plan['capture_layout']['fields'][0], id=4)]
        layout = dict(abi=2, payload_bytes=8, reference_prefix=1, fields=fields)
        with TemporaryDirectory() as folder:
            file = Path(folder) / 'Supplier.class'
            file.write_bytes(blob)
            record = dict(type_id=13, type=dict(parent_component=1, ancestors=[1]),
                          object_constructor=dict(method=2), contract=self.plan, methods=methods,
                          layout=layout, class_file=dict(path=str(file), digest=dict(
                              size=model['size'], sha256=model['sha256'])))
            ids = {'Lp/Host;': 0, 'Ljava/lang/Object;': 1, 'Ljava/lang/String;': 3}
            sources = SimpleNamespace(types={1: dict(kind=1)}, ty=lambda loader, desc: dict(id=ids[desc]))
            code, proof = M.ASM.private_body(record, sources)
            self.assertEqual(code.count(' call boom_m11\n'), 1)
            self.assertIn(' call boom_m11\n', code.split('boom_m22_body PROC FRAME')[1].split('boom_m22_body ENDP')[0])
            self.assertIn('jmp boom_m21\n', code)
            self.assertTrue(proof['receiver_null_guard_after_casts_at_actual_invocation_PC'])
            self.assertEqual(proof['target_original_normal_entry'], 'boom_m11')
