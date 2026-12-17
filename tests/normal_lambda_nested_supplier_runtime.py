"""Mixed Supplier lowering and exact staging of original invokedynamic bindings."""
from copy import deepcopy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import unittest

import normal_lambda_long_supplier_source as boxed
import normal_lambda_private_supplier_runtime as private


spec = spec_from_file_location('mixed_supplier_test', Path(__file__).resolve().parents[1]
                               / 'scripts' / 'normal-lambda-nested-supplier-runtime.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


def reference():
    plan = boxed.contract()
    del plan['boxing_member'], plan['ordinary_boxing_target']
    plan.update(rule=M.C.RULE, implementation_result=plan['instantiated_result'])
    for key in ('implementation', 'implementation_member'):
        plan[key]['descriptor'] = plan['instantiated_descriptor']
    return plan


class SupplierProfile(unittest.TestCase):
    def test_three_modes_in_one_private_profile(self):
        fixture = private.Runtime()
        fixture.setUp()
        plans = [fixture.plan, reference(), boxed.contract()]
        self.assertEqual(M.rule_counts([dict(contract=p) for p in plans]),
                         dict(own_private_REF7=1, static_reference=1, static_boxed_long=1))
        self.assertIs(M._runtime(plans[0]), M.CAPTURED.PROFILE.PRIVATE)
        for plan in plans[1:]:
            self.assertIs(M._runtime(plan), M.LONG.R.STATIC)
        self.assertIsNot(M.PROFILE, M.M)
        self.assertFalse(M.M.domain(plans[-1]))

    def test_no_implicit_adaptations(self):
        for key, value in (('rule', 'unverified'), ('sam_name', 'run'), ('captures', ['Lp/Host;']),
                           ('instantiated_result', 'Ljava/lang/Object;'), ('implementation_arguments', ['I'])):
            with self.subTest(key=key):
                self.assertRaises(ValueError, M.check, dict(reference(), **{key: value}))
        plan = boxed.contract()
        plan['boxing_member']['name'] = 'wrong'
        self.assertRaises(ValueError, M.check, plan)

    def test_foreign_implementation(self):
        plan = reference()
        plan['implementation_member']['class_id'] += 1
        self.assertRaises(ValueError, M.check, plan)

    def test_reject_non_factory_constants_and_wrong_argument_tags(self):
        raw = SimpleNamespace(cp=[None, (18, (0, 0)), (16, 0), (15, 0)], bootstraps=[(3, [2, 2, 3])])
        sources = SimpleNamespace(raw=lambda _: raw)
        for cp in (True, -1, 0, 1, 3, 4):
            self.assertRaises(ValueError, M.site, sources, {}, cp)


class Staging(unittest.TestCase):
    def setUp(self):
        code = bytes.fromhex('ba00070000 57 b1')
        digest = sha256(code).hexdigest()
        plan = boxed.contract()
        plan['host']['origin'] = dict(sha256=boxed.SHA)
        plan.update(binding_label='boom_batch_call_3_7_186',
                    bootstrap=dict(owner=M.C.BOOTSTRAP, name='metafactory', descriptor=M.C.DESCRIPTOR),
                    source_instruction=dict(method=12, name='read', descriptor='()V', pc=0, code_sha256=digest))
        blob = M.STATIC.generated_class(plan)
        self.factory = dict(contract=plan, generated_size=len(blob), generated_sha256=sha256(blob).hexdigest(),
                            installed=False, observed=False)
        binding = dict(label=plan['binding_label'], kind='invokedynamic', caller_class=3, caller_method=12,
                       constant=7, opcode=186, resolved_method=None, descriptor=plan['factory_descriptor'],
                       implemented=False, protocol=M.C.BOOTSTRAP + '.metafactory' + M.C.DESCRIPTOR)
        self.method = dict(UID=12, Class=3, Class_SHA256=boxed.SHA, Code_hex=code.hex(), Code_SHA256=digest,
                           name='read', descriptor='()V', bindings=[binding])
        self.frontier = dict(symbol=plan['binding_label'], kind='invokedynamic', binding=deepcopy(binding),
                             class_id=3, source_sha256=boxed.SHA)

    def stage(self):
        return M.partition([self.frontier], [self.method], [self.factory])

    def test_preserve_other_dependencies_and_keep_unlinked(self):
        other = dict(symbol='boom_m81', kind='invokestatic')
        args = ([other, self.frontier], [self.method], [self.factory])
        before = deepcopy(args)
        result = M.partition(*args)
        self.assertEqual(before, args)
        self.assertFalse(result['link_ready'])
        self.assertEqual(result['remaining'], [other])
        self.assertEqual(result['staged'], [dict(frontier=self.frontier, required_symbol=self.frontier['symbol'],
                                                 generated_sha256=self.factory['generated_sha256'])])

    def test_missing_and_duplicate_rejected(self):
        inputs = [[self.frontier], [self.method], [self.factory]]
        for index in range(3):
            for count in (0, 2):
                if index == 2 and count == 0:
                    continue
                args = inputs.copy()
                args[index] = args[index] * count
                self.assertRaises(ValueError, M.partition, *args)
        self.assertEqual(M.partition([self.frontier], [self.method], [])['remaining'], [self.frontier])

    def test_reject_changed_class_or_evidence(self):
        for key, value in (('generated_sha256', '0' * 64), ('generated_size', 0),
                           ('installed', True), ('observed', True)):
            with self.subTest(key=key):
                self.assertRaises(ValueError, M.partition, [self.frontier], [self.method],
                                  [dict(self.factory, **{key: value})])

    def test_instruction_must_be_at_the_recorded_offset(self):
        self.factory['contract']['source_instruction']['pc'] = 1
        self.assertRaises(ValueError, self.stage)

    def test_constant_and_reserved_bytes_must_match_even_with_consistent_hash(self):
        for code in (bytes.fromhex('ba00080000 57 b1'), bytes.fromhex('ba00070001 57 b1')):
            self.method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest())
            self.factory['contract']['source_instruction']['code_sha256'] = self.method['Code_SHA256']
            self.assertRaises(ValueError, self.stage)

    def test_binding_and_origin_must_match_independently(self):
        for record, key, value in ((self.method, 'Class_SHA256', 'e' * 64), (self.method, 'name', 'other'),
                                   (self.frontier, 'source_sha256', 'b' * 64), (self.frontier, 'class_id', 4),
                                   (self.frontier['binding'], 'implemented', True),
                                   (self.method['bindings'][0], 'protocol', 'wrong')):
            with self.subTest(key=key):
                old = record[key]
                record[key] = value
                self.assertRaises(ValueError, self.stage)
                record[key] = old


if __name__ == '__main__':
    unittest.main()
