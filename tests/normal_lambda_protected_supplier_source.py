"""Check class identity, access and emitted bytecode for a protected Supplier."""
import copy
import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / 'scripts/normal-lambda-protected-supplier-source.py'
spec = importlib.util.spec_from_file_location('protected_supplier_test', path)
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class ProtectedSupplierTests(unittest.TestCase):
    def setUp(self):
        origin = dict(loader='application', source_id='lib.jar', sha256='d' * 64)
        self.host = dict(name='p/Base', id=3, access=0x421, origin=origin)
        self.interface = dict(name=F.SUPPLIER, origin=dict(loader='bootstrap', source_id='jdk:java.base'))
        target = dict(owner='p/Base', name='make', descriptor='()Lp/Result;')
        member = dict(target, method=9, access=0x404, code_sha256=None, class_id=3,
                      class_sha256=origin['sha256'], loader=origin['loader'], source_id=origin['source_id'])
        self.plan = dict(
            rule=F.RULE, access_proof=F.ACCESS, host=dict(name='p/Base', class_id=3, origin=origin),
            constant=7, generated_name='p/Base$$BoomNormalLambda$0007', interface=dict(name=F.SUPPLIER),
            implementation_member=member, implementation=dict(target, reference_kind=5, interface=False),
            factory_descriptor='(Lp/Base;)Ljava/util/function/Supplier;', captures=['Lp/Base;'],
            sam_name='get', sam_descriptor=F.GET, sam_result='Ljava/lang/Object;', sam_arguments=[],
            instantiated_descriptor=target['descriptor'], instantiated_result='Lp/Result;',
            instantiated_arguments=[], implementation_result='Lp/Result;', implementation_arguments=['Lp/Base;'],
            invocation=dict(reference_kind=5, opcode=182, receiver_source='capture0', declared_arguments=[],
                            effective_arguments=['Lp/Base;'], declaring_owner_initialization_requested=False,
                            direct_declared_Java_body_required=False))

    def test_original_protected_abstract_declaration(self):
        F.check_declaration(self.host, self.host, self.plan['implementation_member'], self.interface)

    def long_plan(self, concrete=False):
        plan = copy.deepcopy(self.plan)
        plan.update(rule=F.BOX_RULE, implementation_result='J', instantiated_result='Ljava/lang/Long;',
                    instantiated_descriptor='()Ljava/lang/Long;',
                    boxing_member=dict(name='valueOf', descriptor=F.BOX, owner=F.LONG, class_id=6,
                                       method=17, access=9, loader='bootstrap', source_id='jdk:java.base',
                                       class_sha256='e' * 64, code_sha256='f' * 64),
                    ordinary_boxing_target=dict(CallerSensitive=False, signature_polymorphic=False,
                                                class_sha256='e' * 64))
        plan['implementation']['descriptor'] = plan['implementation_member']['descriptor'] = '()J'
        if concrete:
            plan['implementation_member'].update(access=4, code_sha256='a' * 64)
        return plan

    def test_boxed_virtual_result_calls_original_static_value_of(self):
        for concrete in (False, True):
            plan = self.long_plan(concrete)
            F.check_declaration(self.host, self.host, plan['implementation_member'], self.interface)
            raw = F.F.I.Source(F.generated_class(plan))
            ops = list(F.F.I.stream(raw.code(raw.methods[2])['bytes']))
            self.assertEqual([(o['pc'], o['opcode']) for o in ops],
                             [(0, 42), (1, 180), (4, 182), (7, 184), (10, 176)])
            self.assertEqual(raw.member(ops[3]['operand']['Constant']),
                             dict(owner='java/lang/Long', name='valueOf', descriptor=F.BOX, interface=False))

    def test_boxing_rejects_other_owners_access_and_inexact_descriptors(self):
        plan = self.long_plan()
        for changes in (dict(name='other'), dict(loader='application'), dict(owner='p/Long'),
                        dict(descriptor='(I)Ljava/lang/Long;'), dict(source_id='app.jar'),
                        dict(class_sha256='f' * 64), dict(code_sha256=None), dict(access=1), dict(access=0x109)):
            with self.assertRaises(ValueError):
                F.generated_class(dict(plan, boxing_member=dict(plan['boxing_member'], **changes)))
        for changes in (dict(rule=F.RULE), dict(instantiated_result='Ljava/lang/Object;'),
                        dict(implementation_result='D'), dict(boxing_member=None)):
            with self.assertRaises(ValueError):
                F.generated_class(dict(plan, **changes))

    def test_virtual_array_results_keep_the_exact_component_type(self):
        for result in ('[J', '[[J', '[Ljava/lang/String;', '[V', '[', '[' * 256 + 'J'):
            plan = copy.deepcopy(self.plan)
            plan['implementation_result'] = plan['instantiated_result'] = result
            plan['instantiated_descriptor'] = '()' + result
            plan['implementation']['descriptor'] = plan['implementation_member']['descriptor'] = '()' + result
            if result in ('[V', '[') or len(result) > 256:
                with self.assertRaises(ValueError):
                    F.generated_class(plan)
                continue
            raw = F.F.I.Source(F.generated_class(plan))
            ops = list(F.F.I.stream(raw.code(raw.methods[2])['bytes']))
            self.assertEqual([o['opcode'] for o in ops], [42, 180, 182, 176])
            self.assertEqual(raw.member(ops[2]['operand']['Constant'])['descriptor'], '()' + result)
            with self.assertRaises(ValueError):
                F.generated_class(dict(plan, instantiated_result='[I', instantiated_descriptor='()[I'))

    def test_wrong_host_loader_module_or_supplier(self):
        m = self.plan['implementation_member']
        foreign = dict(self.host['origin'], loader='other')
        for owner, itf in [(dict(self.host, id=10), self.interface),
                           (dict(self.host, origin=foreign), self.interface),
                           (self.host, dict(self.interface, origin=foreign)),
                           (self.host, dict(self.interface, name='p/Supplier')),
                           (self.host, dict(self.interface, origin=dict(self.interface['origin'], generated=True)))]:
            with self.assertRaises(ValueError):
                F.check_declaration(self.host, owner, m, itf)
        for access in (0x21, 0x601, 0x411, 0x400):
            host = dict(self.host, access=access)
            with self.assertRaises(ValueError):
                F.check_declaration(host, host, m, self.interface)

    def test_refuse_concrete_static_private_native_and_foreign_members(self):
        for changes in ([dict(access=a) for a in (4, 0x40c, 0x402, 0x504, 0x401)] +
                        [dict(code_sha256='a' * 64), dict(source_id='other.jar'), dict(class_sha256='b' * 64),
                         dict(loader='other'), dict(owner='p/Other'), dict(class_id=10)]):
            plan = dict(self.plan, implementation_member=dict(self.plan['implementation_member'], **changes))
            with self.assertRaises(ValueError):
                F.check_declaration(self.host, self.host, plan['implementation_member'], self.interface)
            with self.assertRaises(ValueError):
                F.generated_class(plan)

    def test_class_reads_capture_then_dispatches_virtually(self):
        blob = F.generated_class(self.plan)
        self.assertEqual(blob, F.generated_class(copy.deepcopy(self.plan)))
        raw = F.F.I.Source(blob)
        self.assertEqual(raw.name, self.plan['generated_name'])
        self.assertEqual(raw.interfaces, [F.SUPPLIER])
        self.assertEqual([(m['name'], m['descriptor']) for m in raw.methods],
                         [('<init>', '(Lp/Base;)V'), ('$capture', self.plan['factory_descriptor']), ('get', F.GET)])
        ops = list(F.F.I.stream(raw.code(raw.methods[2])['bytes']))
        self.assertEqual([(o['pc'], o['opcode']) for o in ops], [(0, 42), (1, 180), (4, 182), (7, 176)])
        self.assertEqual(raw.member(ops[1]['operand']['Constant']),
                         dict(owner=raw.name, name='c0', descriptor='Lp/Base;'))
        self.assertEqual(raw.member(ops[2]['operand']['Constant']),
                         dict(owner='p/Base', name='make', descriptor='()Lp/Result;', interface=False))

    def test_reject_changed_factory_signature_or_return_type(self):
        for key, bad in [('rule', F.F.RULE), ('access_proof', 'public'), ('generated_name', 'q/Injected'),
                         ('captures', []), ('captures', ['Lp/Other;']), ('sam_arguments', ['I']),
                         ('sam_name', 'apply'), ('sam_descriptor', '()V'), ('instantiated_result', 'I'),
                         ('factory_descriptor', '()Ljava/util/function/Supplier;'),
                         ('instantiated_descriptor', '()Ljava/lang/Object;')]:
            with self.assertRaises(ValueError):
                F.generated_class(dict(self.plan, **{key: bad}))

    def test_no_direct_dispatch_or_receiver_substitution(self):
        for field, changes in [('invocation', dict(opcode=183)), ('invocation', dict(receiver_source='SAM0')),
                               ('invocation', dict(direct_declared_Java_body_required=True)),
                               ('implementation', dict(reference_kind=6)), ('implementation', dict(interface=True)),
                               ('implementation', dict(owner='p/Child')), ('implementation', dict(name='other'))]:
            with self.assertRaises(ValueError):
                F.generated_class(dict(self.plan, **{field: dict(self.plan[field], **changes)}))


if __name__ == '__main__':
    unittest.main()
