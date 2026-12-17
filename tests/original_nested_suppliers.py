"""Follow private Supplier factories into original Code and validate nested targets."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest
from unittest.mock import patch

import original_captured_supplier_source as captured


def load(name):
    spec = spec_from_file_location(name, Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = load('original-nested-suppliers')
AUTO = load('original-entry-auto-batch')


class Nested(unittest.TestCase):
    def setUp(self):
        fixture = captured.CapturedSupplier()
        fixture.setUp()
        self.host = fixture.host
        self.classes = fixture.classes
        self.selected, self.runs = fixture.selected, fixture.runs
        self.owner = dict(role='remaining-original-diagnostics')
        self.asm = fixture.asm
        self.outer = fixture.plan
        self.host.bodies[1] = bytes.fromhex('ba00090000 57 01 b0')
        digest = sha256(self.host.bodies[1]).hexdigest()
        self.outer['implementation_member']['code_sha256'] = digest
        self.method(12, 'query', '()Ljava/lang/String;', 10, '01 b0')
        self.method(13, '<clinit>', '()V', 8, 'b1')
        self.sites = {8: self.outer['factory_descriptor'], 9: '()Ljava/util/function/Supplier;'}
        self.host.symbol = lambda cp: dict(InvokeDynamic=dict(
            name='get', descriptor=self.sites[cp], arguments=[1, 2, 3]))
        self.plan = dict(rule='normal-lambda-static-reference-v1', constant=9, binding_label='boom_batch_call_0_9_186', captures=[],
                         source_instruction=dict(method=11, name='read', descriptor='()Ljava/lang/String;',
                                                 pc=0, code_sha256=digest),
                         implementation=dict(reference_kind=6), implementation_member=self.member(2),
                         sam_descriptor='()Ljava/lang/Object;')
        for mock in (patch.object(AUTO, '_load', return_value=M),
                     patch.object(M.CAPTURED.PRIVATE, 'private_site', return_value=self.outer),
                     patch.object(M.STATIC.C, 'handle', return_value=dict(reference_kind=7)),
                     patch.object(M.STATIC, 'site', return_value=self.plan),
                     patch.object(M.STATIC, 'verify_contract', return_value=True),
                     patch.object(M.STATIC, 'generated_class', return_value=b'class'),
                     patch.object(M.STATIC, 'semantics', return_value={}),
                     patch.object(M.DISPATCH.V.I, '_cache', return_value={})):
            mock.start()
            self.addCleanup(mock.stop)

    def method(self, uid, name, descriptor, access, body):
        self.host.cls['method_ids'].append(uid)
        self.host.methods.append(dict(name=name, descriptor=descriptor, access=access))
        self.host.bodies.append(bytes.fromhex(body))

    def member(self, index):
        return dict(self.host.methods[index], method=self.host.cls['method_ids'][index], class_id=0,
                    owner=self.host.name, class_sha256=self.host.cls['origin']['sha256'],
                    code_sha256=sha256(self.host.bodies[index]).hexdigest())

    def lookup(self, loader, name):
        return self.host.cls if (loader, name) == ('bootstrap', 'p/Host') else None

    def raw(self, cls):
        self.assertEqual(cls, self.host.cls)
        return self.host

    def prepare(self, **options):
        return AUTO.prepare(self, self.selected, self.runs, self.owner, self.asm, self.raw, **options)

    def test_one_execution_site_with_lazy_dependencies(self):
        result = self.prepare()
        self.assertEqual(result['kind'], 'captured-supplier')
        self.assertEqual(result['stop'], M.CAPTURED.resolve(
            self, self.selected, self.runs, self.owner, self.asm))
        request = result['request']
        self.assertEqual(request['implementation_ids'], [11])
        self.assertEqual(request['host_initializers'], [13])
        self.assertEqual([r['method_id'] for r in request['compiler_requests']], [11, 12, 13])
        nested, = request['nested_factories']
        self.assertFalse(nested['observed'] or nested['installed'] or request['execution_inferred'])
        self.assertEqual(nested['generated_sha256'], sha256(b'class').hexdigest())
        M.STATIC.semantics.assert_called_once_with(b'class', self.plan)

    def test_boxing_body_is_a_dependency(self):
        self.host.methods[2]['descriptor'] = '()J'
        self.host.bodies[2] = bytes.fromhex('09 ad')
        self.plan.update(rule=M.STATIC.RULE, implementation_member=self.member(2))
        self.method(14, 'box', '(J)Ljava/lang/Long;', 9, '01 b0')
        self.plan['boxing_member'] = self.member(4)
        self.assertEqual(self.prepare()['request']['direct_method_ids'], [11, 12, 14, 13])
        self.selected['selected_methods']['14'] = self.host.selection(4)
        self.assertEqual(self.prepare()['request']['direct_method_ids'], [11, 12, 13])

    def test_already_selected_bodies_are_verified(self):
        self.selected['selected_methods'].update({'12': self.host.selection(2), '13': self.host.selection(3)})
        self.assertEqual(self.prepare()['request']['direct_method_ids'], [11])
        self.selected['selected_methods']['12']['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.prepare)

    def test_nested_instruction_and_target_must_match(self):
        for record, key, value in [(self.plan, 'constant', 7), (self.plan, 'captures', ['I']),
                                   (self.plan['implementation_member'], 'name', 'wrong'),
                                   (self.plan['source_instruction'], 'pc', 1),
                                   (self.plan['implementation_member'], 'code_sha256', 'f' * 64)]:
            with self.subTest(key=key), patch.dict(record, {key: value}):
                self.assertRaises(ValueError, self.prepare)

    def test_cross_run_conflict_and_budget(self):
        for invalid in (True, 0, 1, 2, 4097):
            with self.subTest(invalid=invalid):
                self.assertRaises(ValueError, self.prepare, max_methods=invalid)
        failures = self.runs['b']['observation']['class_failures']
        failures.update(failed=1, rows=[dict(kind=0xb001, class_id=4)])
        self.assertRaises(ValueError, self.prepare)

    def test_other_dynamic_calls_remain_pending(self):
        self.sites[9] = '()Lp/Function;'
        request = self.prepare()['request']
        self.assertEqual(request['nested_factories'], [])
        self.assertEqual(request['other_dynamic_calls'], request['calls'])
        self.assertEqual(request['direct_method_ids'], [11])

    def test_never_retry_malformed_generated_class_as_static(self):
        with patch.object(M.STATIC, 'semantics', side_effect=ValueError('generated class changed')), \
                patch.object(AUTO.LAMBDA, 'prepare', side_effect=AssertionError('unrelated route')):
            self.assertRaisesRegex(ValueError, 'generated class changed', self.prepare)

    def test_static_handle_with_same_argument_is_not_receiver_bound(self):
        with patch.object(M.STATIC.C, 'handle', return_value=dict(reference_kind=6)):
            self.assertFalse(M.receiver_bound(self, self.selected, self.runs['a']['observation']['original_Context']))
