"""Replay ordinary and dynamic call sites through the same batch entry point."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import original_entry_lambda_batch as lambdas
import original_entry_next_batch as entries
import original_int_getter_batch as getters
import original_release_batch as releases


spec = spec_from_file_location(
    'entry_auto', Path(__file__).resolve().parents[1] / 'scripts/original-entry-auto-batch.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class Routing(unittest.TestCase):
    def setUp(self):
        self.fx = lambdas.LambdaEntry()
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.owner = dict(role='remaining-original-diagnostics')
        self.runs = {tag: entries.run(tag, 0xb001, 54, []) for tag in 'abc'}

    def prepare(self, **options):
        with patch.object(M, 'LAMBDA', lambdas.M):
            return M.prepare(self.fx, self.fx.selection, self.runs, self.owner,
                             self.fx.text, self.fx.raw, **options)

    def test_static_lambda_uses_one_original_body_and_three_reports(self):
        with patch.object(M.ENTRY, 'prepare', side_effect=AssertionError('method route')):
            result = self.prepare()
        self.assertEqual(result['kind'], 'static-lambda')
        self.assertEqual(result['request']['implementation_ids'], [11])
        self.assertEqual(result['stop']['corroboration'], {k: 'entry-' + k for k in 'abc'})
        self.assertFalse(result['stop']['implementation_observed'])
        self.assertFalse(result['request']['factories_installed'])
        self.assertEqual([f['observed'] for f in result['stop']['factories']], [True, False])

    def test_different_image_or_execution(self):
        for key, value in [('actual_build', 'stale'), ('actual_PE', 'other'), ('execution', 'execution-a')]:
            with self.subTest(key=key), patch.dict(self.runs['b']['observation'], {key: value}):
                self.assertRaises(ValueError, self.prepare)

    def test_different_diagnostic_or_initializer_failure(self):
        self.runs['c'] = entries.run('c', 0xb001, 55, [])
        self.assertRaises(ValueError, self.prepare)
        self.runs['c'] = entries.run('c', 0xb001, 54, [dict(kind=0xb001, class_id=3)])
        self.assertRaises(ValueError, self.prepare)

    def test_missing_or_ambiguous_source_row(self):
        original = self.fx.text
        for changed in (original + lambdas.stub(54, 8), lambdas.stub(55, 9),
                        original.replace('54,3,0,10,8,186', '54,3,0,10,9,186')):
            with self.subTest(text=changed):
                self.fx.text = changed
                self.assertRaises(ValueError, self.prepare)

    def test_rejects_bad_bootstrap_without_retrying_as_method(self):
        with patch.object(lambdas.M.STATIC, 'site', side_effect=ValueError('bad bootstrap')), \
                patch.object(M.ENTRY, 'prepare', side_effect=AssertionError('method route')):
            self.assertRaisesRegex(ValueError, 'bad bootstrap', self.prepare)

    def test_honours_batch_limits(self):
        self.assertRaises(ValueError, self.prepare, max_methods=0)

    def test_original_method_uses_existing_resolver(self):
        fixture = entries.NextBatch()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        with patch.object(M.ENTRY.DIAG.BATCH.Q.V.I, '_cache', return_value={}):
            result = M.prepare(fixture.fx, fixture.fx.selection, fixture.runs, fixture.owner,
                               fixture.fx.text, lambda row: fixture.fx.blobs[row['id']])
        self.assertEqual(result['kind'], 'bytecode')
        self.assertEqual(result['request']['direct_method_ids'], [11])

    def test_runtime_context_does_not_read_a_method_row(self):
        runs = {'a': entries.run('a', 20, 0, [])}
        with patch.object(M.ENTRY, 'prepare', return_value='runtime') as resolver:
            self.assertEqual(M.prepare(self.fx, self.fx.selection, runs, self.owner, '', self.fx.raw), 'runtime')
            resolver.assert_called_once()


class GroupSelection(unittest.TestCase):
    def setUp(self):
        self.g = getters.Batch()
        self.g.setUp()
        self.addCleanup(self.g.doCleanups)
        self.g.set_reader(0, 'Z', 0xac)
        self.g.virtual_site(0)
        self.g.virtual_site(1)
        self.sources = SimpleNamespace(classes=self.g.classes, raw=lambda cls: self.g.reader)
        self.result = dict(kind='bytecode', request=self.g.req, stop=self.g.stop)

    def expand(self, limit=512):
        data = {x.name.encode(): x for x in (self.g.reader, self.g.caller)}
        with patch.object(M, '_load', return_value=getters.B), patch.object(
                getters.B.IR, 'Source', side_effect=data.__getitem__):
            return M._group_methods(self.sources, self.g.sel, self.result, lambda c: c['name'].encode(), limit)

    def test_boolean_reader_stays_first(self):
        plan = self.expand()
        self.assertEqual(plan['expansion'], 'field-reader')
        self.assertIs(plan['stop'], self.g.stop)
        self.assertIs(plan['initial_request'], self.g.req)
        self.assertEqual(plan['request']['direct_method_ids'], [20, 19])
        self.assertEqual(self.g.req['direct_method_ids'], [20])
        self.assertEqual(self.expand(1)['request']['direct_method_ids'], [20])

    def test_other_routes_remain_unchanged(self):
        for kind in ('native', 'static-lambda'):
            with patch.dict(self.result, kind=kind):
                self.assertIs(self.expand(), self.result)
        with patch.dict(self.g.stop['target'], Code_length=16):
            self.assertIs(self.expand(), self.result)

    def test_nonvirtual_or_uninstalled_caller_stays_single(self):
        with patch.dict(self.g.stop['context_location']['operation'], opcode=184):
            self.assertIs(self.expand(), self.result)
        self.g.sel['selected_dispatch_sites'].clear()
        self.assertIs(self.expand(), self.result)

    def test_unrelated_five_byte_method_stays_single(self):
        self.g.reader.bodies[0] = bytes.fromhex('2ab60001ac')
        self.assertIs(self.expand(), self.result)

    def test_ambiguous_observed_target_is_rejected(self):
        table = self.g.sel['selected_dispatch_tables']['40']
        table['rows'].append(dict(table['rows'][0]))
        self.assertRaises(ValueError, self.expand)

    def test_release_group_respects_request_limit(self):
        fx = releases.ReleaseBatch()
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        seed = fx.check()
        for key in ('direct_method_ids', 'original_method_roots', 'virtual_sites', 'compiler_requests'):
            seed[key] = seed[key][:1]
        seed['calls'] = seed['calls'][:2]
        seed['virtual_sites'][0]['table_selected'] = True
        fx.stop['context_location'] = dict(original=dict(UID=1, ClassID=0),
                                           operation=dict(opcode=182, operand=dict(Constant=2)))
        fx.sites['boom_batch_call_0_2_182'] = fx.sites.pop('pkg/B')
        fx.sites['boom_batch_call_0_2_182']['label'] = 'boom_batch_call_0_2_182'
        result = dict(kind='bytecode', request=seed, stop=fx.stop)
        with patch.object(M, '_load', return_value=releases.R), patch.object(
                releases.R.Q.V.I, '_cache', return_value=None), patch.object(
                releases.R.Q, '_dispatch_layer', fx.layer):
            for limit, expected in ((1, [20]), (2, [20, 10])):
                group = M._group_methods(fx.sources, fx.selection, result, None, limit)
                self.assertEqual(group['request']['direct_method_ids'], expected)
                self.assertEqual(group['expansion'], 'release')
                self.assertFalse(group['request']['execution_inferred'])
