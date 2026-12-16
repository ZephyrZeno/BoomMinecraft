"""Replay ordinary and dynamic call sites through the same batch entry point."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest
from unittest.mock import patch

import original_entry_lambda_batch as lambdas
import original_entry_next_batch as entries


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
