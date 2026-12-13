"""Check the predicate layout validator used by hidden-class projection."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import normal_lambda_int_capture_runtime_source as fixtures


path = Path(__file__).resolve().parents[1] / 'scripts' / 'lookup-flow-capture-runtime-source.py'
spec = importlib.util.spec_from_file_location('test_flow_capture', path)
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)


class FlowCapture(unittest.TestCase):
    def test_projector_is_scoped(self):
        load = D._project.__globals__['load']
        self.assertIs(load, D._checker)
        self.assertIs(D._run.__globals__['_project'], D._project)
        self.assertIsNot(load, D.FLOW._project.__globals__['load'])
        self.assertIs(load('normal-lambda-retained-int-predicate-fields-source'), D.CAPTURE)
        with patch.object(D.FLOW.R.BASE, 'load', return_value='old') as original:
            self.assertEqual(load('another-loader'), 'old')
            original.assert_called_once_with('another-loader')

    def test_serialized_capture_and_changed_width(self):
        fixture = fixtures.CaptureRuntime()
        fixture.setUp()
        module = D._checker('normal-lambda-retained-int-predicate-fields-source')
        blob = SimpleNamespace(read_bytes=lambda: fixture.data)
        with patch.object(module.OLD.A, 'checked', return_value=blob):
            field, = module.checked_layout(fixture.record, fixture.declarations)
            self.assertEqual((field['storage_bytes'], field['reference']), (4, False))
            fixture.record['layout']['fields'][0]['storage_bytes'] = 8
            with self.assertRaises(ValueError):
                module.checked_layout(fixture.record, fixture.declarations)

    def test_prior_predicate_validator_is_preserved(self):
        record = dict(contract=dict(rule='prior'))
        with patch.object(D.CAPTURE.OLD, 'retained_predicate', return_value=True) as old:
            self.assertTrue(D.CAPTURE._retained(record, []))
            old.assert_called_once_with(record, [])
