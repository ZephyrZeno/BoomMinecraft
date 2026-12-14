"""Named class append over a retained reference predicate with an int capture."""
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import normal_lambda_int_capture_runtime_source as captures


D = captures.load('named-retained-runtime-source')


class RetainedFields(unittest.TestCase):
    def test_isolated_layout_reader(self):
        name = 'normal-lambda-retained-int-predicate-fields-source'
        old = D.NAMED.project_units.__globals__['load']
        self.assertIs(D._load(name), D.CAPTURE)
        self.assertIsNot(old(name), D.CAPTURE)
        with patch.object(D.NAMED, 'load', return_value='delegate') as load:
            self.assertEqual(D._load('dynamic-modules-source'), 'delegate')
            load.assert_called_once_with('dynamic-modules-source')
        self.assertIs(D.NAMED.project_units.__globals__['load'], old)

    def test_int_layout_and_mutations(self):
        reader = D._load('normal-lambda-retained-int-predicate-fields-source')
        for mutation in ('original', 'class', 'declaration', 'generator', 'storage'):
            with self.subTest(mutation=mutation):
                case = captures.CaptureRuntime()
                case.setUp()
                if mutation == 'class':
                    case.data += b'\x00'
                if mutation == 'declaration':
                    case.declarations[0]['name'] += 'changed'
                if mutation == 'generator':
                    case.record['origin']['generated']['generator'] = 'unexpected'
                if mutation == 'storage':
                    case.record['layout']['fields'][0]['storage_bytes'] = 8
                source = SimpleNamespace(read_bytes=lambda: case.data)
                with patch.object(reader.OLD.A, 'checked', return_value=source):
                    if mutation == 'original':
                        field, = reader.checked_layout(case.record, case.declarations)
                        self.assertEqual((field['storage_bytes'], field['reference']), (4, False))
                    else:
                        with self.assertRaises(ValueError):
                            reader.checked_layout(case.record, case.declarations)

    def test_report_uses_prior_predicates_and_pins_readers(self):
        old = dict(all_normal_additions=[
            dict(type_id=7, contract=dict(rule='earlier')),
            dict(type_id=8, contract=dict(rule=D.CAPTURE.F.RULE)),
        ])
        expected = dict(dispatch_append=object())
        seen = []

        def project(*args, **kw):
            seen.append((args, kw))
            return ['unit'], {'Source_APIs': []}, 'support'

        with patch.object(D.CAPTURE, 'clone', return_value=project) as clone:
            units, model, support = D.project_units(1, 2, old, 4, 5, 6, 7, **expected)
            clone.assert_called_once_with(D.NAMED.project_units, load=D._load)
            self.assertEqual(seen, [((1, 2, old, 4, 5, 6, 7), expected)])
            self.assertEqual((units, support), (['unit'], 'support'))
            self.assertEqual(model['retained_int_capture_predicates'], [8])
            self.assertEqual(model['Source_APIs'], [
                D.CAPTURE.OLD.A.artifact(m.__file__) for m in (D.NAMED, D.CAPTURE.OLD, D.CAPTURE.F)
            ])
