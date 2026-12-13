"""Retain the runtime field readers without widening new factory admission."""
import hashlib
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from normal_lambda_int_capture_reference_predicate import example


spec = importlib.util.spec_from_file_location(
    'retained_mixed_test', Path(__file__).resolve().parents[1] / 'scripts/normal-lambda-retained-runtime-source.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)


class RetainedFields(unittest.TestCase):
    def test_readers_are_local_to_the_projection(self):
        previous = R.MIXED.AFTER.named_fields, R.MIXED.STATIC.P.checked_layout
        private = R._producer().__globals__
        self.assertIs(private['AFTER'].named_fields, R.RETAINED.named_fields)
        self.assertIs(private['STATIC'].P.checked_layout, R.RETAINED.checked_layout)
        self.assertEqual(previous, (R.MIXED.AFTER.named_fields, R.MIXED.STATIC.P.checked_layout))
        self.assertIs(private['validator'], R.MIXED.validator)

    def test_named_class_with_no_instance_fields_uses_original_reader(self):
        record = dict(own_instance_fields=[])
        append = R._producer().__globals__['AFTER'].named_fields
        with patch.object(R.RETAINED.AFTER, 'named_fields') as original:
            append([], [], [], record)
            original.assert_called_once_with([], [], [], record)

    def test_named_instance_fields_still_require_the_named_profile(self):
        append = R._producer().__globals__['AFTER'].named_fields
        with self.assertRaises(ValueError):
            append([], [], [], dict(own_instance_fields=[{}], definition_profile='other'))

    def test_original_int_capture_must_match_class_bytes(self):
        adapter = R.RETAINED
        plan = dict(example(), primitive_type_adaptation='exact_descriptor_identity_only')
        data = adapter.F.generated_class(plan)
        raw = adapter.C.I.Source(data)
        layout = adapter.F.capture_layout(plan)
        layout['fields'][0]['id'] = 17
        code = [raw.code(method)['bytes'] for method in raw.methods]
        methods = [dict(code_length=len(b), code_sha256=hashlib.sha256(b).hexdigest()) for b in code]
        record = dict(contract=plan, layout=layout, class_file='predicate.class', methods=methods,
                      origin=dict(generated=dict(generator=adapter.F.RULE)))
        reader = R._producer().__globals__['STATIC'].P.checked_layout
        with patch.object(adapter.OLD.A, 'checked', return_value=SimpleNamespace(read_bytes=lambda: data)):
            field, = reader(record, raw.fields)
            self.assertFalse(field['reference'])
            self.assertEqual(field['storage_bytes'], 4)
            data += b'\0'
            with self.assertRaises(ValueError):
                reader(record, raw.fields)

    def test_count_retained_classes_separately(self):
        prior = dict(all_named_additions=[dict(type_id=4, own_instance_fields=[{}]),
                                          dict(type_id=5, own_instance_fields=[])],
                     all_normal_additions=[dict(type_id=6, contract=dict(rule=R.RETAINED.F.RULE)),
                                           dict(type_id=7, contract=dict(rule='another'))])
        def project(*args, **kwargs):
            return [], dict(verified=True)
        with patch.object(R, '_producer', return_value=project):
            _, result = R.project_units(None, None, prior, None, [], {}, {})
        self.assertEqual(result['retained_named_classes_with_instance_fields'], [4])
        self.assertEqual(result['retained_int_reference_predicates'], [6])


if __name__ == '__main__':
    unittest.main()
