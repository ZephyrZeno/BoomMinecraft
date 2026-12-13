"""Replay capture metadata from Class bytes and check original-entry PE receipts."""
import hashlib
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from normal_lambda_int_capture_reference_predicate import example


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location('test_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


T = load('normal-lambda-int-capture-runtime-source')
K = load('original-entry-retained-kernel-source')
A = load('normal-lambda-int-capture-consumers-source')


class CaptureRuntime(unittest.TestCase):
    def setUp(self):
        plan = dict(example(), primitive_type_adaptation='exact_descriptor_identity_only')
        self.data = T.F.generated_class(plan)
        raw = T.C.I.Source(self.data)
        self.declarations = raw.fields
        layout = T.F.capture_layout(plan)
        layout['fields'][0]['id'] = 17
        methods = []
        for method in raw.methods:
            code = raw.code(method)['bytes']
            methods.append(dict(code_length=len(code), code_sha256=hashlib.sha256(code).hexdigest()))
        self.record = dict(contract=plan, layout=layout, class_file='predicate.class', methods=methods,
                           origin=dict(generated=dict(generator=T.F.RULE)))

    def read(self):
        with patch.object(T.OLD.A, 'checked', return_value=SimpleNamespace(read_bytes=lambda: self.data)):
            return T.checked_layout(self.record, self.declarations)

    def test_scalar_replays_against_serialized_class(self):
        field, = self.read()
        self.assertEqual((field['reference'], field['storage_bytes']), (False, 4))

    def test_wrong_generator(self):
        self.record['origin']['generated']['generator'] = T.F.REF.RULE
        with self.assertRaises(ValueError):
            self.read()

    def test_capture_is_never_a_reference_or_eight_bytes(self):
        field = self.record['layout']['fields'][0]
        for name, value in [('reference', True), ('storage_bytes', 8), ('offset', 4)]:
            with self.subTest(field=name), patch.dict(field, {name: value}), self.assertRaises(ValueError):
                self.read()

    def test_different_classfile(self):
        self.data += b'\x00'
        with self.assertRaises(ValueError):
            self.read()

    def test_declaration_order_and_identity(self):
        self.declarations[0]['name'] = 'unexpected'
        with self.assertRaises(ValueError):
            self.read()

    def test_declaring_class_must_match_when_replaying_instance_fields(self):
        named = dict(own_instance_fields=[{}], definition_profile=T.AFTER.N.PROFILE,
                     raw_class_name='wrong/name', fields=self.declarations,
                     class_file=dict(digest=dict(sha256='a')), source_sha256='a')
        with patch.object(T.OLD.A, 'checked', return_value=SimpleNamespace(read_bytes=lambda: self.data)):
            with self.assertRaises(ValueError):
                T.named_fields([], [], [], named)

    def test_retained_method_identity(self):
        self.record['methods'][2]['code_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.read()

    def test_archive_retains_all_old_types_and_counts_scalar_fields(self):
        item = dict(self.record, type_id=6)
        old = dict(all_normal_additions=[], all_named_additions=[1], templates=[2], all_slots=[3],
                   type_capacity=6, method_capacity=9, field_capacity=17)
        new = dict(old, new_normal_additions=[item], all_normal_additions=[item], slots=[], named_additions=[],
                   new_capture_fields=1, new_reference_fields=0, new_scalar_fields=1,
                   type_capacity=7, method_capacity=12, field_capacity=18)
        with patch.object(A.T.AFTER.A, 'checked', return_value=SimpleNamespace(read_bytes=lambda: self.data)), \
                patch.object(A.T.OLD.A, 'checked', return_value=SimpleNamespace(read_bytes=lambda: self.data)), \
                patch.object(A.T, 'validator') as validate:
            self.assertEqual(A.check_archive_tail(old, new, 'mirror'), 6)
            validate.assert_called_once_with('mirror')
            validate.return_value.assert_called_once_with(item, self.data, 6, 9, 17)
            for key, value in [('type_capacity', 6), ('method_capacity', 13), ('field_capacity', 19),
                               ('new_capture_fields', 0), ('new_reference_fields', 1), ('new_scalar_fields', 0),
                               ('all_named_additions', []), ('templates', []), ('all_slots', []),
                               ('slots', [3]), ('named_additions', [1]), ('all_normal_additions', [])]:
                with self.subTest(field=key), self.assertRaises(ValueError):
                    A.check_archive_tail(old, dict(new, **{key: value}), 'mirror')


class EntryReceipt(unittest.TestCase):
    def setUp(self):
        self.physical = dict(verified=True, complete_named_relocation_closure=True,
                             complete_changed_object_set=True, actual_build='image', namespace='types',
                             objects=7, materialization='physical', changed_materialized_object_count=2)
        self.receipt = dict(self.physical, physical_proof='receipt')
        self.io = SimpleNamespace(read=lambda ref: {'receipt': self.physical}[ref])

    def test_validated_physical_count(self):
        self.assertEqual(K.linked_count(self.io, self.receipt), 7)
        self.assertTrue(K.SOURCE_INVERSE['whole_original_function_inverse'])

    def test_previous_count_field(self):
        self.assertEqual(K.linked_count(self.io, dict(linked_object_count=9)), 9)

    def test_conflicting_and_invalid_counts(self):
        for count in (False, 0, -1, 4, '7'):
            with self.subTest(count=count), self.assertRaises(ValueError):
                K.linked_count(self.io, dict(self.receipt, linked_object_count=count))

    def test_receipt_and_proof_are_inseparable(self):
        for field in self.physical:
            with self.subTest(field=field), patch.dict(self.physical, {field: None}), self.assertRaises(ValueError):
                K.linked_count(self.io, self.receipt)


if __name__ == '__main__':
    unittest.main()
