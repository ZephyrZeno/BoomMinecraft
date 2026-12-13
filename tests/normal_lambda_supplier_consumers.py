"""Validate one boxed supplier across retained archive and Class consumers."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

from normal_lambda_long_supplier_source import contract
from normal_lambda_mixed_after_named_runtime_source import ledger_fixture


spec = importlib.util.spec_from_file_location(
    'supplier_consumers', Path(__file__).resolve().parents[1] / 'scripts/normal-lambda-supplier-consumers.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


def supplier():
    prefix, prior, new = ledger_fixture()
    record, = new['new_normal_additions']
    plan = contract()
    plan['interface']['class_id'] = 2
    plan['binding_label'] = 'boom_batch_call_3_7_186'
    plan['implementation_member']['method'] = 8
    plan['boxing_member']['method'] = 9
    record.update(contract=plan, object_constructor=dict(class_id=1), layout=dict(fields=[]))
    for method, name, descriptor in zip(record['methods'], ('<init>', '$capture', 'get'),
                                         ('()V', plan['factory_descriptor'], plan['sam_descriptor']), strict=True):
        method.update(name=name, descriptor=descriptor)
    new.update(field_capacity=prior['field_capacity'], new_capture_fields=0, new_reference_fields=0,
               new_scalar_fields=0)
    facts = dict(host_type_id=3, interface_type_id=2, SAM_original_UID=6,
                 type_ids={'Ljava/lang/Object;': 1, 'Ljava/lang/Long;': 4})
    return prefix, prior, new, record, dict(per_record={'5': facts})


class ConsumerTests(unittest.TestCase):
    def setUp(self):
        self.prefix, self.old, self.new, self.record, self.normal = supplier()
        self.plan = self.record['contract']
        self.bindings = {'java/lang/Object': 1, 'java/util/function/Supplier': 2, 'p/Host': 3,
                         'java/lang/Long': 4, self.plan['generated_name']: 5}
        # The fixture supplies the retained ledger without reading a JDK or writing an archive.
        for name, value in (('_source_domain', None), ('_validate_records', (6, 17, 24)),
                            ('member_layout', None)):
            mock = patch.object(C.M, name, return_value=value)
            setattr(self, name, mock.start())
            self.addCleanup(mock.stop)

    def check(self):
        return C.check_archive_tail(None, self.prefix, self.old, self.new)

    def test_ledger_and_local_readers(self):
        self.assertEqual(self.check(), 5)
        self._validate_records.assert_called_once_with(None, [self.record], self.old)
        self.member_layout.assert_called_once_with(self.record)
        for writer in (C.queries, C.members):
            self.assertIs(writer.__globals__['check_archive_tail'], C.check_archive_tail)
        self.assertIsNot(C.check_archive_tail, C.BASE.check_archive_tail)

    def test_binding_set_is_exact(self):
        self.assertEqual(C.check_bindings(self.record, self.bindings, self.normal), self.bindings)
        for key in self.bindings:
            with self.subTest(key=key), self.assertRaises(ValueError):
                C.check_bindings(self.record, dict(self.bindings, **{key: 11}), self.normal)
        for bad in ({}, dict(self.bindings, Extra=77)):
            with self.assertRaises(ValueError):
                C.check_bindings(self.record, bad, self.normal)

    def test_original_type_identity(self):
        facts = self.normal['per_record']['5']
        for obj, key in ((facts, 'host_type_id'), (facts, 'interface_type_id'),
                         (facts['type_ids'], 'Ljava/lang/Long;'), (facts['type_ids'], 'Ljava/lang/Object;')):
            with patch.dict(obj, {key: 11}), self.assertRaises(ValueError):
                C.check_bindings(self.record, self.bindings, self.normal)

    def test_incompatible_method_tail_and_capacity(self):
        for method in self.record['methods']:
            for key, value in (('name', 'other'), ('id', 12), ('descriptor', '(I)V')):
                with patch.dict(method, {key: value}), self.assertRaises(ValueError):
                    self.check()
        for key in ('templates', 'all_slots', 'all_named_additions'):
            with patch.dict(self.new, {key: []}), self.assertRaises(ValueError):
                self.check()
        with patch.dict(self.new, field_capacity=25), self.assertRaises(ValueError):
            self.check()

    def test_capture_or_different_boxing_is_rejected(self):
        for obj, key, value in ((self.plan, 'captures', ['J']), (self.plan, 'implementation_result', 'I'),
                                (self.plan['boxing_member'], 'owner', 'p/Fake')):
            with patch.dict(obj, {key: value}), self.assertRaises(ValueError):
                self.check()
            with patch.dict(obj, {key: value}), self.assertRaises(ValueError):
                C.check_bindings(self.record, self.bindings, self.normal)


if __name__ == '__main__':
    unittest.main()
