"""Check a resource factory's generated tail against the retained namespace."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

from normal_lambda_mixed_after_named_runtime_source import ledger_fixture


spec = importlib.util.spec_from_file_location(
    'initializer_consumers', Path(__file__).resolve().parents[1] / 'scripts/original-initializer-consumers.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


class ConsumerTests(unittest.TestCase):
    def setUp(self):
        self.prefix, self.old, self.new = ledger_fixture()
        self.record, = self.new['new_normal_additions']
        self.record['layout']['fields'][0]['reference'] = True
        self.new.update(new_capture_fields=1, new_reference_fields=1, new_scalar_fields=0)
        self.sources = object()
        # Keep the real ledger checks. Isolate file and bytecode readers from the fixture.
        for name, value in [('_source_domain', None), ('_validate_records', (6, 17, 25)),
                            ('member_layout', None)]:
            mock = patch.object(C.M, name, return_value=value)
            setattr(self, name, mock.start())
            self.addCleanup(mock.stop)

    def check(self):
        return C.check_archive_tail(self.sources, self.prefix, self.old, self.new)

    def test_bound_to_source_and_fields(self):
        self.assertEqual(self.check(), 5)
        self._source_domain.assert_called_once_with(self.sources, self.prefix, self.old)
        self._validate_records.assert_called_once_with(self.sources, [self.record], self.old)
        self.member_layout.assert_called_once_with(self.record)

    def test_retained_named_and_hidden_entries(self):
        for key in ('all_named_additions', 'all_slots', 'templates'):
            with self.subTest(key=key), patch.dict(self.new, {key: []}), self.assertRaises(ValueError):
                self.check()

    def test_unrelated_or_missing_factory(self):
        for rows in ([], [self.record, self.record]):
            with patch.dict(self.new, new_normal_additions=rows), self.assertRaises(ValueError):
                self.check()

    def test_capture_dimensions(self):
        for key in ('new_capture_fields', 'new_reference_fields', 'new_scalar_fields'):
            with self.subTest(key=key), patch.dict(self.new, {key: 3}), self.assertRaises(ValueError):
                self.check()

    def test_capacity_ends_and_starts(self):
        for limit in C.CAPACITIES:
            for key in (limit, 'old_' + limit):
                with self.subTest(key=key), patch.dict(self.new, {key: 101}), self.assertRaises(ValueError):
                    self.check()

    def test_class_reader_refuses_incorrect_method_end(self):
        self._validate_records.return_value = (6, 16, 25)
        with self.assertRaises(ValueError):
            self.check()

    def test_member_reader_refuses_a_different_layout(self):
        self.member_layout.side_effect = ValueError('unexpected fields')
        with self.assertRaises(ValueError):
            self.check()


if __name__ == '__main__':
    unittest.main()
