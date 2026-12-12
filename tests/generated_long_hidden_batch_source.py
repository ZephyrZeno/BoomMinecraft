"""Test family routing and logical call vectors; not runtime admission."""
from pathlib import Path
import importlib.util
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load('long_batch_routing_tests', 'generated-long-hidden-batch-source.py')
S = load('long_batch_vector_tests', 'derived-lambdaform-reference-long-support-source.py')


class Raw:
    def __init__(self, descriptor, body):
        self.methods = [dict(descriptor=descriptor)]
        self.body = body

    def code(self, method):
        return dict(bytes=self.body)


class Families(unittest.TestCase):
    def test_retained_reference_family(self):
        self.assertEqual(B.family_for_raw(Raw('(' + B.F.OBJECT + ')' + B.F.OBJECT,
                                              bytes([42, 176]))), 'typed')

    def test_retained_spread_family(self):
        self.assertEqual(B.family_for_raw(Raw('(' + B.F.OBJECT + ')V',
                                              bytes([43, 3, 50, 176]))), 'spread')

    def test_long_parameter_selects_separate_qualifier(self):
        self.assertEqual(B.family_for_raw(Raw('(' + B.F.OBJECT + 'J)V', bytes([177]))), 'long')

    def test_long_result_selects_separate_qualifier(self):
        self.assertEqual(B.family_for_raw(Raw('(' + B.F.OBJECT + ')J', bytes([9, 173]))), 'long')

    def test_dispatch_does_not_admit_unknown_operations(self):
        raw = Raw('(' + B.F.OBJECT + 'J)V', bytes([167, 0, 3]))
        self.assertEqual(B.family_for_raw(raw), 'long')
        with self.assertRaises(ValueError):
            B.F.signature('(' + B.F.OBJECT + 'D)V')

    def test_separate_schema_roundtrip(self):
        self.assertEqual(len(set(B.SCHEMAS.values())), 3)
        for family, schema in B.SCHEMAS.items():
            self.assertEqual(B.family_for_schema(schema), family)

    def test_unknown_schema_rejected(self):
        for schema in ('', None, 'typed', 'long'):
            with self.assertRaises(ValueError):
                B.family_for_schema(schema)

    def test_one_long_is_one_logical_argument(self):
        self.assertEqual(S.argument_types('(J)' + B.F.OBJECT), [109941])

    def test_reference_after_long_keeps_logical_order(self):
        self.assertEqual(S.argument_types('(J' + B.F.OBJECT + 'I)J'), [109941, 4591, 109940])

    def test_result_type_identity(self):
        for descriptor, ident in [('J', 109941), ('I', 109940), ('V', 109944), (B.F.OBJECT, 4591)]:
            self.assertEqual(S.return_type_id('()' + descriptor), ident)

    def test_old_family_stays_closed(self):
        with self.assertRaises(ValueError):
            B.BASE.TYPED.signature('(' + B.F.OBJECT + 'J)V')


if __name__ == '__main__':
    unittest.main()
