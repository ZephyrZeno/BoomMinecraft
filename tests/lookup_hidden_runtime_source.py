"""Ensure metadata dispatch keeps the two original method families distinct."""
from pathlib import Path
import importlib.util
import unittest


spec = importlib.util.spec_from_file_location('test_lookup_runtime',
    Path(__file__).resolve().parents[1]/'scripts/lookup-hidden-runtime-source.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class LookupMetadata(unittest.TestCase):
    def setUp(self):
        obj = 'Ljava/lang/Object;'
        self.methods = [dict(name='invokeStatic', descriptor='('+obj*4+'I)'+obj, access=8),
                        dict(name='<clinit>', descriptor='()V', access=8)]

    def test_real_entry_shape(self):
        M._reference_pair(self.methods)
        self.assertTrue(M.PRODUCER_INVERSE['whole_original_function_inverse'])

    def test_ordinary_invoke_not_static_reference(self):
        self.methods[0]['name'] = 'invoke'
        with self.assertRaises(ValueError):
            M._reference_pair(self.methods)

    def test_long_return_is_separate(self):
        self.methods[0]['descriptor'] = '(Ljava/lang/Object;)J'
        with self.assertRaises(ValueError):
            M._reference_pair(self.methods)

    def test_control_must_be_an_object(self):
        self.methods[0]['descriptor'] = '(I)Ljava/lang/Object;'
        with self.assertRaises(ValueError):
            M._reference_pair(self.methods)

    def test_initializer_required(self):
        with self.assertRaises(ValueError):
            M._reference_pair(self.methods[:1])

    def test_initializer_descriptor(self):
        self.methods[-1]['descriptor'] = '(I)V'
        with self.assertRaises(ValueError):
            M._reference_pair(self.methods)

    def test_static_access(self):
        for method in self.methods:
            with self.subTest(method=method['name']):
                method['access'] = 0
                with self.assertRaises(ValueError):
                    M._reference_pair(self.methods)
                method['access'] = 8


if __name__ == '__main__':
    unittest.main()
