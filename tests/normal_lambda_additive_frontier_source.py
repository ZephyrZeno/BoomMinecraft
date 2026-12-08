"""Array component rules and same-host private REF5 source boundaries."""
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


A=load('array_lambda_tests',ROOT/'scripts/normal-lambda-array-covariance-source.py')
V=load('private_virtual_lambda_tests',ROOT/'scripts/normal-lambda-private-own-virtual-source.py')


class OriginalTypes:
    def ty(self,loader,name):return dict(id=sum(map(ord,name)),kind=3,name=name)
    def assignable(self,loader,left,right):
        if left==right:return True
        if right in('Ljava/lang/Object;','Ljava/lang/Cloneable;','Ljava/io/Serializable;'):
            return right=='Ljava/lang/Object;'or left.startswith('[')
        return (left,right)==('Ljava/lang/reflect/Method;','Ljava/lang/reflect/Executable;')


class AdditiveLambdaTests(unittest.TestCase):
    def test_reference_array_widens_to_object_array(self):
        source=A.Sources(OriginalTypes());self.assertTrue(source.assignable('bootstrap','[Ljava/lang/reflect/Method;','[Ljava/lang/Object;'))
        self.assertTrue(source.array_relations[-1]['assignable'])
    def test_array_narrowing_and_primitive_component_conversion_are_false(self):
        source=A.Sources(OriginalTypes())
        self.assertFalse(source.assignable('bootstrap','[Ljava/lang/Object;','[Ljava/lang/reflect/Method;'))
        self.assertFalse(source.assignable('bootstrap','[I','[J'))
        self.assertFalse(source.assignable('bootstrap','[I','[Ljava/lang/Object;'))
    def test_multidimensional_primitive_array_can_widen_one_reference_dimension(self):
        source=A.Sources(OriginalTypes());self.assertTrue(source.assignable('bootstrap','[[I','[Ljava/lang/Object;'))
        self.assertFalse(source.assignable('bootstrap','[I','[[I'))
    def test_ordinary_nonarray_relation_is_delegated(self):
        source=A.Sources(OriginalTypes())
        self.assertTrue(source.assignable('bootstrap','Ljava/lang/reflect/Method;','Ljava/lang/reflect/Executable;'))
        self.assertEqual(source.array_relations,[])
    def test_private_virtual_preserves_whole_source_inverses_and_old_policy(self):
        self.assertTrue(V.SITE_INVERSE['whole_original_function_inverse']);self.assertTrue(V.WRITER_INVERSE['whole_original_function_inverse'])
        self.assertEqual(V.POLICY['original_handle_kind'],5);self.assertEqual(V.BASE.POLICY['original_handle_kind'],7)
        self.assertFalse(V.POLICY['public_instance_rule_relaxed']);self.assertFalse(V.POLICY['native_admission_complete'])
    def test_private_virtual_serializer_rejects_an_unqualified_or_REF7_contract(self):
        for plan in [dict(rule=V.BASE.RULE,implementation=dict(reference_kind=7)),dict(rule=V.RULE,implementation=dict(reference_kind=7))]:
            with self.assertRaises(ValueError):V.generated_class(plan)


if __name__=='__main__':unittest.main()
