"""Pure disjoint family routing tests, not qualification/admission evidence."""
from pathlib import Path
import importlib.util,unittest
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('mixed_family_routing',ROOT/'scripts/generated-mixed-hidden-batch-source.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)

class Raw:
    methods=[{}]
    def __init__(self,body):self.body=body
    def code(self,method):return None if self.body is None else {'bytes':self.body}

class Families(unittest.TestCase):
    def test_typed_original_instruction_selection(self):self.assertEqual(M.family_for_raw(Raw(bytes([42,176]))),'typed')
    def test_array_original_instruction_selection(self):self.assertEqual(M.family_for_raw(Raw(bytes([43,3,50,176]))),'spread')
    def test_static_original_instruction_selection(self):self.assertEqual(M.family_for_raw(Raw(bytes([43,3,184,0,1,177]))),'spread')
    def test_missing_Code_rejected(self):
        with self.assertRaises(ValueError):M.family_for_raw(Raw(None))
    def test_distinct_original_schemas(self):
        self.assertNotEqual(M.SCHEMAS['typed'],M.SCHEMAS['spread'])
        for family,schema in M.SCHEMAS.items():self.assertEqual(M.family_for_schema(schema),family)
    def test_unknown_family_rejected(self):
        for schema in ('','generic','typed',None):
            with self.assertRaises(ValueError):M.family_for_schema(schema)

if __name__=='__main__':unittest.main()
