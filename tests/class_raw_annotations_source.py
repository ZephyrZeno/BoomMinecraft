"""Pure source ownership, absence and directory rejection tests."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('raw_annotation_source',ROOT/'scripts/class-raw-annotations-source.py');S=importlib.util.module_from_spec(s);s.loader.exec_module(S)
class SourceTests(unittest.TestCase):
    def test_attribute_absence(self):self.assertIsNone(S.attribute(SimpleNamespace(attrs=[('RuntimeInvisibleAnnotations',b'\0\0')])))
    def test_present_empty(self):self.assertEqual(S.attribute(SimpleNamespace(attrs=[('RuntimeVisibleAnnotations',b'')])),b'')
    def test_preserve_cp_indices(self):
        raw=bytes.fromhex('0001ffff00010001730002');self.assertEqual(S.attribute(SimpleNamespace(attrs=[('RuntimeVisibleAnnotations',raw)])),raw)
    def test_duplicate_attribute(self):
        with self.assertRaises(ValueError):S.attribute(SimpleNamespace(attrs=[('RuntimeVisibleAnnotations',b'a'),('RuntimeVisibleAnnotations',b'b')]))
    def test_absent_and_present(self):
        rows,blob,proof=S.directory(3,[(0,None,{'source':'primitive'}),(1,b'',{'source':'Classfile'}),(2,b'\0\0',{'source':'Classfile'})])
        self.assertEqual(rows,[(1,0,0),(2,0,0),(2,2,0)]);self.assertEqual(blob,b'\0\0');self.assertEqual([p['present']for p in proof],[False,True,True])
    def test_missing_type(self):
        with self.assertRaises(ValueError):S.directory(2,[(0,None,{'source':1})])
    def test_duplicate_type(self):
        with self.assertRaises(ValueError):S.directory(1,[(0,None,{'source':1}),(0,None,{'source':2})])
    def test_out_of_range(self):
        with self.assertRaises(ValueError):S.directory(1,[(1,None,{'source':1})])
    def test_boolean_identity(self):
        with self.assertRaises(ValueError):S.directory(1,[(False,None,{'source':1})])
    def test_unqualified_origin(self):
        with self.assertRaises(ValueError):S.directory(1,[(0,None,{})])
    def test_mutable_payload(self):
        with self.assertRaises(ValueError):S.directory(1,[(0,bytearray(b'raw'),{'source':1})])
    def test_invalid_capacity(self):
        for cap in (0,-1,True,2**32):
            with self.assertRaises(ValueError):S.directory(cap,[])
if __name__=='__main__':unittest.main()
