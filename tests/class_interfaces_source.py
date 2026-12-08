"""Direct-interface source resolution and fixed-image boundary checks."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
ROOT=Path(__file__).resolve().parents[1];s=importlib.util.spec_from_file_location('interfaces_source',ROOT/'scripts/class-interfaces-source.py');S=importlib.util.module_from_spec(s);s.loader.exec_module(S)
class SourceTests(unittest.TestCase):
    def resolve(self,names,loader='app',mapping=None):
        classes={1:dict(name='I',access=0x601),2:dict(name='J',access=0x601),3:dict(name='I',access=0x601),4:dict(name='C',access=1)}
        mapping=mapping or{('app','I'):3,('boot','I'):1,('app','J'):2}
        return S.resolve_direct(SimpleNamespace(interfaces=names),loader,lambda l,n:mapping.get((l,n)),classes)
    def test_direct_order(self):self.assertEqual(self.resolve(['J','I']),[2,3])
    def test_not_transitive(self):self.assertEqual(self.resolve(['I']),[3])
    def test_defining_loader_identity(self):self.assertEqual(self.resolve(['I'],'boot'),[1])
    def test_unresolved_is_error(self):
        with self.assertRaises(ValueError):self.resolve(['missing'])
    def test_noninterface(self):
        with self.assertRaises(ValueError):self.resolve(['C'],mapping={('app','C'):4})
    def test_duplicate_interface(self):
        with self.assertRaises(ValueError):self.resolve(['I','I'])
    def test_empty(self):self.assertEqual(self.resolve([]),[])
    def test_directory_preserves_order(self):
        rows,ids,_=S.directory(3,[(0,[2,1],{'source':'array'}),(1,[],{'source':'primitive'}),(2,[],{'source':'Classfile'})]);self.assertEqual(ids,[2,1]);self.assertEqual(rows[0],(1,2,0))
    def test_unavailable_is_explicit(self):
        rows,_,proof=S.directory(1,[(0,None,{'unavailable_reason':'missing interface'})]);self.assertEqual(rows,[(0,0,0)]);self.assertIsNone(proof[0]['interfaces'])
    def test_unknown_without_reason(self):
        with self.assertRaises(ValueError):S.directory(1,[(0,None,{'source':'unknown'})])
    def test_missing_type(self):
        with self.assertRaises(ValueError):S.directory(2,[(0,[],{'source':1})])
    def test_duplicate_type(self):
        with self.assertRaises(ValueError):S.directory(1,[(0,[],{'source':1}),(0,[],{'source':2})])
    def test_out_of_range_interface(self):
        with self.assertRaises(ValueError):S.directory(1,[(0,[1],{'source':1})])
    def test_boolean_identity(self):
        with self.assertRaises(ValueError):S.directory(1,[(0,[False],{'source':1})])
    def test_duplicate_directory_interface(self):
        with self.assertRaises(ValueError):S.directory(1,[(0,[0,0],{'source':1})])
    def test_unqualified_origin(self):
        with self.assertRaises(ValueError):S.directory(1,[(0,[],{})])
if __name__=='__main__':unittest.main()
