"""Sealed attribute presence, raw CP resolution and native/public boundaries."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
ROOT=Path(__file__).resolve().parents[1];s=importlib.util.spec_from_file_location('sealed_source',ROOT/'scripts/class-permitted-subclasses-source.py');S=importlib.util.module_from_spec(s);s.loader.exec_module(S)
def source(body=None,names=('Sub','Other','[I')):
    cp=[None]+[(7,n)for n in names]
    return SimpleNamespace(attrs=[]if body is None else[('PermittedSubclasses',body)],cp=cp,class_name=lambda i:cp[i][1])
class SourceTests(unittest.TestCase):
    def test_absent_NULL(self):self.assertIsNone(S.attribute(source()))
    def test_present_empty(self):self.assertEqual(S.attribute(source(b'\0\0')),[])
    def test_cp_indices_preserved(self):self.assertEqual(S.attribute(source(bytes.fromhex('000200020001'))),[dict(constant=2,name='Other'),dict(constant=1,name='Sub')])
    def test_duplicates_not_silently_filtered(self):self.assertEqual(len(S.attribute(source(bytes.fromhex('000200010001')))),2)
    def test_truncated(self):
        for b in(b'',b'\0',b'\0\1',b'\0\0\0'):
            with self.assertRaises(ValueError):S.attribute(source(b))
    def test_wrong_cp_tag(self):
        x=source(b'\0\1\0\1');x.cp[1]=(1,b'bad')
        with self.assertRaises(ValueError):S.attribute(x)
    def test_cp_zero(self):
        with self.assertRaises(ValueError):S.attribute(source(b'\0\1\0\0'))
    def test_duplicate_attribute(self):
        x=source(b'\0\0');x.attrs*=2
        with self.assertRaises(ValueError):S.attribute(x)
    def resolve(self,names,*,available=frozenset({1,2})):
        x=source(len(names).to_bytes(2,'big')+b''.join(i.to_bytes(2,'big')for i in range(1,len(names)+1)),names=names)
        rows={1:dict(name='Sub',origin={'loader':'app'},access=1),2:dict(name='Other',origin={'loader':'app'},access=0x601)}
        return S.resolve(x,'app',lambda l,n:{'Sub':1,'Other':2}.get(n),rows,available)
    def test_missing_and_array_filtered(self):
        result,proof=self.resolve(('missing','[I','Sub'));self.assertEqual(result,[1]);self.assertEqual([p['status']for p in proof],['missing-from-locked-classpath','non-instance-array','resolved-instance'])
    def test_native_does_not_filter_direct_subtypes(self):self.assertEqual(self.resolve(('Other','Sub'))[0],[2,1])
    def test_unadmitted_is_error(self):
        with self.assertRaises(ValueError):self.resolve(('Sub',),available=frozenset())
    def test_directory_absent_and_empty_differ(self):
        rows,ids,_=S.directory(2,[(0,1,None,{'source':1}),(1,2,[],{'source':2})]);self.assertEqual(rows,[(1,0,0),(2,0,0)]);self.assertEqual(ids,[])
    def test_directory_unsupported_is_explicit(self):
        rows,_,_=S.directory(1,[(0,0,None,{'unavailable_reason':'closed image gap'})]);self.assertEqual(rows,[(0,0,0)])
    def test_incomplete_directory(self):
        with self.assertRaises(ValueError):S.directory(2,[(0,1,None,{'source':1})])
    def test_absent_cannot_have_empty_array(self):
        with self.assertRaises(ValueError):S.directory(1,[(0,1,[],{'source':1})])
    def test_duplicate_type(self):
        with self.assertRaises(ValueError):S.directory(1,[(0,1,None,{'source':1}),(0,1,None,{'source':2})])
    def test_boolean_identity(self):
        with self.assertRaises(ValueError):S.directory(1,[(0,2,[False],{'source':1})])
    def test_loader_passed_to_resolver(self):
        seen=[];x=source(b'\0\1\0\1');rows={1:dict(name='Sub',origin={'loader':'app'})};S.resolve(x,'app',lambda l,n:(seen.append((l,n))or 1),rows,{1});self.assertEqual(seen,[('app','Sub')])
if __name__=='__main__':unittest.main()
