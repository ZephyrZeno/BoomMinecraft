"""Appending missing constructor callbacks must never replace actual Code."""
from pathlib import Path
import copy,importlib.util,unittest
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('constructor_pending_append_tests',ROOT/'scripts/original-constructor-pending-append-source.py')
M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)

def row(uid):
    return dict(symbol='boom_m'+str(uid),UID=uid,Class=3,slot=2,descriptor='()V',
        original_Class_SHA256='1'*64,original_Code_SHA256='2'*64,Java_implementation_supplied=False)

class AppendTests(unittest.TestCase):
    def setUp(self):
        self.model=dict(verified=True,diagnostic_only=True,provided_Java_methods=0,rows=[row(10)],retained_identity='unchanged')
        self.qualification=dict(verified=True,diagnostic_only=True,provided_Java_methods=0,rows=[row(20)])
        self.before=M._canonical_pending(self.model['rows']);self.add=M._canonical_pending(self.qualification['rows'])
    def test_complete_inverse_and_old_model_preserved(self):
        old=copy.deepcopy(self.model);text,model,proof=M.append(self.before,self.model,self.add,self.qualification)
        self.assertEqual(self.model,old);self.assertEqual(model['rows'],[row(10),row(20)])
        self.assertEqual(model['retained_identity'],'unchanged');self.assertEqual(model['remaining_original_constructor_stops'],2)
        self.assertEqual(text.removesuffix(proof['appended_Source']+'END\n')+'END\n',self.before)
        self.assertEqual(proof['provided_Java_methods'],0)
    def test_changed_existing_helper_rejected(self):
        with self.assertRaises(ValueError):M.append(self.before.replace('mov edx,10','mov edx,11'),self.model,self.add,self.qualification)
    def test_changed_addition_rejected(self):
        with self.assertRaises(ValueError):M.append(self.before,self.model,self.add.replace('mov edx,20','mov edx,21'),self.qualification)
    def test_duplicate_existing_callback_rejected(self):
        q=dict(self.qualification,rows=[row(10)])
        with self.assertRaises(ValueError):M.append(self.before,self.model,M._canonical_pending(q['rows']),q)
    def test_empty_addition_rejected(self):
        q=dict(self.qualification,rows=[])
        with self.assertRaises(ValueError):M.append(self.before,self.model,M._canonical_pending([]),q)
    def test_false_Code_admission_rejected(self):
        for key,value in(('verified',False),('diagnostic_only',False),('provided_Java_methods',1)):
            with self.subTest(key=key),self.assertRaises(ValueError):M.append(self.before,self.model,self.add,dict(self.qualification,**{key:value}))
    def test_invalid_or_duplicate_UID_rejected(self):
        for rows in([row(1),row(1)],[dict(row(1),UID=True)],[dict(row(1),UID=-1)],[dict(row(1),UID=2**32)],[dict(row(1),symbol='boom_m2')]):
            with self.subTest(rows=rows),self.assertRaises(ValueError):M._canonical_pending(rows)
    def test_implementation_or_changed_provenance_rejected(self):
        for bad in(dict(row(1),Java_implementation_supplied=True),dict(row(1),Class=True),dict(row(1),slot=-1),dict(row(1),original_Code_SHA256='invalid')):
            with self.subTest(bad=bad),self.assertRaises(ValueError):M._canonical_pending([bad])
    def test_shared_helper_is_not_duplicated(self):
        text,_,_=M.append(self.before,self.model,self.add,self.qualification)
        self.assertEqual(text.count(M.HELPER.read_text('utf8')),1)

if __name__=='__main__':unittest.main()
