"""Guard the exact native diagnostic complement before actual graph linking."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('array_read_retirement_test',ROOT/'scripts/reflection-array-read-retirement-source.py')
API=importlib.util.module_from_spec(spec);spec.loader.exec_module(API)


def stub(uid,row):
    name='boom_m'+str(uid)
    return f'PUBLIC {name}\n{name} PROC\n lea rdx,boom_diagnostic_row{row}\n lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{name} ENDP\n'


class RetirementTests(unittest.TestCase):
    def setUp(self):
        self.methods=[dict(owner=API.R.OWNER,name=name,descriptor=descriptor,operation=i,class_id=5203,
            method=50312+i,symbol='boom_m'+str(50312+i),access=0x109,code_sha256=None)
            for i,(name,descriptor)in enumerate(API.R.SIGNATURES)]
        self.before='prefix\n'+stub(50312,1)+stub(777,3)+stub(50313,2)+'suffix\n'

    def test_exact_two_native_stops_removed_with_whole_inverse(self):
        after,proof=API.project(self.before,list(reversed(self.methods)))
        self.assertEqual(after,'prefix\n'+stub(777,3)+'suffix\n')
        self.assertEqual(API.D.restore(after,proof['retirement']),self.before)
        self.assertEqual(proof['Java_methods_provided'],0)
        self.assertFalse(proof['runtime_admission_complete'])

    def test_missing_native_is_never_an_allowed_absent_factory(self):
        with self.assertRaises(ValueError):API.project(stub(50312,1),self.methods)

    def test_duplicate_public_or_noncanonical_body_is_rejected(self):
        for text in [self.before+'PUBLIC boom_m50312\n',
                     self.before.replace('jmp boom_diagnostic_stop_context','ret',1)]:
            with self.assertRaises(ValueError):API.project(text,self.methods)

    def test_declaration_and_native_symbol_substitution_is_rejected(self):
        for key,value in [('owner','other/Array'),('name','set'),('symbol','boom_m777'),('code_sha256','a'*64)]:
            methods=copy.deepcopy(self.methods);methods[0][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):API.project(self.before,methods)

    def test_retirement_never_accepts_a_single_operation(self):
        with self.assertRaises(ValueError):API.project(self.before,self.methods[:1])


if __name__=='__main__':unittest.main()
