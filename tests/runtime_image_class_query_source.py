"""Source seams and complete scalar Row48 joins; no game or native execution."""
from pathlib import Path
import copy,hashlib,importlib.util,sys,tempfile,unittest
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('runtime_image_query_Source_tests',ROOT/'scripts/runtime-image-class-query-source.py')
M=importlib.util.module_from_spec(s);sys.modules[s.name]=M;s.loader.exec_module(M)
class SourceTests(unittest.TestCase):
    def setUp(self):
        self.literal=dict(type_id=21048,component=None,flags=0,loader=1,major=65,module=38,raw_access=33,superclass=4591)
        self.text=' QWORD OFFSET boom_t21048\n DWORD 4294967295,4591,1,38,0,33,65,0\n QWORD 0\n'
    def check(self,text=None,literal=None):
        return M.scalar_jcls_join(21048,33,65,65,text or self.text,literal or self.literal,128)
    def test_entire_actual_shape(self):self.assertEqual(self.check(),[0xffffffff,4591,1,38,0,33,65,0])
    def test_component_is_not_row_ClassID(self):
        with self.assertRaises(ValueError):self.check(self.text.replace('4294967295','21048'))
    def test_valid_but_wrong_module(self):
        with self.assertRaises(ValueError):self.check(self.text.replace(',38,',',39,'))
    def test_wrong_superclass(self):
        with self.assertRaises(ValueError):self.check(self.text.replace(',4591,',',4592,'))
    def test_wrong_raw_access(self):
        with self.assertRaises(ValueError):self.check(self.text.replace(',33,',',1,'))
    def test_hidden_literal(self):
        literal=dict(self.literal,flags=2)
        with self.assertRaises(ValueError):self.check(literal=literal)
    def test_wrong_literal_loader(self):
        with self.assertRaises(ValueError):self.check(literal=dict(self.literal,loader=2))
    def test_wrong_literal_major(self):
        with self.assertRaises(ValueError):self.check(literal=dict(self.literal,major=64))
    def test_component_literal_rejected(self):
        with self.assertRaises(ValueError):self.check(literal=dict(self.literal,component=4591))
    def test_wrong_TYPE_symbol(self):
        with self.assertRaises(ValueError):self.check(self.text.replace('boom_t21048','boom_t21292'))
    def test_nonzero_tail_rejected(self):
        with self.assertRaises(ValueError):self.check(self.text.replace('QWORD 0','QWORD 1'))
    def test_extra_directive_rejected(self):
        with self.assertRaises(ValueError):self.check(self.text+' DWORD 0\n')
    def test_core_complete_inverse(self):
        source=(ROOT/'native/runtime/class_loading.asm').read_text(encoding='utf8');text,proof=M.project_core(source)
        self.assertTrue(proof['whole_original_Core_inverse']);self.assertIn('call rimgq_empty_definition',text)
        self.assertIn('call AcquireSRWLockShared',text);self.assertIn('jmp boom_class_shared_archive_find',text)
    def test_changed_coverage_seam_refused(self):
        source=(ROOT/'native/runtime/class_loading.asm').read_text(encoding='utf8').replace('clf_empty:\n test r14d,r14d','clf_empty:\n test r15d,r15d')
        with self.assertRaises(ValueError):M.project_core(source)
    def test_missing_Core_validator_refused(self):
        source=(ROOT/'native/runtime/class_loading.asm').read_text(encoding='utf8').replace('class_loading_binding_valid PROC','other_binding PROC')
        with self.assertRaises(ValueError):M.project_core(source)
    def test_duplicate_Core_body_refused(self):
        source=(ROOT/'native/runtime/class_loading.asm').read_text(encoding='utf8')
        with self.assertRaises(ValueError):M.project_core(source+source)
    def test_unqualified_data_loader_refused(self):
        model=dict(verified=True,Source_only=True,rows=[dict(loader=2,name_id=1,class_id=3,module=1,flags=1)],Source_epoch=1,type_capacity=4,name_capacity=3,loader_count=3,module_count=2)
        with self.assertRaises(ValueError):M.data_assembly(model)
    def test_historical_SHA1_is_independently_checked(self):
        with tempfile.TemporaryDirectory()as folder:
            path=Path(folder)/'input';path.write_bytes(b'locked input');ref=M.P.artifact(path)
            ref['digest']['sha1']=hashlib.sha1(b'locked input').hexdigest()
            self.assertEqual(M.checked(ref),path.resolve())
            ref['digest']['sha1']='0'*40
            with self.assertRaises(ValueError):M.checked(ref)
    def test_changed_SHA256_refused(self):
        with tempfile.TemporaryDirectory()as folder:
            path=Path(folder)/'input';path.write_bytes(b'locked input');ref=M.P.artifact(path);ref['digest']['sha256']='0'*64
            with self.assertRaises(ValueError):M.checked(ref)
if __name__=='__main__':unittest.main()
