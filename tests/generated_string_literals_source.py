"""Original ldc constants and ASM cache/intern protocol source tests."""
import copy
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
A=load('generated_strings_test_API',ROOT/'scripts/generated-string-literals-source.py')
F=load('generated_strings_raw_fixture',ROOT/'tests/named_generated_class_namespace_source.py')


class GeneratedStringTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        entries=[b'\1\0\3p/G',b'\7\0\1',b'\1\0\20java/lang/Object',b'\7\0\3',
                 b'\1\0\4load',b'\1\0\3()V',b'\1\0\4Code',b'\1\0\3abc',b'\10\0\10',b'\10\0\10']
        code=struct.pack('>HHI',1,0,7)+bytes([18,9,87,18,10,87,177])+b'\0\0\0\0'
        blob=b'\xca\xfe\xba\xbe\0\0\0A'+struct.pack('>H',11)+b''.join(entries)
        blob+=struct.pack('>7H',0x31,2,4,0,0,1,9)+struct.pack('>4HI',5,6,1,7,len(code))+code+b'\0\0'
        # Method access is the final 9 in the prefix above; declaration follows.
        cf=Path(self.temp.name)/'Generated.class';cf.write_bytes(blob)
        source=Path(self.temp.name)/'String.class';source.write_bytes(F.class_bytes('java/lang/String','java/lang/Object',0x31,
            [('value','[B',0x12),('coder','B',0x12),('hash','I',2),('hashIsZero','Z',2)]))
        raw=A.N.I.Source(blob);body=dict(max_stack=1,max_locals=0,code_length=7,instructions=[
            dict(pc=0,opcode=18,operand={'Constant':9}),dict(pc=2,opcode=87,operand='None'),
            dict(pc=3,opcode=18,operand={'Constant':10}),dict(pc=5,opcode=87,operand='None'),
            dict(pc=6,opcode=177,operand='None')],handlers=[])
        body['instructions']=list(A.N.I.stream(raw.code(raw.methods[0])['bytes']))
        body['blocks']=[dict(start=0,end=7,first_instruction=0,instruction_count=5,successors=[],handlers=[])]
        body['contains_legacy_subroutines']=False
        self.template=dict(schema=1,symbolic_decode_complete=True,key='strings-fixture',name=raw.name,
            input=dict(class_file=A.N.A.artifact(cf)),constants=[dict(index=i,used_symbol={'StringUtf16':[97,98,99]})for i in(9,10)],
            methods=[dict(name='load',descriptor='()V',access=9,body=body)])
        self.source=A.N.A.artifact(source)
        self.shape=dict(class_id=7,source_sha256=self.source['digest']['sha256'],payload_bytes=14,
            value_offset=0,coder_offset=12,hash_offset=8,hash_is_zero_offset=13)

    def project(self):return A.project(self.template,[9,10],self.source,self.shape,type_id=99)

    def test_deduplicates_values_but_preserves_both_cp_getters(self):
        text,model=self.project()
        self.assertEqual(model['unique_values'],[[97,98,99]])
        self.assertEqual(model['root_cells'],2)
        self.assertEqual([r['index']for r in model['bindings']],[0,0])
        self.assertEqual(text.count(' call boom_java_string_intern\n'),2)
        self.assertEqual(text.count(' lock cmpxchg '),2)
        self.assertIn('cmp QWORD PTR [rbx+16],0',text)
        self.assertTrue(model['root_registration_required']);self.assertFalse(model['roots_registered'])

    def test_original_class_or_utf16_binding_change_is_rejected(self):
        self.template['constants'][0]['used_symbol']['StringUtf16']=[98]
        with self.assertRaises(ValueError):self.project()

    def test_only_original_ldc_strings_are_accepted(self):
        with self.assertRaises(ValueError):A.project(self.template,[1],self.source,self.shape,type_id=99)
        with self.assertRaises(ValueError):A.project(self.template,[10,9],self.source,self.shape,type_id=99)

    def test_changed_original_method_body_is_rejected(self):
        self.template['methods'][0]['body']['instructions'][0]['opcode']=19
        with self.assertRaises((ValueError,AssertionError)):self.project()

    def test_unbound_or_overlapping_string_layout_is_rejected(self):
        for key,value in [('source_sha256','0'*64),('coder_offset',8),('value_offset',8),('payload_bytes',10)]:
            saved=copy.deepcopy(self.shape);self.shape[key]=value
            with self.assertRaises(ValueError):self.project()
            self.shape=saved

    def test_utf16_java_hash_and_pool_are_deterministic(self):
        text,model=self.project();other,again=self.project()
        self.assertEqual((text,model),(other,again))
        self.assertEqual(model['java_hashes'],[96354])
        self.assertIn('DWORD 3,000017862h',text)


if __name__=='__main__':unittest.main()
