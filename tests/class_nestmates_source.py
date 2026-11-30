"""Small parsed-Class source/refusal contracts, not a native execution suite."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import re
import unittest
ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
A=module('nestmates_source',ROOT/'scripts/class-nestmates-source.py')
F=module('nestmates_standard_native_Frame',ROOT/'scripts/verify-batch-frames.py')
B=module('nestmates_source_Class_builder',ROOT/'tests/method_handle_method_init_source.py')

def fixture(*,access=0x109,slot=21,annotation=False):
    methods=[('f'+str(i),'()V',0x109,False)for i in range(22)]
    methods[slot]=('areNestMates','(Ljava/lang/Class;Ljava/lang/Class;)Z',access,annotation)
    raw=B.original_class('jdk/internal/reflect/Reflection',methods=methods)
    row=dict(id=12445,name='jdk/internal/reflect/Reflection',method_ids=list(range(117013,117035)),
        origin=dict(loader='bootstrap',source_id='jdk:java.base',sha256=hashlib.sha256(raw).hexdigest()))
    return row,raw

def project():
    row,raw=fixture();return A.project(row,raw,F.original_methods,source_epoch=17)

def proc(source,name):
    return re.search(r'^'+name+r' PROC(?: PRIVATE)?(?: FRAME)?\n.*?^'+name+r' ENDP\n',source,re.M|re.S)[0]

class NestmatesSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kernel=A.KERNEL.read_text();cls.old=A.ORIGINAL_HELPERS.read_text()
        cls.model=project();cls.units,cls.facts=A.render(cls.model,F.native_adapter)
    def test_source_native_exact_UID_slot_static_descriptor_Code0(self):
        n=self.model['native']
        self.assertEqual((n['class_id'],n['method'],n['declared_slot'],n['access'],n['code_sha256']),(12445,117034,21,0x109,None))
    def test_primitive_array_wrapper_not_in_native_domain(self):
        self.assertEqual(self.model['InstanceKlass_kinds'],[1,2])
        self.assertFalse(self.model['primitive_array_native_semantics_claimed'])
        self.assertFalse(self.model['unknown_nest_supported'])
    def test_project_is_pure(self):
        row,raw=fixture();before=copy.deepcopy(row);A.project(row,raw,F.original_methods,source_epoch=17)
        self.assertEqual(row,before)
    def test_wrong_original_Class_domain_rejected(self):
        for key,value in(('id',12446),('name','java/lang/Class')):
            row,raw=fixture();row[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):A.project(row,raw,F.original_methods,source_epoch=17)
        for key,value in(('loader','application'),('source_id','user'),('generated',True)):
            row,raw=fixture();row['origin'][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):A.project(row,raw,F.original_methods,source_epoch=17)
    def test_Class_SHA_and_namespace_change_rejected(self):
        row,raw=fixture();row['origin']['sha256']='0'*64
        with self.assertRaises(ValueError):A.project(row,raw,F.original_methods,source_epoch=17)
        for ids in([1],list(range(117014,117036)),[117013]*22):
            row,raw=fixture();row['method_ids']=ids
            with self.subTest(ids=ids[:2]),self.assertRaises(ValueError):A.project(row,raw,F.original_methods,source_epoch=17)
    def test_native_access_Code_annotation_or_slot_changes_rejected(self):
        for kwargs in(dict(access=9),dict(access=0x189),dict(slot=20),dict(annotation=True)):
            row,raw=fixture(**kwargs)
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):A.project(row,raw,F.original_methods,source_epoch=17)
    def test_epoch_is_explicit(self):
        row,raw=fixture()
        for epoch in(0,-1,2**64,True):
            with self.subTest(epoch=epoch),self.assertRaises(ValueError):A.project(row,raw,F.original_methods,source_epoch=epoch)
    def test_metadata_only_ROM64_no_per_class_nest_rows_duplicated(self):
        rom=A.render_rom(self.model)
        self.assertIn('DWORD 054534E4Ah,1,64,64\n',rom)
        self.assertEqual(rom.count('QWORD '),2)
        self.assertEqual(rom.count('OFFSET '),4)
        self.assertNotIn('111959',rom);self.assertNotIn('.data',rom)
    def test_source_model_domain_mutations_rejected(self):
        for key,value in(('InstanceKlass_kinds',[1]),('complete_nest_status',2),('unknown_nest_supported',True),
                          ('primitive_array_native_semantics_claimed',True),('target_initialized',True),('new_oop_roots',['root'])):
            m=copy.deepcopy(self.model);m[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):A.render_rom(m)
    def test_source_helper_complete_inverse(self):
        helper,facts=A.shared_class_helper(self.old)
        original=proc(self.old,'mhmm_class_source_ok')
        self.assertEqual(helper.replace('jnst_','mhmm_'),original)
        self.assertTrue(facts['complete_source_inverse']);self.assertFalse(facts['old_private_helper_imported'])
    def test_private_helper_missing_duplicate_rejected(self):
        old=proc(self.old,'mhmm_class_source_ok')
        for source in(self.old.replace('mhmm_class_source_ok ENDP','bad ENDP'),self.old+old):
            with self.subTest(),self.assertRaises(ValueError):A.shared_class_helper(source)
    def test_service_only_public_typeid_import(self):
        service=self.units['reflection-nestmates-service']
        self.assertEqual(re.findall(r'^EXTERN (\w+):PROC$',service,re.M),['boom_java_class_typeid'])
        self.assertNotRegex(service,r'EXTERN (?:mhmm|jnst)_')
        self.assertNotIn('boom_class_ensure32',service)
        self.assertNotIn('boom_object_new',service)
        self.assertNotIn('boom_mhn_method_owner_enter',service)
    def test_unknown_procedure_or_private_extern_rejected(self):
        for kernel in(self.kernel.replace('call boom_java_class_typeid','call boom_unknown',1),
                      'EXTERN mhmm_class_source_ok:PROC\n'+self.kernel):
            with self.subTest(),self.assertRaises(ValueError):A.render_runtime(self.model,kernel=kernel)
    def test_all_private_branch_targets_exist(self):
        service=self.units['reflection-nestmates-service']
        names=re.findall(r'^(\w+)(?::| PROC(?: PRIVATE)?(?: FRAME)?$)',service,re.M)
        self.assertEqual(len(names),len(set(names)))
        targets=set(re.findall(r'^\s*(?:call|j\w+) (jnst_\w+)\s*$',service,re.M))
        self.assertFalse(targets-set(names))
    def test_left_host_lookup_precedes_right_Class(self):
        service=proc(self.kernel,'boom_class_nestmates_service')
        first=service.index('call jnst_host');second=service.index('mov r8,QWORD PTR [rsi+8]')
        self.assertLess(first,second)
        self.assertIn('cmp eax,2\n je jnst_unsupported',service[first:second])
        self.assertEqual(service.count('call jnst_host'),2)
    def test_complete_source_host_and_loader_package_relation(self):
        host=proc(self.kernel,'jnst_host')
        for check in('cmp DWORD PTR [r10+20],1','cmp DWORD PTR [r11+20],1',
                     'cmp DWORD PTR [r11+16],edx','cmp ecx,DWORD PTR [r11+8]',
                     'cmp ecx,DWORD PTR [r11+12]'):
            self.assertIn(check,host)
        self.assertNotRegex(host,r'\b(?:call|jmp) boom_')
    def test_TYPES1_and2_not_Class_flags_are_classification_authority(self):
        host=proc(self.kernel,'jnst_host')
        self.assertIn('mov ecx,DWORD PTR [rax+8]\n cmp ecx,1',host)
        self.assertIn('cmp ecx,2',host)
        self.assertNotIn('DWORD PTR [rax+24]',host)
    def test_pool_metadata_and_epoch_pointer_domains_joined(self):
        body=proc(self.kernel,'boom_class_nestmates_service')
        for text in('cmp QWORD PTR [rdi+16],r13','cmp QWORD PTR [rdi+24],r12',
                     'cmp QWORD PTR [rdi+32],r10','cmp QWORD PTR [rdi+40],r11',
                     'cmp rax,QWORD PTR [r11+48]','cmp QWORD PTR [r11+80],r12',
                     'cmp QWORD PTR [r11+88],r10'):
            self.assertIn(text,body)
    def test_no_Class_access_alias_or_Java_owned_field_store(self):
        self.assertNotIn('access_domain_alias',self.kernel)
        self.assertNotRegex(self.kernel,r'mov (?:DWORD|QWORD|BYTE) PTR \[(?:rsi|r12|r13|r14|r15)')
    def test_success_does_not_touch_Context_location_pending_VMplan(self):
        self.assertIn('cmp QWORD PTR [rbx+16],0\n jne jnst_zero',self.kernel)
        writes=re.findall(r'^ mov (?:DWORD|QWORD) PTR \[rbx[^\]]*\],.*$',self.kernel,re.M)
        self.assertEqual(writes,[' mov DWORD PTR [rbx],7',' mov DWORD PTR [rbx],20'])
    def test_standard_facade_byte_replay_and_leaf_native(self):
        facade=self.units['reflection-nestmates-native']
        expected=F.native_adapter(117034,12445,A.POOL,A.SERVICE,0)
        self.assertIn(expected,facade)
        self.assertIn('boom_m117034_native PROC\n',facade)
        self.assertIn('lea rcx,boom_class12445\n',facade)
        self.assertEqual(re.findall(r'^PUBLIC (\w+)$',facade,re.M),['boom_m117034','boom_m117034_native'])
    def test_facade_rejects_bypass_of_original_class_ensure(self):
        def broken(*args):return F.native_adapter(*args).replace('call boom_class_ensure32','nop')
        with self.assertRaises(ValueError):A.render_facade(self.model,broken)
    def test_original_source_files_unchanged_by_render(self):
        files=[A.KERNEL,A.ORIGINAL_HELPERS,ROOT/'scripts/verify-batch-frames.py']
        before=[hashlib.sha256(p.read_bytes()).hexdigest()for p in files]
        A.render(self.model,F.native_adapter)
        self.assertEqual(before,[hashlib.sha256(p.read_bytes()).hexdigest()for p in files])

if __name__=='__main__':unittest.main()
