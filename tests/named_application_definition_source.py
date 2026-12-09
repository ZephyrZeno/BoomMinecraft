"""Source policy separation and real-request-domain fixture contracts."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
A=load('application_definition_test_API',ROOT/'scripts/named-application-definition-source.py')
F=load('application_definition_fixture',ROOT/'tests/named_structure_definition_source.py')


class ApplicationDefinitionTests(unittest.TestCase):
    def setUp(self):
        F.QualificationTests.setUp(self);self.record['class_mirror'].update(loader=2,module=66)
        self.template['provenance']=dict(loader='application',module='66:jdk.proxy2')
        self.emission['definition']=dict(loader='application',runtime_type_id=3)
        self.capture=dict(verified=True,Context_kind=0,pending_clear=True,Context_or_Java_or_code_writes=False,
            ClassLoader_NULL=False,bootstrap_loader_key=2,actual_loader_root_matches=[2],class_name=dict(text='p.Generated'),
            expected_Classfile=dict(digest=dict(sha256=self.record['source_sha256'])),ProtectionDomain=dict(oop=0),
            argv=[4096,0,0,0,0,0,0],ClassLoader_object=dict(oop=4096),published_dynamic_Modules=[dict(module_id=66,
            loader_id=2,Module=dict(oop=8192),loader_oop=4096,actual_loader_matches_request=True,
            name=dict(text='jdk.proxy2'),packages=[dict(name='p')])])
        self.module=dict(module_id=66,loader_id=2,canonical_Module=8192,loader_oop=4096,
            publication_observed_in_clean_request=True,name='jdk.proxy2',packages=['p'])
    def qualify(self):return A.qualify(self.record,self.template,self.emission,self.raw,self.capture,self.module)

    def test_structure_does_not_become_execution_policy4(self):
        q=self.qualify();self.assertEqual((q['loader'],q['module'],q['policy']),(2,66,7))
        self.assertEqual(q['pending_provider_methods'],[77]);self.assertFalse(q['Java_execution_admitted'])
        self.assertTrue(q['original_ClassLoader_addClass_callback_required']);self.assertTrue(q['native_NULL_PD_required'])

    def test_bootstrap_profile_does_not_accept_application_record(self):
        with self.assertRaises(ValueError):A.S.qualify(self.record,self.template,self.emission,self.raw)

    def test_platform_loader_uses_its_own_qualified_nonnull_domain(self):
        self.record['class_mirror']['loader']=1
        self.template['provenance']['loader']='platform'
        self.emission['definition']['loader']='platform'
        self.capture['bootstrap_loader_key']=1
        self.capture['actual_loader_root_matches']=[1]
        self.capture['published_dynamic_Modules'][0]['loader_id']=1
        self.module['loader_id']=1
        q=self.qualify()
        self.assertEqual((q['loader'],q['policy']),(1,7))
        self.assertFalse(q['Java_execution_admitted'])

    def test_actual_loader_pd_module_and_package_cannot_be_substituted(self):
        for target,key,value in [('capture','actual_loader_root_matches',[1]),('capture','Context_kind',20),
            ('capture','ProtectionDomain',dict(oop=1)),('capture','ClassLoader_object',dict(oop=4097)),
            ('module','canonical_Module',8193),('module','packages',['other']),('module','module_id',65)]:
            container=getattr(self,target);old=copy.deepcopy(container);container[key]=value
            with self.assertRaises(ValueError,msg=key):self.qualify()
            setattr(self,target,old)

    def test_complete_original_body_is_still_checked(self):
        self.template['methods'][0]['body']['instructions'][0]['opcode']=0
        with self.assertRaises(ValueError):self.qualify()

    def test_only_matching_uninitialized_application_row_receives_policy7(self):
        q=self.qualify();row=dict(class_id=3,policy=0,ordinary_generated=True,executable_admission_pending=True,
            name='p/Generated',defining_loader=2,module=66,original_Class_SHA256=q['original_Class_SHA256'],definition_state_initialized=False)
        old=dict(rows=[row]);new=A.S.admit_definition(old,q);self.assertEqual(old['rows'][0]['policy'],0)
        self.assertEqual(new['rows'][0]['policy'],7);self.assertFalse(new['rows'][0]['target_Java_execution_admitted'])
        old['rows'][0]['defining_loader']=0
        with self.assertRaises(ValueError):A.S.admit_definition(old,q)


class BootstrapDefinitionTests(unittest.TestCase):
    def setUp(self):
        ApplicationDefinitionTests.setUp(self)
        self.record['class_mirror'].update(loader=0,module=65)
        self.template['provenance']=dict(loader='bootstrap',module='65:jdk.proxy1')
        self.emission['definition']=dict(loader='bootstrap',runtime_type_id=3)
        self.capture.update(ClassLoader_NULL=True,bootstrap_loader_key=0,actual_loader_root_matches=[0],
                            argv=[0,0,0,0,0,0,0],ClassLoader_object=dict(oop=0))
        self.capture['published_dynamic_Modules'][0].update(module_id=65,loader_id=0,loader_oop=0,name=dict(text='jdk.proxy1'))
        self.module.update(module_id=65,loader_id=0,loader_oop=0,name='jdk.proxy1')
    def qualify(self):return A.qualify_bootstrap(self.record,self.template,self.emission,self.raw,self.capture,self.module)
    def test_clean_bootstrap_definition_keeps_policy6_and_pending_code(self):
        q=self.qualify()
        self.assertEqual((q['loader'],q['module'],q['policy']),(0,65,6))
        self.assertEqual(q['pending_provider_methods'],[77]);self.assertFalse(q['Java_execution_admitted'])
        self.assertTrue(q['actual_clean_bootstrap_Module_required']);self.assertTrue(q['application_policy7_not_used'])
    def test_actual_null_loader_pd_module_and_package_cannot_be_substituted(self):
        for target,key,value in [('capture','ClassLoader_NULL',False),('capture','actual_loader_root_matches',[2]),
            ('capture','ClassLoader_object',dict(oop=4096)),('capture','ProtectionDomain',dict(oop=1)),
            ('capture','Context_kind',20),('module','loader_oop',4096),('module','canonical_Module',8193),
            ('module','module_id',66),('module','packages',['other'])]:
            container=getattr(self,target);old=copy.deepcopy(container);container[key]=value
            with self.assertRaises(ValueError,msg=key):self.qualify()
            setattr(self,target,old)
    def test_bootstrap_request_is_not_an_application_profile(self):
        with self.assertRaises(ValueError):A.qualify(self.record,self.template,self.emission,self.raw,self.capture,self.module)
        self.template['provenance']['module']='66:jdk.proxy2'
        with self.assertRaises(ValueError):self.qualify()
    def test_clean_bootstrap_qualification_still_checks_complete_original_code(self):
        self.template['methods'][0]['body']['instructions'][0]['opcode']=0
        with self.assertRaises(ValueError):self.qualify()


class ApplicationProjectionTests(unittest.TestCase):
    def setUp(self):
        self.before=('OPTION CASEMAP:NONE\n.code\n'
            'cdb_bind_generated_bootstrap_null PROC PRIVATE FRAME\n .endprolog\n ret\ncdb_bind_generated_bootstrap_null ENDP\n'
            'cdbpd_pool_valid PROC PRIVATE\n ret\ncdbpd_pool_valid ENDP\n'
            ' cmp DWORD PTR [r12+16],1\n jne cdb_bad\n test r13d,r13d\n'
            ' cmp DWORD PTR [r12+16],6\n jne cdb_t_PD_ready\n'
            ' test r15,r15\n jz cdb_t_native_boot_PD\n test rax,rax\n jz cdb_t_gap\n'
            ' mov rcx,rbx\n lea rdx,[rsp+128]\n call QWORD PTR [rsi+104]\nEND\n')
        self.fragment=(ROOT/'native/providers/named_generated_application_domain.asm.inc').read_text(encoding='utf8')
    def test_whole_source_inverse_and_original_callback_are_exact(self):
        text,proof=A.project(self.before,self.fragment)
        self.assertEqual(A.restore(text,proof),self.before)
        self.assertTrue(proof['original_addClass_callback_preserved'])
        self.assertEqual(text.count('call QWORD PTR [rsi+104]'),1)
        self.assertIn('call cdb_bind_generated_application_null',text)
    def test_duplicate_or_changed_original_boundaries_fail(self):
        with self.assertRaises(ValueError):A.project(self.before.replace('jne cdb_bad','jne other'),self.fragment)
        text,proof=A.project(self.before,self.fragment)
        with self.assertRaises(ValueError):A.restore(text.replace(' ret\n',' xor eax,eax\n ret\n'),proof)
    def test_publisher_checks_real_loader_module_owned_token_and_only_null_pd(self):
        for check in ['cmp DWORD PTR [rsi+16],7','cmp eax,3','cmp rax,QWORD PTR [r12]',
            'cmp QWORD PTR [r12+40],0','cmp DWORD PTR [rax+rcx*4],edx',
            'cmp DWORD PTR [r15+20],1','mov rax,QWORD PTR [rdi+48]','cmp rax,QWORD PTR [r15]',
            'call AcquireSRWLockExclusive','call cdbpd_acquire_exclusive',
            'mov QWORD PTR [r10+rbp*8],0','mov DWORD PTR [r11+rbp*4],1']:
            self.assertIn(check,self.fragment)
        self.assertNotIn('PUBLIC ',self.fragment)
        self.assertNotIn('mov DWORD PTR [r15+20]',self.fragment)
        self.assertIn('imul ecx,DWORD PTR [r10+12]',self.fragment)
        self.assertEqual(self.fragment.count('mov eax,DWORD PTR [rsp+40]'),2)


if __name__=='__main__':unittest.main()
