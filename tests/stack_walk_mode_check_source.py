"""Real pinned-Class mode-check bindings and immutable source/render guards."""
import copy
import importlib.util
import json
from pathlib import Path
import re
import struct
import unittest

ROOT=Path(__file__).resolve().parents[1]


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


A=module('stack_mode_check_source',ROOT/'scripts/stack-walk-mode-check-source.py')
I=module('stack_mode_check_original_Class',ROOT/'scripts/verify-translation-ir.py')
F=module('stack_mode_check_original_Frame',ROOT/'scripts/verify-batch-frames.py')
C=module('stack_mode_check_original_reader',ROOT/'scripts/constructor-provider-source.py')


class StackWalkModeCheckSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        summary_path=ROOT/'.boom/named-module-batches/ps-free-source-epoch/summary.json'
        if not summary_path.is_file():raise unittest.SkipTest('Locked original java.base input has not been prepared')
        summary=json.loads(summary_path.read_text());reader=C.RawClasses(summary)
        try:
            origin=reader.system.catalog['classes'][A.OWNER.replace('/','.')]
            raw=reader.read(dict(origin=origin))
        finally:reader.close()
        source=I.Source(raw)
        row=dict(id=4662,name=A.OWNER,method_ids=list(range(43002,43011)),origin=origin,
                 fields=[{k:f[k]for k in ('name','descriptor','access')}for f in source.fields])
        primary_dir=ROOT/'.boom/stack-walk/pinned-sources/jdk-21.0.13+3'
        primary={name:(primary_dir/name).read_bytes()for name in A.PINS}
        parent=dict(path=str(ROOT/'.boom/hidden-class-static-entry-integration-v651-a/image-a/build.json'),
                    digest=dict(size=12021,sha256=A.PARENT_SHA256))
        cls.values=dict(class_row=row,raw_class=raw,primary_sources=primary,parent=parent)
        cls.model=cls.project()

    @classmethod
    def project(cls,values=None,**overrides):
        kwargs=dict(cls.values if values is None else values)
        kwargs.update(original_methods=F.original_methods,source_reader=I.Source)
        kwargs.update(overrides)
        return A.project(**kwargs)

    def test_original_native_and_PC0_CP28_direct_call(self):
        self.assertEqual(self.model['native']['method'],43005)
        self.assertEqual(self.model['native']['declared_slot'],3)
        self.assertEqual(self.model['native']['access'],0x10a)
        self.assertIsNone(self.model['native']['code_sha256'])
        self.assertEqual(self.model['native']['Frame_flags'],32)
        self.assertEqual((self.model['caller']['method'],self.model['caller']['pc'],
            self.model['caller']['constant_pool_index']),(43006,0,28))

    def test_class_Java_VM_three_way_constant_proof(self):
        self.assertEqual(self.model['comparison_names'],['FILL_CLASS_REFS_ONLY','SHOW_HIDDEN_FRAMES','FILL_LIVE_STACK_FRAMES'])
        self.assertEqual(self.model['pool']['Java_constants'],[2,32,256])
        getter,=[r for r in self.model['all_Java_VM_mode_values']if r['name']=='GET_CALLER_CLASS']
        self.assertEqual(getter['Java_ConstantValue'],4)
        self.assertFalse(getter['compared_by_native'])

    def test_project_does_not_mutate_original_source_inputs(self):
        before=copy.deepcopy(self.values)
        self.project()
        self.assertEqual(self.values,before)

    def test_parent_receipt_must_be_actual363(self):
        for key,value in (('sha256','0'*64),('size',12020)):
            data=copy.deepcopy(self.values);data['parent']['digest'][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.project(data)

    def test_original_domain_classID_and_complete_method_namespace(self):
        for mutate in (
            lambda d:d['class_row'].update(id=4663),
            lambda d:d['class_row'].update(name='java/lang/Other'),
            lambda d:d['class_row']['origin'].update(loader='application'),
            lambda d:d['class_row']['origin'].update(source_id='mod:java.base'),
            lambda d:d['class_row']['origin'].update(generated=True),
            lambda d:d['class_row'].update(method_ids=list(range(43003,43012)))):
            data=copy.deepcopy(self.values);mutate(data)
            with self.subTest(mutate=mutate),self.assertRaises(ValueError):self.project(data)

    def test_original_source_hash_change_requires_new_admission(self):
        for mutate in (
            lambda d:d['class_row']['origin'].update(sha256='0'*64),
            lambda d:d.update(raw_class=d['raw_class']+b'\0'),
            lambda d:d['class_row'].update(fields=[])):
            data=copy.deepcopy(self.values);mutate(data)
            with self.subTest(mutate=mutate),self.assertRaises(ValueError):self.project(data)

    def test_native_Code0_modifiers_descriptor_and_annotation_are_checked(self):
        for key,value in (('access',0x109),('access',0x18a),('descriptor','()I'),
                          ('name','other'),('annotations',['IntrinsicCandidate']),('code',(b'\x04\xac',1,0))):
            def altered(raw,key=key,value=value):
                owner,methods=F.original_methods(raw);methods=copy.deepcopy(methods);methods[3][key]=value
                return owner,methods
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):self.project(original_methods=altered)

    def test_direct_caller_identity_and_full_Code_are_checked(self):
        for key,value in (('access',8),('name','<clinit>'),('descriptor','()V'),('code',None)):
            def altered(raw,key=key,value=value):
                owner,methods=F.original_methods(raw);methods=copy.deepcopy(methods);methods[4][key]=value
                return owner,methods
            with self.subTest(key=key),self.assertRaises(ValueError):self.project(original_methods=altered)

    def test_CP28_must_resolve_the_same_private_static_native(self):
        class Proxy:
            def __init__(self,raw):self.original=I.Source(raw)
            def __getattr__(self,name):return getattr(self.original,name)
            def member(self,index):
                value=self.original.member(index)
                if index==28:value=dict(value,name='callStackWalk')
                return value
        with self.assertRaises(ValueError):self.project(source_reader=Proxy)

    def test_each_primary_source_hash_and_complete_set_are_checked(self):
        for name in A.PINS:
            data=copy.deepcopy(self.values);data['primary_sources'][name]+=b'\n'
            with self.subTest(source=name),self.assertRaises(ValueError):self.project(data)
        data=copy.deepcopy(self.values);del data['primary_sources']['jvm.h']
        with self.assertRaises(ValueError):self.project(data)

    def test_model_rejects_changed_constant_order_or_comparison_set(self):
        for mutate in (
            lambda m:m['pool'].update(Java_constants=[2,4,256]),
            lambda m:m['pool'].update(Java_constants=[32,2,256]),
            lambda m:m['comparison_names'].append('GET_CALLER_CLASS'),
            lambda m:m['all_Java_VM_mode_values'][1].update(compared_by_native=True)):
            model=copy.deepcopy(self.model);mutate(model)
            with self.subTest(mutate=mutate),self.assertRaises(ValueError):A.validate(model)

    def test_model_rejects_malformed_pool_or_invented_walk_capability(self):
        for mutate in (
            lambda m:m['pool'].update(bytes=24),
            lambda m:m['pool'].update(ABI=2),
            lambda m:m['pool'].update(reserved=1),
            lambda m:m['policy'].update(stack_walk_performed=True),
            lambda m:m['policy'].update(Windows_imports=['RtlCaptureStackBackTrace']),
            lambda m:m['policy'].update(persistent_roots=['fakeRoot'])):
            model=copy.deepcopy(self.model);mutate(model)
            with self.subTest(mutate=mutate),self.assertRaises(ValueError):A.validate(model)

    def test_readonly32_bytes_are_exact_and_have_no_pointer_relocations(self):
        asm=A.data_assembly(self.model)
        self.assertNotIn('EXTERN',asm);self.assertNotIn('OFFSET',asm);self.assertNotIn('.data',asm)
        body=asm.split(A.POOL+' DWORD ',1)[1].removesuffix('END\n')
        words=[]
        for line in ('DWORD '+body).splitlines():
            self.assertTrue(line.startswith('DWORD ')or line.startswith(' DWORD '))
            for token in line.strip().removeprefix('DWORD ').split(','):
                words.append(int(token[:-1],16)if token.endswith('h')else int(token))
        raw=struct.pack('<8I',*words)
        self.assertEqual(raw,struct.pack('<8I',A.MAGIC,1,32,0,2,32,256,0))

    def test_original_Frame_adapter_has_a_same_address_external_alias(self):
        asm=A.facade_assembly(self.model,F.native_adapter)
        original=F.native_adapter(43005,4662,A.POOL,A.SERVICE,0)
        body=asm.split('PUBLIC '+A.EXTERNAL+'\n',1)[1].removesuffix('\nEND\n')
        self.assertEqual(body.replace(A.EXTERNAL+' LABEL BYTE\n',''),original)
        self.assertIn('boom_m43005_native PROC\n'+A.EXTERNAL+' LABEL BYTE\n',asm)
        self.assertNotIn('boom_provider_stack_walk_service',asm)
        self.assertNotIn('doStackWalk',asm)

    def test_facade_rejects_a_nonstandard_Frame_or_extra_runtime_call(self):
        with self.assertRaises(ValueError):A.facade_assembly(self.model,lambda *args:'ret\n')

    def test_kernel_envelope_imports_only_the_unique_readonly_pool(self):
        kernel='.code\nPUBLIC '+A.SERVICE+'\n'+A.SERVICE+' PROC\n ret\n'+A.SERVICE+' ENDP\n'
        asm=A.runtime_assembly(kernel)
        self.assertIn('EXTERN '+A.POOL+':BYTE\n'+kernel,asm)
        self.assertEqual(asm.count('EXTERN '),1)
        for bad in (kernel+'.data\nstate QWORD 0\n',kernel+'EXTERN GetCurrentThreadId:PROC\n',
                    kernel.replace(' ret\n',' call boom_trace_head\n ret\n')):
            with self.subTest(bad=bad),self.assertRaises(ValueError):A.runtime_assembly(bad)


if __name__=='__main__':unittest.main()
