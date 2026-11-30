"""Pure original-source/current-domain guards; never builds or executes ASM.

Run with --inputs MANIFEST --output RECEIPT. The manifest supplies explicit
Artifact paths, so no local capture directory is a formal test dependency.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.dont_write_bytecode=True


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


A=module('stack_walk_current_source',ROOT/'scripts/stack-walk-current-source.py')
I=module('stack_walk_current_original_IR',ROOT/'scripts/verify-translation-ir.py')
F=module('stack_walk_current_original_Frame',ROOT/'scripts/verify-batch-frames.py')


def ref(path):
    path=Path(path).resolve(strict=True)
    with path.open('rb')as stream:digest=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=digest))


def checked(value):
    A.artifact(value)
    if ref(value['path'])!=value:raise ValueError('Source Artifact changed: '+value['path'])
    return Path(value['path'])


def inputs(path):
    manifest=json.loads(Path(path).read_bytes())
    if manifest.get('schema')!='stack_walk_current_source_inputs_v1':raise ValueError('Explicit source manifest required')
    refs=manifest['inputs']
    if set(refs)!=A.AUTHORITY_KEYS|{'kernel'}:raise ValueError('Complete source input set required')
    files={key:checked(value)for key,value in refs.items()}
    values={key:json.loads(files[key].read_bytes())for key in
        ('contract','class_inventory','current_domain','callback_machine','typed_request','typed_verification')}
    return refs,values,files['Classfile'].read_bytes(),files['kernel'].read_text()


class StackWalkCurrentSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path=os.environ.get('STACK_WALK_CURRENT_SOURCE_INPUTS')
        if not path:raise unittest.SkipTest('Supply explicit --inputs source manifest')
        cls.refs,cls.data,cls.raw,cls.kernel=inputs(path)
        cls.model=cls.project()

    @classmethod
    def project(cls,data=None,raw=None,ir_api=I,frame_api=F,refs=None):
        d=cls.data if data is None else data
        proof=d['typed_verification']
        if not(proof['verified']and proof['inputs_before_after_equal']and proof['actual_build']==d['contract']['actual_build']
            and proof['typed_request']==cls.refs['typed_request']):raise ValueError('Typed capture authority differs')
        return A.project(d['contract'],d['class_inventory'],cls.raw if raw is None else raw,d['current_domain'],
            d['callback_machine'],d['typed_request'],ir_api=ir_api,frame_api=frame_api,
            source_refs={k:v for k,v in(cls.refs if refs is None else refs).items()if k!='kernel'})

    def rejection(self,mutations):
        for mutate in mutations:
            data=copy.deepcopy(self.data);mutate(data)
            with self.subTest(mutate=mutate),self.assertRaises(ValueError):self.project(data)

    def test_real_original_Code_native_Frame_and_complete_CP_call_coverage(self):
        self.assertEqual([d['uid']for d in self.model['declarations']],[43032,43033])
        self.assertEqual([d['Frame_flags']for d in self.model['declarations']],[32,32])
        self.assertTrue(all(d['access']==0x102 and d['Code']is None for d in self.model['declarations']))
        self.assertEqual([(c['caller_uid'],c['PC'],c['CP'])for c in self.model['callsites']],[(43030,39,298),(43031,35,306)])
        self.assertEqual(self.model['callback']['Code_bytes'],82)
        self.assertFalse(self.model['original_callback_execution_verified'])

    def test_projection_does_not_mutate_authority_inputs(self):
        before=copy.deepcopy(self.data);self.project();self.assertEqual(self.data,before)

    def test_all_original_declarations_are_locked_to_raw_Classfile(self):
        self.rejection((lambda d:d['class_inventory'].update(id=4664),
            lambda d:d['class_inventory']['origin'].update(loader='application'),
            lambda d:d['class_inventory']['origin'].update(source_id='other:java.base'),
            lambda d:d['class_inventory']['origin'].update(generated=True),
            lambda d:d['class_inventory']['origin'].update(sha256='0'*64),
            lambda d:d['class_inventory']['method_ids'].__setitem__(21,43005),
            lambda d:d['class_inventory'].update(fields=[])))
        with self.assertRaises(ValueError):self.project(raw=self.raw+b'\0')

    def test_native_private_instance_declaration_Code_and_Frame_are_not_invented(self):
        self.rejection((lambda d:d['contract']['methods']['43032'].update(declared_slot=20),
            lambda d:d['contract']['methods']['43032'].update(access=0x109),
            lambda d:d['contract']['methods']['43033'].update(descriptor='()I'),
            lambda d:d['contract']['methods']['43033'].update(Code_length=1),
            lambda d:d['contract']['methods']['43032'].update(source_Frame_flags=40)))

    def test_real_CP_target_cannot_be_redirected_to_another_native(self):
        class Proxy:
            def __init__(self,raw):self.original=I.Source(raw)
            def __getattr__(self,name):return getattr(self.original,name)
            def member(self,index):
                value=self.original.member(index)
                return dict(value,name='checkStackWalkModes')if index==298 else value
        with self.assertRaises(ValueError):self.project(ir_api=type('IR',(),dict(Source=Proxy,stream=staticmethod(I.stream))))

    def test_current_callback_requires_real_original_entry_body_unwind_and_Trace(self):
        self.rejection((lambda d:d['contract']['methods']['43024'].update(Code_SHA256='0'*64),
            lambda d:d['callback_machine']['functions'][0].update(entry_leaf_jmp_to_actual_Frame_body_exact=False),
            lambda d:d['callback_machine']['functions'][0].update(whole_unwind_bytes_equal=False),
            lambda d:d['callback_machine']['functions'][0].update(TraceRow_flags=128),
            lambda d:d['callback_machine']['functions'][0].update(original_Code_bytes=0)))

    def test_current_parent_and_proof_realms_cannot_be_substituted(self):
        self.rejection((lambda d:d['contract']['actual_build']['digest'].update(sha256='0'*64),
            lambda d:d['current_domain']['actual_build']['digest'].update(sha256='0'*64),
            lambda d:d['callback_machine']['actual_build']['digest'].update(sha256='0'*64),
            lambda d:d['typed_request'].update(actual_build_sha256='0'*64),
            lambda d:d['typed_verification'].update(verified=False)))

    def test_heap_global_identity_and_FMAP_named_relocations_are_required(self):
        self.rejection((lambda d:d['current_domain'].update(MHRM_Q16_equals_JCLS_Q48=False),
            lambda d:d['current_domain'].update(MHRM_Q16_ADDR64_target='equal_but_different_cell'),
            lambda d:d['current_domain']['normal_FMAPs'][0].update(thunk_binds_current_RTYP=False),
            lambda d:d['current_domain']['normal_FMAPs'][0]['exact_three_named_COFF_relocations'][1].__setitem__(1,'old_RTYP')))

    def test_each_original_reference_scalar_field_and_subtype_offset_is_checked(self):
        self.rejection((lambda d:d['current_domain']['normal_FMAPs'][0].update(name='mode'),
            lambda d:d['current_domain']['normal_FMAPs'][1]['rows'][0].update(offset=48),
            lambda d:d['current_domain']['normal_FMAPs'][1]['rows'][1].update(offset=40),
            lambda d:d['current_domain']['normal_FMAPs'][3].update(source_original_field_table_exact=False)))
        data=copy.deepcopy(self.data);row=data['current_domain']['normal_FMAPs'][1]
        raw=bytearray.fromhex(row['FMAP32_hex']);raw[16]=1;row['FMAP32_hex']=raw.hex()
        with self.assertRaises(ValueError):self.project(data)

    def test_current_RTYP_JCLS_Trace_capacity_and_ABI_must_match(self):
        for group,key,offset in(('current_domain','current_RTYP_header_hex',4),('current_domain','current_RTYP_header_hex',12),
            ('callback_machine','current_JCLS_header_hex',12),('callback_machine','current_TracePool_header_hex',4),
            ('callback_machine','current_TracePool_header_hex',16)):
            data=copy.deepcopy(self.data);raw=bytearray.fromhex(data[group][key]);raw[offset]^=1;data[group][key]=raw.hex()
            with self.subTest(key=key,offset=offset),self.assertRaises(ValueError):self.project(data)

    def test_real_typed_domain_and_native_PC39_cannot_be_guessed_from_Context36(self):
        self.rejection((lambda d:d['typed_request'].update(source_direct_call_PC=36),
            lambda d:d['typed_request'].update(CP=279),
            lambda d:d['typed_request'].update(raw8_and_operand8_and_RAX_cross_checks=False),
            lambda d:d['typed_request']['actual_receiver'].update(type_id=4663),
            lambda d:d['typed_request']['actual_receiver'].update(refs=5),
            lambda d:d['typed_request']['actual_frames_array'].update(type_id=58257),
            lambda d:d['typed_request']['actual_frames_array'].update(shift=0)))

    def test_observed_mode_continuation_bounds_and_reserved_array_slots_are_preserved(self):
        self.rejection((lambda d:d['typed_request']['rawargv'].__setitem__(1,2),
            lambda d:d['typed_request']['rawargv'].__setitem__(3,1),
            lambda d:d['typed_request']['rawargv'].__setitem__(4,1),
            lambda d:d['typed_request']['rawargv'].__setitem__(5,9),
            lambda d:d['typed_request']['rawargv'].__setitem__(6,1),
            lambda d:d['typed_request']['reserved_elements_0_and_1'].__setitem__(0,1),
            lambda d:d['typed_request']['receiver_source_fields']['mode'].update(value=2),
            lambda d:d['typed_request']['receiver_source_fields']['thread'].update(width=4)))

    def test_observation_is_not_relabelled_as_Java_execution(self):
        self.rejection((lambda d:d['typed_request'].update(callback_or_stackwalk_implementation_executed=True),
            lambda d:d['typed_request'].update(program_code_Context_heap_or_metadata_written=True)))

    def test_mutated_models_cannot_emit_a_different_pool_or_native(self):
        for mutate in(lambda m:m['fields'][0].update(field_id=27858),lambda m:m['fields'][1].update(reference=True),
            lambda m:m['fields'][1]['rows'][0].update(offset=48),lambda m:m['callsites'][0].update(PC=36),
            lambda m:m['current_dimensions'].update(type_capacity=111984),
            lambda m:m['pointer_bindings'].update({'16':'copied_heap_cell'}),
            lambda m:m['callback'].update(entry_symbol='controlled_callback'),
            lambda m:m.update(original_callback_execution_verified=True),lambda m:m.update(runtime_admission=True),
            lambda m:m['source_refs'].pop('typed_verification')):
            model=copy.deepcopy(self.model);mutate(model)
            with self.subTest(mutate=mutate),self.assertRaises(ValueError):A.pool_assembly(model)
            with self.subTest(native=mutate),self.assertRaises(ValueError):A.native_assembly(model,frame_api=F)

    def test_pool_is_SWCP144_readonly_current_domain_and_original_callback_only(self):
        text,imports=A.pool_assembly(self.model)
        self.assertIn('.const\n',text);self.assertNotIn('.data',text);self.assertNotIn('.code',text)
        self.assertEqual(re.findall(r'(?m)^PUBLIC (\w+)$',text),[A.POOL])
        self.assertIn('DWORD 053574350h,1,1,128',text)
        self.assertIn('DWORD 4663,4664,4669,4674',text)
        self.assertEqual(len(re.findall(r'OFFSET \w+',text)),15)
        self.assertEqual(len(imports),14)
        self.assertNotIn('43005',text)
        self.assertIn('QWORD OFFSET boom_field_map27858',text)
        self.assertIn('QWORD OFFSET boom_m43024',text)

    def test_original_native_Frame_identity_and_finite_pending_finally_inverse(self):
        text,imports=A.native_assembly(self.model,frame_api=F)
        self.assertEqual(re.findall(r'(?m)^PUBLIC (\w+)$',text),['boom_m43032','boom_m43032_native','boom_m43033','boom_m43033_native'])
        self.assertNotIn('43005',text)
        for uid,_,_,_,op in A.DECLS:
            fragment=A._facade(uid,op,F)
            self.assertLess(fragment.index('cmp QWORD PTR [rcx+16],0'),fragment.index('call boom_class_ensure32'))
            self.assertIn('movdqu XMMWORD PTR [rsp+104],xmm0',fragment)
            self.assertIn('movdqu XMMWORD PTR [rsp+120],xmm0',fragment)
            self.assertIn('sub DWORD PTR [rsp+116],1',fragment)
            self.assertLess(fragment.index(f'cmp DWORD PTR [rsp+104],0'),fragment.rindex('cmp DWORD PTR [rcx],0'))
            self.assertIn('lea r8,boom_trace_method'+str(uid),fragment)
            self.assertIn(f'mov r9d,{op}\n jmp {A.SERVICE}',fragment)
            restored=fragment
            restored=restored.replace('sub rsp,152','sub rsp,120').replace('.allocstack 152','.allocstack 120').replace('add rsp,152','add rsp,120')
            restored=restored.replace(f' cmp QWORD PTR [rcx+16],0\n jne boom_m{uid}_zero\n','',1)
            restored=restored.replace(f' mov rcx,QWORD PTR [rsp+32]\n cmp DWORD PTR [rcx],0\n jne boom_m{uid}_zero\n cmp QWORD PTR [rcx+16],0\n jne boom_m{uid}_zero\n',
                ' mov rcx,QWORD PTR [rsp+32]\n',1)
            restored=restored.replace(f' cmp DWORD PTR [rcx],0\n jne boom_m{uid}_entered_error\n cmp QWORD PTR [rcx+16],0\n jne boom_m{uid}_entered_error\n','',1)
            restored=restored.replace(' mov r10,QWORD PTR [rsp+32]\n movdqu xmm0,XMMWORD PTR [r10]\n movdqu XMMWORD PTR [rsp+104],xmm0\n movdqu xmm0,XMMWORD PTR [r10+16]\n movdqu XMMWORD PTR [rsp+120],xmm0\n','',1)
            restored=restored.replace(f' cmp DWORD PTR [rsp+104],0\n jne boom_m{uid}_restore_first\n cmp QWORD PTR [rsp+120],0\n jne boom_m{uid}_restore_first\n','',1)
            restored=restored.replace(f' cmp QWORD PTR [rcx+16],0\n jne boom_m{uid}_zero\n','',1)
            restored=restored.replace(f'boom_m{uid}_restore_first:\n sub DWORD PTR [rsp+116],1\n movdqu xmm0,XMMWORD PTR [rsp+104]\n movdqu XMMWORD PTR [rcx],xmm0\n movdqu xmm0,XMMWORD PTR [rsp+120]\n movdqu XMMWORD PTR [rcx+16],xmm0\n jmp boom_m{uid}_zero\n','',1)
            self.assertEqual(restored,F.native_adapter(uid,4663,A.POOL,A.SERVICE,op))

    def test_standard_adapter_drift_fails_closed_instead_of_silent_patch(self):
        class Changed:
            @staticmethod
            def native_adapter(*args):return F.native_adapter(*args).replace('sub rsp,120','sub rsp,136')
        with self.assertRaises(ValueError):A.native_assembly(self.model,frame_api=Changed)

    def test_kernel_wrapper_has_actual_imports_equates_and_preserves_complete_kernel(self):
        text=A.runtime_assembly(self.kernel)
        self.assertIn(self.kernel,text)
        self.assertEqual(set(re.findall(r'(?m)^EXTERN (\w+):PROC$',text)),set(A.RUNTIME_PROCS))
        for name,value in(('SW_SUPPORTED_MODE',6),('SW_BUFFER_START',2),('SW_NATIVE_FIRST',43032),('SW_NATIVE_FETCH',43033)):
            self.assertEqual(text.count(f'{name} EQU {value}\n'),1)
        self.assertNotIn('boom_m43005',text)
        self.assertTrue(text.endswith('\nEND\n'))

    def test_kernel_interface_and_extra_provider_are_not_silently_accepted(self):
        for source in(self.kernel+'\n call unknown_runtime\n',self.kernel+'\nPUBLIC boom_m43005\n',
            self.kernel+'\n'+A.POOL+' QWORD 0\n'):
            with self.subTest(source=source[-70:]),self.assertRaises(ValueError):A.runtime_assembly(source)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    manifest=ref(args.inputs);refs,_,_,_=inputs(args.inputs)
    locked=[manifest,*refs.values(),ref(__file__),ref(A.__file__),ref(I.__file__),ref(F.__file__)]
    os.environ['STACK_WALK_CURRENT_SOURCE_INPUTS']=str(args.inputs.resolve())
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(StackWalkCurrentSourceTests))
    unchanged=all(ref(item['path'])==item for item in locked)
    receipt=dict(verified=result.wasSuccessful()and result.testsRun>0 and not result.skipped and unchanged,
        source_tests_run=result.testsRun,failures=len(result.failures),errors=len(result.errors),skips=len(result.skipped),
        source_model_schema='source_bound_current_Class_only_StackWalker_v1',actual_original_natives=2,
        original_callback_execution_verified=False,machine_or_Native_or_Guest_executed=False,
        inputs_before_after_equal=unchanged,inputs=locked)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open('x',encoding='utf8',newline='\n')as stream:json.dump(receipt,stream,indent=2);stream.write('\n')
    print(json.dumps(dict(verification=ref(args.output),verified=receipt['verified'])),flush=True)
    return 0 if receipt['verified']else 1


if __name__=='__main__':raise SystemExit(main())
