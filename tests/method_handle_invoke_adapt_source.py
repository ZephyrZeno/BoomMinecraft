"""Independent Classfile/source and readonly ABI boundaries for true invoke."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m);return m


OLD=load('invoke_adapt_existing_Classfile_fixture',ROOT/'tests/method_handle_sigpoly_call_source.py')
API=load('invoke_adapt_source_under_test',ROOT/'scripts/method-handle-invoke-adapt-source.py')
AS_TYPE=bytes.fromhex('2b2ab40003a600052ab02a2bb600444d2cc600052cb02a2a2bb60047b6004ab0')


def fixture(descriptor='()Ljava/lang/String;',**kwargs):
    return OLD.Fixture('invoke',descriptor,**kwargs)


def packet(f,kind,args,result):
    obj=f.bspc['canonical_type_ids']['Object']
    return struct.pack('<8I2Q2IQ',0x4e475342,2,64,64+4*len(args),kind,len(args),len(args),obj,
                       f.bspc['source_epoch'],f.bspc['namespace_token'],f.bspc['type_capacity'],1,0)+struct.pack('<'+'I'*len(args),*([obj]*len(args)))


def project(f,**overrides):
    values=dict(caller=f.caller,raw_class=f.raw_class,method_handle=f.method_handle,raw_handle=f.raw_handle,
        constant=f.constant,opcode=f.opcode,selected_methods=f.selected,bspc=f.bspc,sorts=bytes(f.sorts),
        ir_api=OLD.IR,frame_api=OLD.FRAME,split_descriptor=OLD.split_descriptor,
        resolve_type=lambda loader,d:f.ids[d],canonicalize=lambda kind,args,result:packet(f,kind,args,result))
    values.update(overrides);return API.project_site(**values)


def pool_fixture():
    cls=OLD.Classfile('java/lang/invoke/MethodHandle')
    for index in range(12):cls.method('unused'+str(index),'()V',0x400)
    cls.method('asType','(Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;',17,AS_TYPE)
    raw=cls.bytes();sha=hashlib.sha256(raw).hexdigest()
    row=dict(id=4941,name='java/lang/invoke/MethodHandle',access=1,method_ids=list(range(46742,46755)),
             origin=dict(loader='bootstrap',source_id='jdk:java.base',sha256=sha))
    selected={'46754':dict(class_id=4941,name='asType',descriptor='(Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;',
        source_sha256=sha,code_sha256=hashlib.sha256(AS_TYPE).hexdigest())}
    target=dict(UID=46754,holder=4941,modifiers=17,state=1,entry_symbol='boom_m46754',pending_symbol=None,
        source_proof=dict(path='/controlled/source-fact.json',digest=dict(size=7,sha256='a'*64)))
    symbols=dict(pool='boom_mhn_invoke_adapt_pool',exact_pool='boom_mhn_invoke_exact_pool',
        method_pool='boom_mhn_method_pool',bspc='boom_mhn_basic_type_pool',call_targets='boom_mhn_call_target_pool')
    return dict(method_handle=row,raw_handle=raw,selected_methods=selected,call_target=target,
        bspc=dict(source_epoch=17,namespace_token=31),ir_api=OLD.IR,symbols=symbols)


class InvokeAdaptSourceTests(unittest.TestCase):
    def test_empty_users_preserve_invoke_full_reference_return(self):
        m=project(fixture())
        self.assertEqual((m['name'],m['original_native_declaration']['name']),('invoke','invoke'))
        self.assertEqual((m['user_argument_count'],m['raw_argument_count'],m['full_return_type_ID']),(0,1,13))
        self.assertEqual((m['strict_shadow']['mode'],m['strict_shadow']['full_return_type_ID']),(1,13))
        self.assertFalse(m['source_name_relabelled_as_exact'])
        self.assertEqual(len(API.validate_model(m)),64)
    def test_original_Code_PC_UID_and_provenance_preserved(self):
        f=fixture('(Ljava/lang/String;)Ljava/lang/Object;');m=project(f)
        self.assertEqual(m['original_native_declaration']['UID'],100)
        self.assertEqual(m['original_selected_uses'][0]['PCs'],[2])
        self.assertEqual(m['original_selected_uses'][0]['code_sha256'],hashlib.sha256(f.code).hexdigest())
        self.assertEqual(m['caller'],f.caller)
        self.assertFalse(m['Source_declaration_is_callable_target'])
    def test_source_inputs_not_mutated(self):
        f=fixture();before=copy.deepcopy(f.__dict__);project(f);self.assertEqual(f.__dict__,before)
    def test_full_reference_types_do_not_become_Object_identity(self):
        m=project(fixture('(Ljava/lang/String;Ljava/lang/Object;)Ljava/lang/String;'))
        self.assertEqual(m['full_parameter_type_IDs'],[13,1]);self.assertEqual(m['full_return_type_ID'],13)
        self.assertEqual(list(struct.unpack_from('<2I',API.validate_model(m),64)),[1,1])
        self.assertFalse(m['normalization_is_intrinsic_identity'])
    def test_eight_reference_users_and_implicit_MH_limit(self):
        m=project(fixture('('+'Ljava/lang/Object;'*8+')Ljava/lang/String;'))
        self.assertEqual((m['user_argument_count'],m['raw_argument_count']),(8,9))
        with self.assertRaisesRegex(ValueError,'limit is8'):project(fixture('('+'Ljava/lang/Object;'*9+')Ljava/lang/String;'))
    def test_reference_array_preserves_full_array_type(self):
        f=fixture('([Ljava/lang/String;)Ljava/lang/Object;');f.ids['[Ljava/lang/String;']=17;f.sorts[17]=1
        self.assertEqual(project(f)['full_parameter_type_IDs'],[17])
    def test_all_scalar_and_void_parameters_or_results_rejected(self):
        for kind in 'ZBCSIJFDV':
            for descriptor in ('('+kind+')Ljava/lang/Object;','()'+kind):
                with self.subTest(descriptor=descriptor),self.assertRaises(ValueError):project(fixture(descriptor))
    def test_exact_basic_and_static_CP_are_separate_domains(self):
        for name in ('invokeExact','invokeBasic','linkToStatic'):
            f=OLD.Fixture(name)
            with self.subTest(name=name),self.assertRaises(ValueError):project(f)
    def test_interface_opcode_and_original_digest_guards(self):
        with self.assertRaisesRegex(ValueError,'instance MethodHandle'):project(fixture(interface=True))
        with self.assertRaisesRegex(ValueError,'opcode'):project(fixture(),opcode=184)
        f=fixture()
        with self.assertRaisesRegex(ValueError,'Class bytes'):project(f,raw_class=f.raw_class+b'\0')
    def test_native_annotation_and_no_Code_guards(self):
        with self.assertRaisesRegex(ValueError,'annotation'):project(fixture(annotated=False))
        with self.assertRaisesRegex(ValueError,'Code0'):project(fixture(native_code=b'\x01\xb0'))
        for access in (0x190,0x181,0x199):
            with self.subTest(access=access),self.assertRaisesRegex(ValueError,'declaration differs'):project(fixture(access=access))
    def test_bootstrap_declaration_and_current_selected_Code_required(self):
        f=fixture();f.method_handle['origin']['loader']='application'
        with self.assertRaisesRegex(ValueError,'declaration holder'):project(f)
        with self.assertRaisesRegex(ValueError,'not selected'):project(fixture(),selected_methods={})
        f=fixture();f.selected['90']['code_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'not selected'):project(f)
    def test_full_type_resolution_keeps_initiating_loader(self):
        f=fixture();f.caller['origin']['loader']='fixture-loader';seen=[]
        def resolve(loader,desc):seen.append((loader,desc));return f.ids[desc]
        m=project(f,resolve_type=resolve)
        self.assertEqual(seen,[('fixture-loader','Ljava/lang/String;')]);self.assertEqual(m['full_return_type_ID'],13)
    def test_unprovided_nonreference_and_foreign_type_rejected(self):
        for ident in (True,32,-1,8):
            with self.subTest(ident=ident),self.assertRaisesRegex(ValueError,'reference type'):
                project(fixture(),resolve_type=lambda loader,d:ident)
    def test_canonicalizer_called_kind6_without_tail_or_receiver(self):
        f=fixture('(Ljava/lang/String;)Ljava/lang/Object;');calls=[]
        def canonical(kind,args,result):calls.append((kind,list(args),result));return packet(f,kind,args,result)
        project(f,canonicalize=canonical);self.assertEqual(calls,[(6,[13],1)])
    def test_complete_BSGN2_header_payload_and_namespace_guards(self):
        for offset,value in ((4,1),(16,3),(24,2),(28,13),(32,99),(40,99),(48,33),(52,2),(56,1),(64,13)):
            f=fixture('(Ljava/lang/Object;)Ljava/lang/String;')
            def bad(kind,args,result):
                data=bytearray(packet(f,kind,args,result));struct.pack_into('<I',data,offset,value);return bytes(data)
            with self.subTest(offset=offset),self.assertRaises(ValueError):project(f,canonicalize=bad)
    def test_immutable_canonicalizer_output_required(self):
        f=fixture()
        with self.assertRaisesRegex(ValueError,'immutable'):project(f,canonicalize=lambda *args:bytearray(packet(f,*args)))
    def test_shadow_return_args_epoch_and_name_tamper_rejected(self):
        for field,value in (('mode',2),('full_return_type_ID',1),('reserved',1),('source_epoch',18)):
            m=project(fixture());m['strict_shadow'][field]=value
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'shadow'):API.validate_model(m)
        m=project(fixture());m['name']='invokeExact'
        with self.assertRaisesRegex(ValueError,'identity'):API.validate_model(m)
    def test_empty_request_and_inline_shadow_exact_128_byte_layout(self):
        m=project(fixture());pool=API.project_pool(**pool_fixture());text,imports=API.data_assembly([m],pool)
        self.assertIn(' DWORD 05649484Dh,1,128,3\n',text)
        self.assertIn(' DWORD 04953484Dh,1,64,1\n',text)
        self.assertIn(' DWORD 0,13,40,'+str(m['constant'])+'\n',text)
        self.assertNotIn(m['parameter_vector_symbol'],text)
        self.assertEqual(text.count(' QWORD 0\n'),2)
        self.assertIn(',OFFSET '+m['normalization_symbol']+'\n',text)
        self.assertEqual(text.count('PUBLIC '+pool['symbols']['pool']+'\n'),1)
        self.assertNotIn('.data',text);self.assertNotIn('intern',text)
        self.assertIn('boom_m46754',imports)
    def test_wrapper_preserves_context_and_rawargv(self):
        m=project(fixture());text,imports=API.wrapper_assembly(m)
        self.assertIn(' lea r8,'+m['request_symbol']+'\n lea r9,boom_mhn_invoke_adapt_pool\n jmp boom_mhn_invoke_adapt_external\n',text)
        self.assertNotIn('mov rcx',text);self.assertNotIn('mov rdx',text);self.assertNotIn('call ',text)
        self.assertEqual(len(imports),3)
    def test_duplicate_CP_and_symbol_injection_rejected(self):
        m=project(fixture());pool=API.project_pool(**pool_fixture())
        with self.assertRaisesRegex(ValueError,'Unique'):API.data_assembly([m,m],pool)
        with self.assertRaisesRegex(ValueError,'symbol'):API.wrapper_assembly(m,pool_symbol='x\nEND')
        m['normalization_symbol']='x\nEND'
        with self.assertRaisesRegex(ValueError,'symbol'):API.validate_model(m)
    def test_pool_uses_real_selected_final_instance_asType_entry(self):
        f=pool_fixture();m=API.project_pool(**f)
        self.assertEqual((m['asType']['UID'],m['asType']['holder'],m['asType']['slot'],m['asType']['modifiers']),(46754,4941,12,17))
        self.assertEqual(m['asType']['code_sha256'],hashlib.sha256(AS_TYPE).hexdigest());self.assertEqual(m['new_persistent_roots'],[])
    def test_pool_pending_or_wrong_identity_not_authorized(self):
        for field,value in (('state',2),('UID',46755),('holder',5000),('modifiers',25),('entry_symbol','boom_m46754_body'),('pending_symbol','boom_pending')):
            f=pool_fixture();f['call_target'][field]=value
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'not ready'):API.project_pool(**f)
    def test_pool_original_selection_and_Code_proof_required(self):
        f=pool_fixture();f['selected_methods']={}
        with self.assertRaisesRegex(ValueError,'not selected'):API.project_pool(**f)
        f=pool_fixture();f['call_target']['source_proof']['digest']['sha256']='bad'
        with self.assertRaisesRegex(ValueError,'SHA256'):API.project_pool(**f)
    def test_pool_namespace_mismatch_and_extra_roots_rejected(self):
        m=project(fixture());pool=API.project_pool(**pool_fixture());pool['source_epoch']=18
        with self.assertRaisesRegex(ValueError,'epoch'):API.data_assembly([m],pool)
        pool=API.project_pool(**pool_fixture());pool['new_persistent_roots']=['unexpected']
        with self.assertRaisesRegex(ValueError,'roots'):API.data_assembly([m],pool)
    def test_serialized_declaration_UID_and_slot_not_relabelled(self):
        for key,value in (('UID',101),('slot',1),('holder',4941)):
            m=project(fixture());m['original_native_declaration'][key]=value
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'UID/slot'):API.validate_model(m)
    def test_pool_state_boolean_and_import_definition_collisions_rejected(self):
        f=pool_fixture();f['call_target']['state']=True
        with self.assertRaisesRegex(ValueError,'not ready'):API.project_pool(**f)
        m=project(fixture());pool=API.project_pool(**pool_fixture());pool['symbols']['pool']=m['request_symbol']
        with self.assertRaisesRegex(ValueError,'collide'):API.data_assembly([m],pool)
    def test_native_wrapper_exact_source_inverse_and_no_embedded_pool(self):
        kernel='.code\nPUBLIC boom_mhn_invoke_adapt_external\nboom_mhn_invoke_adapt_external PROC FRAME\n .endprolog\n ret\nboom_mhn_invoke_adapt_external ENDP\n'
        text=API.runtime_assembly(kernel)
        self.assertEqual(text[text.index('.code\n'):-5],kernel)
        self.assertIn('EXTERN boom_mhn_invoke_adapt_pool:BYTE\n',text)
        self.assertNotIn('boom_mhn_invoke_adapt_pool DWORD',text)
        with self.assertRaisesRegex(ValueError,'code-only'):API.runtime_assembly(kernel+'.data\n')
    def test_nonempty_request_and_shadow_share_exact_full_type_span(self):
        m=project(fixture('(Ljava/lang/String;)Ljava/lang/Object;'))
        text,_=API.data_assembly([m],API.project_pool(**pool_fixture()))
        self.assertIn(m['parameter_vector_symbol']+' DWORD 13\n',text)
        self.assertEqual(text.count(' QWORD OFFSET '+m['parameter_vector_symbol']+'\n'),2)


if __name__=='__main__':unittest.main()
