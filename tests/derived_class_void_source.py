"""Whole namespace/parser and runtime-domain checks over isolated source fixtures."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m


N=load('void_namespace_source',ROOT/'scripts/derived-class-namespace-source.py')
R=load('void_runtime_source',ROOT/'scripts/derived-class-runtime-source.py')
F=load('void_original_frames',ROOT/'scripts/verify-batch-frames.py')
I=load('void_original_Class',ROOT/'scripts/verify-translation-ir.py')
OLD='(Ljava/lang/Object;Ljava/lang/Object;I)Ljava/lang/Object;'
VOID='(Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/Object;)V'
SPECIAL='(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/Object;)V'
SPECIAL_INT='(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)I'
DELEGATE='(Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/Object;)V'


def classfile(name,entry,descriptor,*,reference_array_body=False,entry_access=8,
              initializer_name='<clinit>',entry_first=True,extra_entry=False,field_name='_D_0'):
    def utf(text):
        value=text.encode('utf-8');return b'\x01'+struct.pack('>H',len(value))+value
    constants=[utf(name),b'\x07\x00\x01',utf('java/lang/Object'),b'\x07\x00\x03',utf(field_name),
        utf('Ljava/lang/invoke/LambdaForm;'),utf(entry),utf(descriptor),utf(initializer_name),utf('()V'),utf('Code')]
    if reference_array_body:constants.extend([utf('[Ljava/lang/Object;'),b'\x07\x00\x0c'])
    def method(name_index,descriptor_index,code,locals_,stack=1,access=8):
        payload=struct.pack('>HHI',stack,locals_,len(code))+code+struct.pack('>HH',0,0)
        return struct.pack('>4H',access,name_index,descriptor_index,1)+struct.pack('>HI',11,len(payload))+payload
    body=b'\xb1'if descriptor.endswith('V')else b'\x03\xac'if descriptor.endswith(')I')else b'\x01\xb0'
    if reference_array_body:
        assert(entry,descriptor)==('invoke','(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;')
        body=bytes.fromhex('2bc0000d0332b0')
    methods=[method(7,8,body,5 if entry in('invokeSpecial','delegate')else 4,2 if reference_array_body else 1,entry_access),
             method(9,10,b'\xb1',0)]
    if not entry_first:methods.reverse()
    if extra_entry:methods.append(method(7,8,body,4))
    return(bytes.fromhex('cafebabe00000041')+struct.pack('>H',len(constants)+1)+b''.join(constants)+
        struct.pack('>4H',0x30,2,4,0)+struct.pack('>H4H',1,0x18,5,6,0)+struct.pack('>H',len(methods))+
        b''.join(methods)+struct.pack('>H',0))


class VoidSource(unittest.TestCase):
    def setUp(self):
        self.allowed=(ROOT/'.boom/source-tests').resolve();self.allowed.mkdir(parents=True,exist_ok=True)
        self.directory=Path(tempfile.mkdtemp(prefix='derived-void-',dir=self.allowed)).resolve()
        self.assertTrue(self.directory.is_relative_to(self.allowed))
        self.serial=0

    def tearDown(self):
        self.assertTrue(self.directory.is_relative_to(self.allowed)and self.directory.name.startswith('derived-void-'))
        shutil.rmtree(self.directory)

    def write(self,label,value):
        self.serial+=1;path=self.directory/(str(self.serial)+'-'+label)
        path.write_bytes(value if isinstance(value,bytes)else(json.dumps(value)+'\n').encode())
        return N.artifact(path)

    def inputs(self,descriptor=VOID,*,profile='lambdaform-dmh-static',flags=10,reference_array_body=False,entry_name=None,class_options=None):
        base=self.write('prefix.json',dict(generated=[],appended_ranges=dict(types=[100,100],fields=[200,200],methods=[301,301])))
        old_raw=classfile('java/lang/invoke/LambdaForm$MH','invoke','(Ljava/lang/Object;)Ljava/lang/Object;')
        old_ref=self.write('old.class',old_raw);raw=I.Source(old_raw);_,frames=F.original_methods(old_raw)
        methods=[dict(id=301+i,class_id=100,ordinal=i,name=m['name'],descriptor=m['descriptor'],access=m['access'],
            code_length=len(raw.code(raw.methods[i])['bytes']),code_sha256=hashlib.sha256(raw.code(raw.methods[i])['bytes']).hexdigest(),
            frame_flags=F.flags(raw.name,m,True,True,False))for i,m in enumerate(frames)]
        slot=dict(type_id=100,class_id=100,source_sha256=old_ref['digest']['sha256'],class_file=old_ref,template_index=0,
            class_mirror=dict(type_id=100,component=None,flags=3,loader=0,module=0,raw_access=0x30,major=65,superclass=4591),
            runtime_class_name='java.lang.invoke.LambdaForm$MH/0x0000000000000064',methods=methods,
            static_field=dict(id=200,index=0,name='_D_0',descriptor='Ljava/lang/invoke/LambdaForm;',access=0x18),
            layout=dict(abi=2,payload_bytes=0,reference_prefix=0,fields=[]))
        previous=self.write('previous.json',dict(base_prefix=base,type_capacity=101,field_capacity=201,method_capacity=303,
            name_units=10,runtime_rows=120,definition_type_base=100,class_file=old_ref,slots=[slot],all_slots=[slot],templates=[dict(index=0,class_file=old_ref)]))
        globals_=self.write('globals.asm',b'boom_runtime_type_map DWORD 052545950h,2,120,101\n')
        fields=self.write('fields.asm',b'boom_java_unsafe_field_pool DWORD 055464D50h,2,101,201\n QWORD 0\n QWORD 0\n QWORD 0\n DWORD 10,1,0,0,9,64\n')
        metadata=self.write('metadata.json',dict(derived_namespace=previous,units=[dict(role='runtime-globals',assembly=globals_),dict(role='Unsafe-field-pool',assembly=fields)]))
        parent=self.write('parent.json',dict(linked=True,metadata_candidate=metadata))
        name,entry={'lambdaform-dmh-static':('java/lang/invoke/LambdaForm$DMH','invokeStatic'),
            'lambdaform-dmh-special':('java/lang/invoke/LambdaForm$DMH','invokeSpecial'),
            'lambdaform-mh-delegate':('java/lang/invoke/LambdaForm$MH','delegate'),
            'lambdaform-mh':('java/lang/invoke/LambdaForm$MH','invoke'),
            'lambdaform-mh-static-entry':('java/lang/invoke/LambdaForm$MH','generic$entry')}[profile]
        captured=self.write('captured.class',classfile(name,entry_name or entry,descriptor,
            reference_array_body=reference_array_body,**(class_options or{})))
        capture=self.write('capture.json',dict(parent_build=parent,classfile=captured,offset=0,length=captured['digest']['size'],initialize=1,
            definition_flags=flags,lookup_class=dict(represented_type_id=4925,loader_index=0,module_index=0),loader_argument=dict(oop=0),
            protection_domain=dict(oop=0),class_data=dict(type_id=4925),name=dict(text=name)))
        return parent,previous,capture,base,captured

    def reserve(self,descriptor=VOID,**kwargs):
        args=self.inputs(descriptor,**kwargs)
        result=N.reserve_namespace(*args[:3],capacity_per_template=2,profile=kwargs.get('profile','lambdaform-dmh-static'))
        return result,args

    def test_Void_source_reserves_fresh_IDs_and_keeps_original_descriptor(self):
        namespace,args=self.reserve()
        self.assertEqual(namespace['all_slots'][0],N.read(args[1])['all_slots'][0])
        self.assertEqual([s['type_id']for s in namespace['slots']],[101,102])
        self.assertEqual(namespace['slots'][0]['methods'][0]['descriptor'],VOID)
        self.assertEqual(namespace['slots'][0]['methods'][0]['code_sha256'],hashlib.sha256(b'\xb1').hexdigest())
        self.assertFalse(namespace['compiled']);self.assertFalse(namespace['new_template_defined'])

    def test_runtime_prepare_accepts_the_original_Void_Code_and_Frame(self):
        namespace,args=self.reserve();old=N.read(args[1]);prefix=N.read(args[3]);blob=Path(args[4]['path']).read_bytes()
        units={role:dict(role=role)for role in R.ROLES}
        prepared,caps=R._prepare({},prefix,old['all_slots'],namespace,blob,units)
        self.assertEqual(caps['types'],101);self.assertEqual(prepared['slots'][0]['methods'][0]['descriptor'],VOID)

    def test_previous_Object_result_DMH_is_unchanged(self):
        namespace,_=self.reserve(OLD)
        self.assertEqual(namespace['slots'][0]['methods'][0]['descriptor'],OLD)

    def test_existing_MH_profile_still_reserves(self):
        namespace,_=self.reserve('(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;',profile='lambdaform-mh')
        self.assertEqual(namespace['slots'][0]['methods'][0]['name'],'invoke')

    def test_generic_static_entry_uses_original_name_descriptor_Code_and_Frame(self):
        descriptor='(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;'
        for name in('collector','another$entry','renamed_42'):
            with self.subTest(name=name):
                namespace,args=self.reserve(descriptor,profile='lambdaform-mh-static-entry',entry_name=name)
                old=N.read(args[1]);prefix=N.read(args[3]);blob=N.checked(args[4]).read_bytes()
                prepared,_=R._prepare({},prefix,old['all_slots'],namespace,blob,{r:dict(role=r)for r in R.ROLES})
                self.assertEqual(prepared['slots'][0]['methods'][0]['name'],name)
                self.assertEqual(prepared['slots'][0]['methods'][0]['descriptor'],descriptor)
                self.assertEqual(prepared['slots'][0]['methods'][0]['code_sha256'],hashlib.sha256(b'\x01\xb0').hexdigest())
                self.assertEqual(namespace['definition_profile'],'lambdaform-mh-static-entry')
                self.assertEqual(namespace['slots'][0]['definition_profile'],namespace['definition_profile'])
                self.assertEqual(namespace['all_slots'][0],old['all_slots'][0])
                self.assertNotIn('definition_profile',old['all_slots'][0])

    def test_generic_static_metadata_is_not_a_name_or_descriptor_allowlist(self):
        for descriptor in('(Ljava/lang/Object;I)Ljava/lang/Object;','([Ljava/lang/Object;)V','(JD)I'):
            namespace,_=self.reserve(descriptor,profile='lambdaform-mh-static-entry',entry_name='notCollector')
            self.assertEqual(namespace['slots'][0]['methods'][0]['descriptor'],descriptor)
            self.assertFalse(namespace['compiled']);self.assertFalse(namespace['new_template_defined'])

    def test_generic_entry_does_not_relax_existing_default_profile(self):
        with self.assertRaises(ValueError):
            self.reserve('(Ljava/lang/Object;)Ljava/lang/Object;',profile='lambdaform-mh',entry_name='collector')
        namespace,_=self.reserve('(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;',profile='lambdaform-mh')
        self.assertNotIn('definition_profile',namespace)
        self.assertNotIn('definition_profile',namespace['slots'][0])

    def test_generic_entry_keeps_real_D0_clinit_order_count_and_static_flags(self):
        for options in(dict(entry_access=1),dict(entry_access=0x108),dict(initializer_name='other'),
                       dict(initializer_name='<init>'),dict(entry_first=False),dict(extra_entry=True),dict(field_name='_X_0')):
            with self.subTest(options=options),self.assertRaises(ValueError):
                self.reserve('(Ljava/lang/Object;)Ljava/lang/Object;',profile='lambdaform-mh-static-entry',class_options=options)
        with self.assertRaises(ValueError):
            self.reserve('(Ljava/lang/Object;)Ljava/lang/Object;',profile='lambdaform-mh-static-entry',flags=14)

    def test_generic_entry_rejects_special_or_qualified_names_and_malformed_descriptors(self):
        for name in('<init>','<clinit>','pkg/entry','bad.name','bad;name','array[entry','<entry>'):
            with self.subTest(name=name),self.assertRaises(ValueError):
                self.reserve('()V',profile='lambdaform-mh-static-entry',entry_name=name)
        for descriptor in('(V)V','()Vjunk','(J'*128+')V'):
            with self.subTest(descriptor=descriptor),self.assertRaises(ValueError):
                self.reserve(descriptor,profile='lambdaform-mh-static-entry')

    def test_generic_runtime_rejects_changed_source_or_missing_profile(self):
        namespace,args=self.reserve('(Ljava/lang/Object;I)Ljava/lang/Object;',profile='lambdaform-mh-static-entry',entry_name='collector')
        old=N.read(args[1]);prefix=N.read(args[3]);blob=N.checked(args[4]).read_bytes();units={r:dict(role=r)for r in R.ROLES}
        for change in(dict(name='different'),dict(code_sha256='0'*64),dict(frame_flags=0),dict(descriptor='()V')):
            modified=copy.deepcopy(namespace);modified['slots'][0]['methods'][0].update(change)
            with self.subTest(change=change),self.assertRaises(ValueError):R._prepare({},prefix,old['all_slots'],modified,blob,units)
        modified=copy.deepcopy(namespace);modified.pop('definition_profile')
        with self.assertRaises(ValueError):R._prepare({},prefix,old['all_slots'],modified,blob,units)

    def test_existing_MH_profile_preserves_reference_array_bytecode_source(self):
        namespace,args=self.reserve('(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;',
            profile='lambdaform-mh',reference_array_body=True)
        old=N.read(args[1]);prefix=N.read(args[3]);blob=Path(args[4]['path']).read_bytes();units={role:dict(role=role)for role in R.ROLES}
        prepared,_=R._prepare({},prefix,old['all_slots'],namespace,blob,units)
        raw=I.Source(blob);code=raw.code(raw.methods[0])['bytes']
        self.assertEqual(code,bytes.fromhex('2bc0000d0332b0'))
        self.assertEqual(raw.class_name(13),'[Ljava/lang/Object;')
        self.assertEqual(prepared['slots'][0]['methods'][0]['code_sha256'],hashlib.sha256(code).hexdigest())
        self.assertEqual(prepared['slots'][0]['layout'],dict(abi=2,payload_bytes=0,reference_prefix=0,fields=[]))
        self.assertEqual(namespace['all_slots'][0],old['all_slots'][0])

    def test_existing_MH_array_Code_and_Frame_cannot_be_relabelled(self):
        namespace,args=self.reserve('(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;',
            profile='lambdaform-mh',reference_array_body=True)
        old=N.read(args[1]);prefix=N.read(args[3]);blob=Path(args[4]['path']).read_bytes();units={role:dict(role=role)for role in R.ROLES}
        for changes in [dict(code_sha256='0'*64),dict(frame_flags=0),dict(code_length=0)]:
            changed=copy.deepcopy(namespace);changed['slots'][0]['methods'][0].update(changes)
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):R._prepare({},prefix,old['all_slots'],changed,blob,units)

    def test_nonobserved_scalar_inputs_and_results_are_rejected(self):
        for descriptor in [VOID.replace(';I',';J'),VOID.replace(';I',';F'),VOID.replace(';I',';D'),VOID[:-1]+'I',
            VOID.replace(';I',';Ljava/lang/Object;')]:
            with self.subTest(descriptor=descriptor):
                with self.assertRaises(ValueError):self.reserve(descriptor)

    def test_definition_flags_are_not_relaxed_for_void(self):
        with self.assertRaises(ValueError):self.reserve(flags=14)

    def test_namespace_and_runtime_descriptor_domains_are_equal(self):
        self.assertEqual(N.DMH_STATIC_DESCRIPTORS,R.DMH_STATIC_DESCRIPTORS)
        self.assertEqual(N.DMH_SPECIAL_DESCRIPTORS,R.DMH_SPECIAL_DESCRIPTORS)
        self.assertEqual(N.MH_DELEGATE_DESCRIPTORS,R.MH_DELEGATE_DESCRIPTORS)

    def test_delegate_preserves_the_static_entry_Code_Frame_and_prior_IDs(self):
        namespace,args=self.reserve(DELEGATE,profile='lambdaform-mh-delegate')
        old=N.read(args[1]);prefix=N.read(args[3]);blob=Path(args[4]['path']).read_bytes();units={role:dict(role=role)for role in R.ROLES}
        prepared,caps=R._prepare({},prefix,old['all_slots'],namespace,blob,units)
        self.assertEqual(namespace['all_slots'][0],old['all_slots'][0]);self.assertEqual(caps['types'],101)
        entry=prepared['slots'][0]['methods'][0]
        self.assertEqual((entry['name'],entry['descriptor'],entry['access']),('delegate',DELEGATE,8))
        self.assertEqual(entry['code_sha256'],hashlib.sha256(b'\xb1').hexdigest())

    def test_delegate_profile_is_separate_from_existing_MH_and_static_entries(self):
        parent,previous,capture,_,_=self.inputs(DELEGATE,profile='lambdaform-mh-delegate')
        with self.assertRaises(ValueError):N.reserve_namespace(parent,previous,capture,profile='lambdaform-mh')
        parent,previous,capture,_,_=self.inputs(DELEGATE,profile='lambdaform-dmh-static')
        with self.assertRaises(ValueError):N.reserve_namespace(parent,previous,capture,profile='lambdaform-mh-delegate')

    def test_delegate_unknown_scalars_results_and_flags_are_rejected(self):
        for descriptor in [DELEGATE.replace(';I',';'+scalar)for scalar in ('Z','J','F','D','Ljava/lang/Object;')]+[DELEGATE[:-1]+'Ljava/lang/Object;']:
            with self.subTest(descriptor=descriptor):
                with self.assertRaises(ValueError):self.reserve(descriptor,profile='lambdaform-mh-delegate')
        with self.assertRaises(ValueError):self.reserve(DELEGATE,profile='lambdaform-mh-delegate',flags=14)

    def test_delegate_runtime_rejects_changed_Code_Frame_name_and_erased_I(self):
        namespace,args=self.reserve(DELEGATE,profile='lambdaform-mh-delegate')
        old=N.read(args[1]);prefix=N.read(args[3]);blob=Path(args[4]['path']).read_bytes();units={role:dict(role=role)for role in R.ROLES}
        for changes in [dict(descriptor=DELEGATE.replace(';I',';Ljava/lang/Object;')),dict(name='invoke'),
            dict(code_sha256='0'*64),dict(frame_flags=0)]:
            changed=copy.deepcopy(namespace);changed['slots'][0]['methods'][0].update(changes)
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):R._prepare({},prefix,old['all_slots'],changed,blob,units)

    def test_special_reserves_fresh_IDs_and_preserves_previous_slot(self):
        namespace,args=self.reserve(SPECIAL,profile='lambdaform-dmh-special')
        self.assertEqual(namespace['all_slots'][0],N.read(args[1])['all_slots'][0])
        self.assertEqual([s['type_id']for s in namespace['slots']],[101,102])
        entry=namespace['slots'][0]['methods'][0]
        self.assertEqual((entry['name'],entry['descriptor'],entry['access']),('invokeSpecial',SPECIAL,8))
        self.assertEqual(entry['code_sha256'],hashlib.sha256(b'\xb1').hexdigest())

    def test_special_I_result_preserves_original_ireturn_and_metadata(self):
        namespace,args=self.reserve(SPECIAL_INT,profile='lambdaform-dmh-special')
        old=N.read(args[1]);prefix=N.read(args[3]);blob=Path(args[4]['path']).read_bytes();units={role:dict(role=role)for role in R.ROLES}
        prepared,caps=R._prepare({},prefix,old['all_slots'],namespace,blob,units)
        self.assertEqual(namespace['all_slots'][0],old['all_slots'][0]);self.assertEqual(caps['types'],101)
        entry=prepared['slots'][0]['methods'][0]
        self.assertEqual((entry['name'],entry['descriptor'],entry['access']),('invokeSpecial',SPECIAL_INT,8))
        self.assertEqual(entry['code_sha256'],hashlib.sha256(b'\x03\xac').hexdigest())

    def test_special_I_result_does_not_expand_other_profile_or_return_domains(self):
        for profile,descriptor in [('lambdaform-dmh-static',SPECIAL_INT),('lambdaform-mh-delegate',SPECIAL_INT)]+[
            ('lambdaform-dmh-special',SPECIAL_INT[:-1]+result)for result in ('Z','J','F','D','V','Ljava/lang/Object;')]+[
            ('lambdaform-dmh-special','(Ljava/lang/Object;Ljava/lang/Object;)I')]:
            with self.subTest(profile=profile,descriptor=descriptor):
                with self.assertRaises(ValueError):self.reserve(descriptor,profile=profile)

    def test_special_I_result_rejects_changed_Code_Frame_and_flags(self):
        namespace,args=self.reserve(SPECIAL_INT,profile='lambdaform-dmh-special')
        old=N.read(args[1]);prefix=N.read(args[3]);blob=Path(args[4]['path']).read_bytes();units={role:dict(role=role)for role in R.ROLES}
        for changes in [dict(code_sha256='0'*64),dict(frame_flags=0),dict(descriptor=SPECIAL_INT[:-1]+'V')]:
            changed=copy.deepcopy(namespace);changed['slots'][0]['methods'][0].update(changes)
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):R._prepare({},prefix,old['all_slots'],changed,blob,units)
        with self.assertRaises(ValueError):self.reserve(SPECIAL_INT,profile='lambdaform-dmh-special',flags=14)

    def test_special_runtime_prepare_retains_Code_Frame_and_full_descriptor(self):
        namespace,args=self.reserve(SPECIAL,profile='lambdaform-dmh-special')
        old=N.read(args[1]);prefix=N.read(args[3]);blob=Path(args[4]['path']).read_bytes();units={role:dict(role=role)for role in R.ROLES}
        prepared,caps=R._prepare({},prefix,old['all_slots'],namespace,blob,units)
        self.assertEqual(caps['types'],101)
        self.assertEqual(prepared['slots'][0]['methods'][0]['descriptor'],SPECIAL)

    def test_static_and_special_profiles_do_not_admit_each_others_descriptors(self):
        for profile,descriptor in [('lambdaform-dmh-static',SPECIAL),('lambdaform-dmh-special',VOID),('lambdaform-dmh-special',OLD)]:
            with self.subTest(profile=profile,descriptor=descriptor):
                with self.assertRaises(ValueError):self.reserve(descriptor,profile=profile)

    def test_special_unknown_scalars_results_and_flags_are_rejected(self):
        for descriptor in [SPECIAL.replace(';I',';J'),SPECIAL.replace(';I',';F'),SPECIAL.replace(';I',';D'),
            SPECIAL.replace(';I',';Ljava/lang/Object;'),SPECIAL[:-1]+'Ljava/lang/Object;']:
            with self.subTest(descriptor=descriptor):
                with self.assertRaises(ValueError):self.reserve(descriptor,profile='lambdaform-dmh-special')
        with self.assertRaises(ValueError):self.reserve(SPECIAL,profile='lambdaform-dmh-special',flags=14)

    def test_special_profile_rejects_a_static_entry_even_with_the_special_descriptor(self):
        parent,previous,capture,_,_=self.inputs(SPECIAL,profile='lambdaform-dmh-static')
        with self.assertRaisesRegex(ValueError,'declarations'):
            N.reserve_namespace(parent,previous,capture,profile='lambdaform-dmh-special')

    def test_special_runtime_rejects_changed_Code_Frame_name_and_erased_I(self):
        namespace,args=self.reserve(SPECIAL,profile='lambdaform-dmh-special')
        old=N.read(args[1]);prefix=N.read(args[3]);blob=Path(args[4]['path']).read_bytes();units={role:dict(role=role)for role in R.ROLES}
        for changes in [dict(descriptor=SPECIAL.replace(';I',';Ljava/lang/Object;')),dict(name='invokeStatic'),
            dict(code_sha256='0'*64),dict(frame_flags=0)]:
            changed=copy.deepcopy(namespace);changed['slots'][0]['methods'][0].update(changes)
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):R._prepare({},prefix,old['all_slots'],changed,blob,units)

    def test_runtime_rejects_erased_I_and_changed_Code_or_Frame(self):
        namespace,args=self.reserve();old=N.read(args[1]);prefix=N.read(args[3]);blob=Path(args[4]['path']).read_bytes();units={role:dict(role=role)for role in R.ROLES}
        for changes in [dict(descriptor=VOID.replace(';I',';Ljava/lang/Object;')),dict(code_sha256='0'*64),dict(frame_flags=0)]:
            changed=copy.deepcopy(namespace);changed['slots'][0]['methods'][0].update(changes)
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):R._prepare({},prefix,old['all_slots'],changed,blob,units)


if __name__=='__main__':unittest.main()
