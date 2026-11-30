"""Original Classfile and immutable-prefix guards; no native or guest execution."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT=next(p for p in Path(__file__).resolve().parents if (p/'Cargo.toml').is_file())

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

API=load('invoke_basic_source_test',Path(__file__).resolve().parents[1]/'scripts/method-handle-invoke-basic-source.py')
OLD=load('invoke_basic_old_pool_renderer',ROOT/'scripts/method-handle-intrinsic-owner-source.py')
IR=load('invoke_basic_original_ir',ROOT/'scripts/verify-translation-ir.py')
FRAME=load('invoke_basic_original_frames',ROOT/'scripts/verify-batch-frames.py')
CF=load('invoke_basic_classfile_encoder',ROOT/'tests/method_handle_sigpoly_call_source.py').Classfile

def fixture(*,name='invokeBasic',desc='([Ljava/lang/Object;)Ljava/lang/Object;',access=0x190,code=None,annotated=True,duplicate=False):
    cf=CF('java/lang/invoke/MethodHandle');cf.method(name,desc,access,code,annotated)
    if duplicate:cf.method(name,desc,access,code,annotated)
    raw=cf.bytes();digest=hashlib.sha256(raw).hexdigest()
    cls=dict(id=14,name='java/lang/invoke/MethodHandle',method_ids=[50,51]if duplicate else[50],
        origin=dict(loader='bootstrap',source_id='jdk:java.base',sha256=digest))
    ids={'java/lang/Object':1,'java/lang/invoke/MemberName':2,'jdk/internal/foreign/abi/NativeEntryPoint':3,
        'java/lang/invoke/MethodHandle':14,'java/lang/invoke/ResolvedMethodName':15}
    catalogue=dict(schema='mhn_signature_intrinsic_source_v1',holder=dict(class_id=14,Class_SHA256=digest),
        types={k:dict(id=v)for k,v in ids.items()},boundary=dict(canonical_method_owner_epoch=17),specifications=[
            dict(intrinsic_id=iid,synthetic_method_flags=0x1118,MemberName_flags=0x06011118,vmindex=-2,
                ordinary_MethodUID=None,NMTH144_row=None,original_declaration_provenance=dict(method_id=60+i))for i,iid in enumerate(OLD.KINDS)])
    types=dict(schema='BSPC128_original_type_sorts_v1',source_epoch=17,namespace_token=31,type_capacity=32,
        canonical_type_ids=dict(Object=1,MemberName=2,NativeEntryPoint=3))
    abi=dict(new_intrinsic_kind=6,pool_bytes=128,canonical_MemberName_flags=0x07011110,
        synthetic_method_modifiers=0x1110,canonical_reference_kind=7,vmindex=-2,
        dispatch_export='fixture_basic_dispatch',pool_symbol='fixture_basic_pool')
    return cls,raw,catalogue,types,abi

def specification(f):return API.specification(f[2],f[0],f[1],ir_api=IR,frame_api=FRAME)
def project(f,spec=None,old=None):
    return API.project(spec if spec is not None else specification(f),types=f[3],ABI=f[4],
        old_pool_source=old if old is not None else OLD.pool_assembly(f[2],f[3],object_array_type_id=16),
        old_pool_renderer=OLD.pool_assembly,old_catalogue=f[2],object_array_type_id=16)

class InvokeBasicSourceTests(unittest.TestCase):
    def test_original_native_declaration_is_provenance(self):
        s=specification(fixture());self.assertIsNone(s['ordinary_MethodUID']);self.assertIsNone(s['NMTH144_row'])
        self.assertEqual(s['original_declaration_provenance']['Frame_flags_from_original_annotations'],96)
        self.assertFalse(s['original_declaration_directly_callable']);self.assertEqual(s['canonical_reference_kind'],7)
        self.assertFalse(s['MemberName_type_includes_implicit_receiver']);self.assertTrue(s['raw_argv_includes_MethodHandle_receiver'])
    def test_exact_class_hash_required(self):
        f=fixture();f[0]['origin']['sha256']='0'*64
        with self.assertRaises(ValueError):specification(f)
    def test_bootstrap_loader_required(self):
        f=fixture();f[0]['origin']['loader']='application'
        with self.assertRaises(ValueError):specification(f)
    def test_original_module_required(self):
        f=fixture();f[0]['origin']['source_id']='jdk:other'
        with self.assertRaises(ValueError):specification(f)
    def test_original_holder_required(self):
        f=fixture();f[0]['name']='fixture/MethodHandle'
        with self.assertRaises(ValueError):specification(f)
    def test_unique_declaration_required(self):
        with self.assertRaises(ValueError):specification(fixture(duplicate=True))
    def test_missing_declaration_rejected(self):
        with self.assertRaises(ValueError):specification(fixture(name='other'))
    def test_erased_declaration_descriptor_required(self):
        with self.assertRaises(ValueError):specification(fixture(desc='()Ljava/lang/Object;'))
    def test_public_or_static_declaration_rejected(self):
        for access in (0x191,0x198):
            with self.subTest(access=access),self.assertRaises(ValueError):specification(fixture(access=access))
    def test_code_on_native_declaration_rejected(self):
        with self.assertRaises(ValueError):specification(fixture(code=b'\xb1'))
    def test_signature_polymorphic_annotation_required(self):
        with self.assertRaises(ValueError):specification(fixture(annotated=False))
    def test_old_source_must_match_original_renderer(self):
        with self.assertRaises(ValueError):project(fixture(),old='not the original source\n')
    def test_abi_kind_flags_size_and_index_are_strict(self):
        for key,value in [('new_intrinsic_kind',5),('pool_bytes',120),('canonical_MemberName_flags',0x06011118),
                          ('synthetic_method_modifiers',0x1118),('canonical_reference_kind',5),('vmindex',0)]:
            f=fixture();f[4][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):project(f)
    def test_no_ordinary_uid_or_nmth_fabrication(self):
        for key in ('ordinary_MethodUID','NMTH144_row'):
            f=fixture();s=specification(f);s[key]=1
            with self.subTest(key=key),self.assertRaises(ValueError):project(f,s)
    def test_receiver_and_tail_are_not_signature_parameters(self):
        for key in ('MemberName_type_includes_implicit_receiver','trailing_MemberName_or_NativeEntryPoint'):
            f=fixture();s=specification(f);s[key]=True
            with self.subTest(key=key),self.assertRaises(ValueError):project(f,s)
    def test_epoch_changes_rejected(self):
        f=fixture();f[3]['source_epoch']=18
        with self.assertRaises(ValueError):project(f)
    def test_holder_changes_rejected(self):
        f=fixture();s=specification(f);s['original_declaration_provenance']['holder']=13
        with self.assertRaises(ValueError):project(f,s)
    def test_unsafe_assembly_symbols_rejected(self):
        for key in ('dispatch_export','pool_symbol'):
            f=fixture();f[4][key]='label\nPUBLIC injection'
            with self.subTest(key=key),self.assertRaises(ValueError):project(f)
    def test_complete_prefix_inverse_and_separate_user_signature(self):
        f=fixture();model=project(f);text,inverse=API.assembly(model)
        self.assertTrue(inverse['whole_source_inverse_equal'])
        self.assertIn('DWORD 1152,1084,6,32,192,0',text)
        self.assertIn(' DWORD 6,50\n QWORD OFFSET fixture_basic_dispatch',text)
        self.assertIn(' DWORD 14,50,117510416,4368,31,6',text)
        self.assertEqual(len(model['old_five_specifications_exact']),5)
    def test_render_rejects_incomplete_old_source(self):
        model=project(fixture());model['old_pool_source']=model['old_pool_source'].removesuffix('END\n')
        with self.assertRaises(ValueError):API.assembly(model)
    def test_render_rejects_nonunique_prefix(self):
        model=project(fixture());model['old_pool_source']='option casemap:none\n'+model['old_pool_source']
        with self.assertRaises(ValueError):API.assembly(model)

if __name__=='__main__':unittest.main()
