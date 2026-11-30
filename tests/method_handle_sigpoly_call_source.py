"""Small original-Classfile source guards; no native or guest execution."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import re
import struct
import unittest

ROOT=next(p for p in Path(__file__).resolve().parents if (p/'Cargo.toml').is_file())

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

API=load('sigpoly_source_test_API',Path(__file__).resolve().parents[1]/'scripts/method-handle-sigpoly-call-source.py')
IR=load('sigpoly_source_test_IR',ROOT/'scripts/verify-translation-ir.py')
FRAME=load('sigpoly_source_test_Frame',ROOT/'scripts/verify-batch-frames.py')

def u2(n):return struct.pack('>H',n)
def u4(n):return struct.pack('>I',n)

class Classfile:
    """Independent minimal Classfile encoder for source-boundary fixtures."""
    def __init__(self,name):
        self.cp=[];self.this=self.cls(name);self.parent=self.cls('java/lang/Object');self.methods=[]
    def add(self,b):self.cp.append(b);return len(self.cp)
    def utf(self,s):
        b=s.encode();return self.add(b'\1'+u2(len(b))+b)
    def cls(self,s):return self.add(b'\7'+u2(self.utf(s)))
    def methodref(self,owner,name,desc,interface=False):
        own=self.cls(owner);nt=self.add(b'\x0c'+u2(self.utf(name))+u2(self.utf(desc)))
        return self.add(bytes([11 if interface else 10])+u2(own)+u2(nt))
    def method(self,name,desc,access,code=None,annotated=False):
        attrs=[]
        if code is not None:
            data=u2(64)+u2(1)+u4(len(code))+code+u2(0)+u2(0)
            attrs.append((self.utf('Code'),data))
        if annotated:
            data=u2(1)+u2(self.utf('Ljava/lang/invoke/MethodHandle$PolymorphicSignature;'))+u2(0)
            attrs.append((self.utf('RuntimeVisibleAnnotations'),data))
        self.methods.append(u2(access)+u2(self.utf(name))+u2(self.utf(desc))+u2(len(attrs))+
            b''.join(u2(n)+u4(len(b))+b for n,b in attrs))
    def bytes(self):
        return bytes.fromhex('cafebabe00000041')+u2(len(self.cp)+1)+b''.join(self.cp)+u2(1)+u2(self.this)+u2(self.parent)+u2(0)+u2(0)+u2(len(self.methods))+b''.join(self.methods)+u2(0)

def split_descriptor(s):
    end=s.index(')');args=re.findall(r'\[*L[^;]+;|\[*[ZBCSIJFDV]',s[1:end])
    assert ''.join(args)==s[1:end]
    return args,s[end+1:]

class Fixture:
    def __init__(self,name='invokeExact',desc='()Ljava/lang/String;',opcode=None,*,annotated=True,
                 access=None,native_code=None,interface=False):
        static=name.startswith('linkTo');self.opcode=(184 if static else 182) if opcode is None else opcode
        self.desc=desc;self.ids={'Ljava/lang/Object;':1,'Ljava/lang/invoke/MemberName;':2,
            'Ljdk/internal/invoke/NativeEntryPoint;':3,'Z':4,'B':5,'C':6,'S':7,'I':8,'J':9,'F':10,'D':11,'V':12,
            'Ljava/lang/String;':13,'Ljava/lang/invoke/MethodHandle;':14}
        canonical=dict(Object=1,MemberName=2,NativeEntryPoint=3,Z=4,B=5,C=6,S=7,I=8,J=9,F=10,D=11,V=12)
        self.bspc=dict(type_capacity=32,source_epoch=17,namespace_token=31,canonical_type_ids=canonical)
        self.sorts=bytearray(32)
        for ident in (1,2,3,13,14):self.sorts[ident]=1
        for ident in range(4,13):self.sorts[ident]=ident-2
        mh=Classfile('java/lang/invoke/MethodHandle')
        mh.method(name,'([Ljava/lang/Object;)Ljava/lang/Object;',access if access is not None else (0x188 if static else 0x191),native_code,annotated)
        self.raw_handle=mh.bytes()
        call=Classfile('java/lang/invoke/SourceFixture')
        self.constant=call.methodref('java/lang/invoke/MethodHandle',name,desc,interface)
        args,result=split_descriptor(desc);code=bytearray(b'' if static else b'\x2a')
        for arg in args:code += {'J':b'\x09','D':b'\x0e','F':b'\x0b'}.get(arg,b'\x01' if arg.startswith(('L','[')) else b'\x03')
        code+=bytes([self.opcode])+u2(self.constant)
        if result=='V':code+=b'\x01'
        elif not result.startswith(('L','[')):code+=(b'\x58' if result in ('J','D') else b'\x57')+b'\x01'
        code+=b'\xb0';self.code=bytes(code)
        self.caller_desc='()Ljava/lang/Object;' if static else '(Ljava/lang/invoke/MethodHandle;)Ljava/lang/Object;'
        call.method('call',self.caller_desc,9,self.code);self.raw_class=call.bytes()
        def cls(raw,ident,name,methods):
            return dict(id=ident,name=name,access=1,method_ids=methods,
                origin=dict(loader='bootstrap',source_id='jdk:java.base',sha256=hashlib.sha256(raw).hexdigest()))
        self.caller=cls(self.raw_class,40,'java/lang/invoke/SourceFixture',[90])
        self.method_handle=cls(self.raw_handle,10,'java/lang/invoke/MethodHandle',[100])
        self.selected={'90':dict(class_id=40,name='call',descriptor=self.caller_desc,
            source_sha256=self.caller['origin']['sha256'],code_sha256=hashlib.sha256(self.code).hexdigest())}
    def packet(self,kind,args,result):
        c=self.bspc['canonical_type_ids']
        def basic(i):return c['Object'] if self.sorts[i]==1 else c['I'] if 2<=self.sorts[i]<=5 else i
        out=[basic(i) if j+1<len(args) else i for j,i in enumerate(args)]
        slots=sum(2 if self.sorts[i] in (7,9) else 1 for i in args)
        return struct.pack('<8I2Q2IQ',0x4e475342,1,64,64+4*len(out),kind,len(out),slots,basic(result),17,31,32,1,0)+struct.pack('<'+'I'*len(out),*out)
    def project(self,**overrides):
        params=dict(caller=self.caller,raw_class=self.raw_class,method_handle=self.method_handle,raw_handle=self.raw_handle,
            constant=self.constant,opcode=self.opcode,selected_methods=self.selected,bspc=self.bspc,sorts=bytes(self.sorts),
            ir_api=IR,frame_api=FRAME,split_descriptor=split_descriptor,resolve_type=lambda loader,d:self.ids[d],canonicalize=self.packet)
        params.update(overrides);return API.project_site(**params)

class SourceTests(unittest.TestCase):
    def test_exact_keeps_full_reference_type(self):
        model=Fixture().project()
        self.assertEqual(model['full_return_type_ID'],13)
        self.assertEqual(model['original_native_declaration']['Code'],None)
        self.assertFalse(model['Source_declaration_is_callable_target'])
        text,imports=API.wrapper_assembly(model,pool_symbol='fixture_pool')
        self.assertIn('lea r8,'+model['site_symbol'],text);self.assertIn('lea r9,fixture_pool',text)
        self.assertIn('jmp boom_mhn_invoke_exact_external',text)
        self.assertNotIn('call ',text);self.assertEqual(len(imports),3)
    def test_basic_mode_keeps_original_full_signature(self):
        m=Fixture('invokeBasic').project();self.assertEqual((m['mode'],m['full_return_type_ID']),(2,13))
    def test_special_signature_key_and_no_RMN(self):
        m=Fixture('linkToSpecial','(Ljava/lang/Object;Ljava/lang/invoke/MemberName;)V').project()
        self.assertEqual((m['intrinsic_kind'],m['canonical_parameter_type_IDs'],m['canonical_return_type_ID']),(3,[1,2],12))
        self.assertEqual(len(bytes.fromhex(m['canonical_BSGN_hex'])),72)
        self.assertFalse(m['new_RMN_cache_record_or_root'])
        text,_=API.wrapper_assembly(m,pool_symbol='unused_pool')
        self.assertIn('jmp boom_mhn_intrinsic_signature_invoke',text)
        self.assertNotIn('unused_pool',text)
    def test_invoke_adaptation_is_not_exact(self):
        with self.assertRaisesRegex(ValueError,'adaptation'):Fixture('invoke').project()
    def test_wrong_opcode_rejected(self):
        with self.assertRaisesRegex(ValueError,'opcode'):Fixture(opcode=184).project()
    def test_original_class_identity_required(self):
        f=Fixture()
        with self.assertRaisesRegex(ValueError,'Class bytes'):f.project(raw_class=f.raw_class+b'\0')
    def test_target_bootstrap_and_module_required(self):
        for key,value in [('loader','application'),('source_id','jdk:other')]:
            with self.subTest(key=key):
                f=Fixture();f.method_handle['origin'][key]=value
                with self.assertRaisesRegex(ValueError,'declaration holder'):f.project()
    def test_annotation_required(self):
        with self.assertRaisesRegex(ValueError,'annotation'):Fixture(annotated=False).project()
    def test_native_varargs_declaration_required(self):
        for access in (0x91,0x111):
            with self.subTest(access=access):
                with self.assertRaisesRegex(ValueError,'declaration differs'):Fixture(access=access).project()
    def test_native_Code_is_not_executable_target(self):
        with self.assertRaisesRegex(ValueError,'declaration differs'):Fixture(native_code=b'\x01\xb0').project()
    def test_interface_member_rejected(self):
        with self.assertRaisesRegex(ValueError,'Ordinary MethodHandle'):Fixture(interface=True).project()
    def test_original_caller_selected_Code_required(self):
        with self.assertRaisesRegex(ValueError,'not selected'):Fixture().project(selected_methods={})
    def test_selected_Class_or_Code_tamper_rejected(self):
        for key in ('source_sha256','code_sha256','class_id'):
            with self.subTest(key=key):
                f=Fixture();f.selected['90'][key]='changed'
                with self.assertRaisesRegex(ValueError,'not selected'):f.project()
    def test_unprovided_type_rejected(self):
        f=Fixture();f.sorts[13]=0
        with self.assertRaisesRegex(ValueError,'Unprovided'):f.project()
    def test_argument_bound_includes_MethodHandle(self):
        with self.assertRaisesRegex(ValueError,'argv limit'):Fixture(desc='('+'I'*32+')I').project()
    def test_void_parameter_rejected(self):
        with self.assertRaisesRegex(ValueError,'Void parameter'):Fixture(desc='(V)V').project()
    def test_intrinsic_wrong_tail_rejected(self):
        with self.assertRaisesRegex(ValueError,'trailing target'):Fixture('linkToSpecial','(Ljava/lang/Object;Ljava/lang/String;)V').project()
    def test_whole_BSGN_namespace_required(self):
        f=Fixture('linkToSpecial','(Ljava/lang/Object;Ljava/lang/invoke/MemberName;)V')
        def changed(*args):
            blob=bytearray(f.packet(*args));struct.pack_into('<Q',blob,40,32);return bytes(blob)
        with self.assertRaisesRegex(ValueError,'namespace'):f.project(canonicalize=changed)
    def test_whole_BSGN_reserved_required(self):
        f=Fixture('linkToSpecial','(Ljava/lang/Object;Ljava/lang/invoke/MemberName;)V')
        def changed(*args):
            blob=bytearray(f.packet(*args));blob[56]=1;return bytes(blob)
        with self.assertRaisesRegex(ValueError,'header'):f.project(canonicalize=changed)
    def test_intrinsic_other_execution_kind_remains_deferred(self):
        m=Fixture('linkToVirtual','(Ljava/lang/Object;Ljava/lang/invoke/MemberName;)V').project()
        self.assertFalse(m['runtime_intrinsic_kind_implemented'])
        with self.assertRaisesRegex(ValueError,'unsupported'):API.wrapper_assembly(m,pool_symbol='pool')
    def test_assembly_symbol_injection_rejected(self):
        m=Fixture().project()
        with self.assertRaisesRegex(ValueError,'Assembler symbol'):API.wrapper_assembly(m,pool_symbol='pool\n.code')

if __name__=='__main__':unittest.main()
