"""Source evidence guards for the standalone ASM WGL owner."""
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('formal_WGL_source_guards',ROOT/'scripts/wgl-context-owner-source.py')
S=importlib.util.module_from_spec(spec);spec.loader.exec_module(S)

def window_class(pairs=None,*,variable=False):
    pool=[]
    def add(data):pool.append(data);return len(pool)
    def utf(text):raw=text.encode();return add(b'\x01'+struct.pack('>H',len(raw))+raw)
    def clazz(text):return add(b'\x07'+struct.pack('>H',utf(text)))
    name=clazz('fixture/Window');parent=clazz('java/lang/Object');glfw=clazz('org/lwjgl/glfw/GLFW')
    hint_name= utf('glfwWindowHint');hint_desc=utf('(II)V')
    name_type=add(b'\x0c'+struct.pack('>HH',hint_name,hint_desc))
    member=add(b'\x0a'+struct.pack('>HH',glfw,name_type))
    method_name=utf('initialize');method_desc=utf('()V');code_name=utf('Code')
    if pairs is None:pairs=[(0x22002,3),(0x22003,2),(0x22006,1),(0x22008,0x32001)]
    code=bytearray()
    for i,(hint,value)in enumerate(pairs):
        h=add(b'\x03'+struct.pack('>i',hint));v=add(b'\x03'+struct.pack('>i',value))
        code+=b'\x13'+struct.pack('>H',h)
        code+=(b'\x1a'if variable and i==0 else b'\x13'+struct.pack('>H',v))
        code+=b'\xb8'+struct.pack('>H',member)
    code+=b'\xb1';body=struct.pack('>HHI',2,0,len(code))+code+struct.pack('>HH',0,0)
    method=struct.pack('>HHHH',9,method_name,method_desc,1)+struct.pack('>HI',code_name,len(body))+body
    return b'\xca\xfe\xba\xbe'+struct.pack('>HHH',0,65,len(pool)+1)+b''.join(pool)+struct.pack('>HHHHHH',33,name,parent,0,0,1)+method+struct.pack('>H',0)

class ContextSourceTests(unittest.TestCase):
    def project(self,raw,**kwargs):
        return S.context_requirement(raw,class_name=kwargs.get('class_name','fixture/Window'),sha256=kwargs.get('sha256',hashlib.sha256(raw).hexdigest()))

    def test_original_constant_pairs_derive_core_forward(self):
        model=self.project(window_class())
        self.assertEqual((model['major'],model['minor'],model['core_profile'],model['WGL_forward_flag'],model['GL_forward_flag']),(3,2,1,2,1))
        self.assertEqual(len(model['hints']),4)
        self.assertFalse(model['original_client_executed'])

    def test_source_SHA_change_rejected(self):
        with self.assertRaises(ValueError):self.project(window_class(),sha256='0'*64)

    def test_source_Class_identity_rejected(self):
        with self.assertRaises(ValueError):self.project(window_class(),class_name='fixture/Other')

    def test_legacy_version_not_core_success(self):
        with self.assertRaises(ValueError):self.project(window_class([(0x22002,2),(0x22003,9),(0x22006,1),(0x22008,0x32001)]))

    def test_compatibility_profile_rejected(self):
        with self.assertRaises(ValueError):self.project(window_class([(0x22002,3),(0x22003,2),(0x22006,1),(0x22008,0x32002)]))

    def test_missing_forward_compatible_rejected(self):
        with self.assertRaises(ValueError):self.project(window_class([(0x22002,3),(0x22003,2),(0x22006,0),(0x22008,0x32001)]))

    def test_incomplete_source_hints_rejected(self):
        with self.assertRaises(ValueError):self.project(window_class([(0x22002,3),(0x22003,2),(0x22006,1)]))

    def test_conflicting_duplicate_hints_rejected(self):
        with self.assertRaises(ValueError):self.project(window_class([(0x22002,3),(0x22003,2),(0x22006,1),(0x22008,0x32001),(0x22003,3)]))

    def test_unbound_dynamic_hint_rejected(self):
        with self.assertRaises(ValueError):self.project(window_class(variable=True))

    def test_wrapper_preserves_fragment_and_rejects_END(self):
        with patch.object(Path,'read_text',return_value='; fixture\n.code\n'):
            self.assertEqual(S.assembly(), 'option casemap:none\n; fixture\n.code\n\nEND\n')
        with patch.object(Path,'read_text',return_value='END\n'):
            with self.assertRaises(ValueError):S.assembly()

    def test_build_outside_ignored_workspace_rejected_before_IO(self):
        with self.assertRaises(ValueError):S.build(ROOT/'native',classfile=ROOT/'missing.class',class_name='fixture',class_sha256='0'*64)

if __name__=='__main__':unittest.main()
