"""Closed-prefix preservation and reversible Module/JCLS source overlays."""
import importlib.util
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1];s=importlib.util.spec_from_file_location('dynamic_module_Source',ROOT/'scripts/dynamic-modules-source.py');S=importlib.util.module_from_spec(s);s.loader.exec_module(S)
BASE='''boom_java_class_pool DWORD 04A434C53h,1,0,16
 DWORD 63,3,3,1
.const
PUBLIC boom_java_class_root_count
boom_java_class_root_count QWORD 22
boom_java_class_module_loaders LABEL DWORD
 DWORD 0
 DWORD 1
 DWORD 2
.data?
boom_java_class_module_roots QWORD 3 DUP(?)
'''
PROVIDER=('JMD_COUNT TEXTEQU <65>\nJMD_PACKAGE_COUNT TEXTEQU <772>\n'
          'boom_module_definitions_rows BYTE JMD_COUNT*64 DUP(?)\n'
          'boom_module_definitions_package_states BYTE JMD_PACKAGE_COUNT*32 DUP(?)\n'
          +(ROOT/'native/providers/module_definitions_normal.asm.inc').read_text()+'\nEND\n')
class SourceTests(unittest.TestCase):
    def test_roundtrip_preserves_prefix(self):
        text,proof=S.class_pool(BASE,3);self.assertEqual(S.restore(text,proof),BASE);self.assertIn(' DWORD 63,3,128,1',text);self.assertIn('QWORD 147',text);self.assertIn('DWORD 125 DUP(0FFFFFFFFh)',text)
    def test_no_implicit_small_capacity(self):
        for count,cap in((0,128),(3,3),(65,129)):
            with self.assertRaises(ValueError):S.class_pool(BASE,count,cap)
    def test_missing_root_count(self):
        with self.assertRaises(ValueError):S.class_pool(BASE.replace('boom_java_class_root_count','other'),3)
    def test_changed_loader_prefix(self):
        with self.assertRaises(ValueError):S.class_pool(BASE.replace(' DWORD 2\n',' DWORD 9\n'),3)
    def test_duplicate_header(self):
        with self.assertRaises(ValueError):S.class_pool(BASE+' DWORD 63,3,3,1\n',3)
    def test_wrong_module_count(self):
        with self.assertRaises(ValueError):S.class_pool(BASE,4)
    def test_existing_paths_not_inferred(self):
        with self.assertRaises(ValueError):S.provider('END\n','',65,772)
    def test_restore_rejects_modified_projection(self):
        text,proof=S.class_pool(BASE,3)
        with self.assertRaises(ValueError):S.restore(text.replace('QWORD 147','QWORD 148'),proof)
    def test_provider_whole_source_inverse(self):
        kernel=(ROOT/'native/providers/dynamic_modules.asm.inc').read_text();text,proof=S.provider(PROVIDER,kernel,65,772)
        self.assertEqual(S.restore(text,proof),PROVIDER);self.assertIn('cmp DWORD PTR [rax+88],128',text);self.assertIn('jae jdy_define_call',text);self.assertIn('jne jdy_define_call',text)
    def test_switch_selects_the_compiled_dynamic_paths_once(self):
        kernel=(ROOT/'native/providers/dynamic_modules.asm.inc').read_text()
        text,proof=S.provider(PROVIDER,kernel,65,772)
        self.assertEqual(text.count('BOOM_DYNAMIC_MODULES EQU 1'),1)
        self.assertLess(text.index('BOOM_DYNAMIC_MODULES EQU 1'),text.index('IFDEF BOOM_DYNAMIC_MODULES'))
        self.assertEqual(text.count('jdy_define_call:'),1)
        self.assertEqual(text.count('boom_dynamic_modules_define PROC FRAME'),1)
        self.assertEqual(S.restore(text,proof),PROVIDER)
    def test_incomplete_dynamic_paths_are_rejected(self):
        for route in ('call jdy_lookup','call jdy_package','call boom_dynamic_modules_define','jmd_missing_static_name:'):
            with self.subTest(route=route),self.assertRaises(ValueError):
                S.provider(PROVIDER.replace(route,'nop'),'',65,772)
        with self.assertRaises(ValueError):
            S.provider('BOOM_DYNAMIC_MODULES EQU 1\n'+PROVIDER,'',65,772)
    def test_provider_rejects_missing_pool_capacity_check(self):
        with self.assertRaises(ValueError):S.provider(PROVIDER.replace('cmp DWORD PTR [rax+88],JMD_COUNT','cmp DWORD PTR [rax+88],64'),'',65,772)
    def test_provider_rejects_wrong_static_alias(self):
        with self.assertRaises(ValueError):S.provider(PROVIDER,'',64,772)
    def test_capacity_consumers_roundtrip(self):
        for name,file in(('builtin_lookup','class_lookup_builtin_namespace.asm.inc'),('boot_unnamed','boot_unnamed_normal.asm.inc')):
            before=(ROOT/'native/providers'/file).read_text();text,proof=S.capacity_consumer(before,name);self.assertEqual(S.restore(text,proof),before);self.assertIn('],128',text)
    def test_capacity_consumers_require_exact_source(self):
        for name in('builtin_lookup','boot_unnamed','unknown'):
            with self.assertRaises(ValueError):S.capacity_consumer('END\n',name)
if __name__=='__main__':unittest.main()
