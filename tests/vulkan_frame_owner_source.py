"""Pure source/version/namespace guards. Never assembles or opens a window."""
import hashlib,importlib.util,re,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('frame644_source_tests',ROOT/'scripts/vulkan-frame-owner-source.py');S=importlib.util.module_from_spec(s);s.loader.exec_module(S)
class FrameSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.base=S.BASE_KERNEL.read_text();cls.new=S.KERNEL.read_text()
    def test_whole_original_source_inverse(self):
        text,p=S.project_base(self.base);self.assertTrue(p['whole_original_source_inverse'])
        self.assertEqual(p['original_text_SHA256'],hashlib.sha256(self.base.encode()).hexdigest());self.assertNotEqual(text,self.base)
    def test_already_versioned_or_unknown_original_refused(self):
        for before,after in[(S.SEAMS[0][1],S.SEAMS[0][2]),(S.SEAMS[1][1],S.SEAMS[1][2]),(S.SEAMS[2][1],S.SEAMS[2][2])]:
            with self.assertRaises(ValueError):S.project_base(self.base.replace(before,after,1))
    def test_missing_or_duplicate_seam_refused(self):
        for _,before,_ in S.SEAMS:
            for changed in(self.base.replace(before,'',1),self.base.replace(before,before+before,1)):
                with self.assertRaises(ValueError):S.project_base(changed)
    def test_base_public_names_are_not_accidentally_exported(self):
        projected,_=S.project_base(self.base)
        self.assertNotRegex(projected,re.compile(r'^PUBLIC ',re.M));self.assertNotIn('boom_vulkan_render_owner_',projected)
        private=re.findall(r'^VKF_BASE_FRAME (vkf_legacy_\w+),\d+,PRIVATE$',projected,re.M)
        self.assertEqual(set(private),{'vkf_legacy_'+n for n in S.BASE_OPERATIONS})
    def test_legacy_signatures_are_an_explicit_optional_link_choice(self):
        native,_=S.assembly(self.base,self.new);legacy,_=S.assembly(self.base,self.new,legacy_signatures=True)
        for name in S.LEGACY_EXPORTS:
            self.assertNotIn('PUBLIC '+name+'\n',native);self.assertEqual(legacy.count('PUBLIC '+name+'\n'),1)
        self.assertTrue(native.endswith('\nEND\n'));self.assertTrue(legacy.endswith('\nEND\n'))
    def test_namespace_requires_normalized_source(self):
        for text in(self.base.replace('\n','\r\n'),self.base.rstrip('\n')):
            with self.assertRaisesRegex(ValueError,'Normalized'):S.project_base(text)
    def test_fragment_cannot_close_or_replace_wrapper(self):
        with self.assertRaisesRegex(ValueError,'wrapper'):S.assembly(self.base,self.new+'END\n')
        with self.assertRaisesRegex(ValueError,'Normalized'):S.assembly(self.base,self.new.replace('\n','\r\n'))
    def test_all_public_operations_defined_once(self):
        source,_=S.assembly(self.base,self.new)
        names=set(re.findall(r'^PUBLIC (.*)$',source,re.M));exported={n.strip()for line in names for n in line.split(',')}
        self.assertEqual(exported,S.EXPORTS)
        for name in S.EXPORTS:self.assertEqual(len(re.findall(r'^(?:VF_FRAME '+name+r',|'+name+r' PROC)',source,re.M)),1)
    def test_all_nonleaf_frames_have_win64_stack_alignment(self):
        source,_=S.assembly(self.base,self.new)
        for name,size in re.findall(r'^(?:VF_FRAME|VKF_BASE_FRAME) (\w+),(\d+)',source,re.M):
            self.assertEqual(int(size)%16,0,name)
    def test_direct_source_targets_closed_except_macro_parameter(self):
        source,_=S.assembly(self.base,self.new,legacy_signatures=True)
        labels=set(re.findall(r'^(\w+)\s+(?:PROC|LABEL)',source,re.M))|set(re.findall(r'^(\w+):',source,re.M))
        labels|={r[0]for r in re.findall(r'^(?:VF_FRAME|VKF_BASE_FRAME) (\w+),(\d+)',source,re.M)}
        extern=set(re.findall(r'^EXTERN (\w+):',source,re.M));calls=set(re.findall(r'^\s*(?:call|j[a-z]+)\s+([A-Za-z_]\w*)\s*$',source,re.M))
        self.assertEqual(calls-labels-extern,{'failure'}) # original result macro argument
    def test_no_mutable_module_storage_or_original_game_claim(self):
        source,_=S.assembly(self.base,self.new)
        self.assertNotRegex(source,r'(?m)^\.data\??\s*$');self.assertFalse(S.ABI['managed_oops']);self.assertFalse(S.ABI['full_game_ready'])
    def test_output_cannot_leave_ignored_project(self):
        with self.assertRaisesRegex(ValueError,'output'):S.build(ROOT/'frame-test-out',base_candidate='unused',base_verification='unused')
if __name__=='__main__':unittest.main()
