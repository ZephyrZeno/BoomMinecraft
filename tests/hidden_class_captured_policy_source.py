"""Source composition boundaries for ABI5; native execution is separate."""
import importlib.util
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('captured_policy_source', ROOT / 'scripts/hidden-class-captured-policy-source.py')
API = importlib.util.module_from_spec(spec)
spec.loader.exec_module(API)
V3 = (ROOT / 'native/providers/hidden_class_define_v3.asm.inc').read_text(encoding='utf-8')
V4 = (ROOT / 'native/providers/hidden_class_define_v4.asm.inc').read_text(encoding='utf-8')
V5 = (ROOT / 'native/providers/hidden_class_define_v5.asm.inc').read_text(encoding='utf-8')


class CapturedPolicySourceTests(unittest.TestCase):
    def test_full_committed_v5_is_the_source_derivation(self):
        self.assertEqual(V5, API.derive_kernel(V4))

    def test_old_abi_delegate_has_no_new_execution_exports_or_name_collisions(self):
        body = API.assembly(V3, V4, V5)
        procedures = re.findall(r'^(\w+) PROC', body, re.M)
        self.assertEqual(len(procedures), len(set(procedures)))
        self.assertEqual(set(re.findall(r'^PUBLIC (\w+)', body, re.M)), API.EXPORTS)
        for name in ('open', 'close', 'define0'):
            self.assertIn('hcl4_export_' + name + ' PROC PRIVATE', body)
            self.assertIn('hcl4_' + name + ' PROC PRIVATE FRAME', body)
            self.assertIn('hcl3_' + name + ' PROC PRIVATE FRAME', body)

    def test_source_renderer_does_not_allocate_classes_roots_or_java_bodies(self):
        body = API.assembly(V3, V4, V5)
        self.assertNotIn('.data?', body)
        self.assertNotIn('boom_m', '\n'.join(re.findall(r'^PUBLIC (\w+)', body, re.M)))
        for name in API.DATA:
            self.assertIn('EXTERN ' + name + ':BYTE\n', body)

    def test_new_mode_has_an_explicit_null_classdata_branch(self):
        self.assertIn('cmp DWORD PTR [r10+24],3\n je hcd5_null_classdata', V5)
        self.assertIn('hcd5_null_classdata:\n test r14,r14\n jnz hcd5_bytes_next_template', V5)
        self.assertIn('cmp DWORD PTR [rdx+16],7\n jne hcd5_policy_no', V5)
        self.assertIn('cmp DWORD PTR [rdx+28],0\n jne hcd5_policy_no', V5)

    def test_existing_fragments_and_abis_are_not_modified(self):
        before3, before4 = V3, V4
        delegate = API.legacy_delegate(V3, V4)
        self.assertEqual((before3, before4), (V3, V4))
        self.assertIn('hcl4_policy_LF:', delegate)
        self.assertIn('cmp DWORD PTR [rdx+16],3\n jne hcl4_policy_no', delegate)
        self.assertNotIn('hcl4_policy_captured:', delegate)

    def test_only_abi5_selects_the_new_front(self):
        for name, register in (('open', 'rcx'), ('close', 'rcx'), ('define0', 'r8')):
            self.assertIn('cmp DWORD PTR [' + register + '+4],5\n je hcd5_' + name +
                          '\n jmp hcl4_export_' + name, V5)

    def test_unreviewed_policy_edits_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'bounded source derivation'):
            API.assembly(V3, V4, V5.replace('cmp DWORD PTR [rdx+16],7', 'cmp DWORD PTR [rdx+16],3'))

    def test_changed_derivation_anchor_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'source anchor'):
            API.derive_kernel(V4.replace('cmp DWORD PTR [r10+24],2', 'cmp DWORD PTR [r10+24],9'))

    def test_missing_extra_exports_or_standalone_end_are_rejected(self):
        for bad in (V5.replace('PUBLIC boom_hidden_class_open\n', ''), V5 + 'PUBLIC unexpected\n', V5 + 'END\n'):
            with self.subTest(bad=bad[-40:]), self.assertRaises(ValueError):
                API.assembly(V3, V4, bad)

    def test_line_format_is_explicit(self):
        with self.assertRaisesRegex(ValueError, 'fragment'):
            API.assembly(V3, V4, V5.replace('\n', '\r\n'))


if __name__ == '__main__':
    unittest.main()
