"""Pure policy runtime composition guards; no assembler, DLL or game process."""
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('hidden_policy_source_guards',ROOT/'scripts/hidden-class-policy-source.py')
API=importlib.util.module_from_spec(spec);spec.loader.exec_module(API)


def legacy():
    text='; Original source fixture, with a local hcd_label.\n.code\n'
    text+='hcd_valid PROC PRIVATE\n xor eax,eax\n ret\nhcd_valid ENDP\n'
    for name in sorted(API.EXPORTS):
        text+=f'PUBLIC {name}\n{name} PROC FRAME\n .endprolog\n call hcd_valid\n ret\n{name} ENDP\n'
    return text


def policy():
    text='.code\nhcd4_valid PROC PRIVATE\n call boom_class_protection_domain_service\n ret\nhcd4_valid ENDP\n'
    for name in sorted(API.EXPORTS):
        text+=f'PUBLIC {name}\n{name} PROC\n call hcd4_valid\n ret\n{name} ENDP\n'
    return text


class HiddenClassPolicySourceTests(unittest.TestCase):
    def test_legacy_functions_remain_separate_private_delegates(self):
        before=legacy();after=API.legacy_delegate(before)
        self.assertIn('hcl3_valid PROC PRIVATE\n xor eax,eax\n ret',after)
        self.assertNotIn('PUBLIC ',after)
        self.assertIn('hcl3_define0 PROC PRIVATE FRAME',after)
        self.assertEqual(before,legacy())

    def test_real_legacy_whole_source_inverse_is_checked(self):
        source=(ROOT/'native/providers/hidden_class_define_v3.asm.inc').read_text()
        result=API.legacy_delegate(source)
        self.assertIn('hcl3_pool_valid PROC PRIVATE',result)
        self.assertIn('hcl3_define0 PROC PRIVATE FRAME',result)

    def test_only_three_existing_execution_exports(self):
        text=API.assembly(legacy(),policy())
        self.assertEqual({line.split()[1]for line in text.splitlines()if line.startswith('PUBLIC ')},API.EXPORTS)
        self.assertEqual(sum(line=='END'for line in text.splitlines()),1)

    def test_shared_query_is_an_import_not_a_second_provider(self):
        text=API.assembly(legacy(),policy())
        self.assertIn('EXTERN boom_class_protection_domain_service:PROC',text)
        self.assertNotIn('PUBLIC boom_class_protection_domain_service',text)
        self.assertNotIn('EXTERN hcl3_valid',text)
        self.assertNotIn('EXTERN hcd4_valid',text)

    def test_all_original_native_data_symbols_are_external(self):
        text=API.assembly(legacy(),policy())
        for name in API.DATA:self.assertIn('EXTERN '+name+':BYTE\n',text)
        self.assertNotIn('.data?',text)

    def test_legacy_extra_export_rejected(self):
        with self.assertRaisesRegex(ValueError,'original hidden-definition exports'):
            API.legacy_delegate(legacy()+'PUBLIC unrelated_entry\n')

    def test_legacy_missing_export_rejected(self):
        with self.assertRaisesRegex(ValueError,'original hidden-definition exports'):
            API.legacy_delegate(legacy().replace('PUBLIC boom_hidden_class_open\n',''))

    def test_legacy_standalone_END_rejected(self):
        with self.assertRaisesRegex(ValueError,'ABI3 fragment'):API.legacy_delegate(legacy()+'END\n')

    def test_legacy_crlf_rejected_before_composition(self):
        with self.assertRaisesRegex(ValueError,'ABI3 fragment'):API.legacy_delegate(legacy().replace('\n','\r\n'))

    def test_policy_extra_or_missing_export_rejected(self):
        for text in(policy()+'PUBLIC other\n',policy().replace('PUBLIC boom_hidden_class_close\n','')):
            with self.subTest(text=text),self.assertRaisesRegex(ValueError,'ABI4 hidden-definition exports'):
                API.assembly(legacy(),text)

    def test_policy_standalone_END_and_line_encoding_rejected(self):
        for text in(policy()+'END\n',policy().replace('\n','\r\n'),None):
            with self.subTest(text=text),self.assertRaisesRegex(ValueError,'ABI4 fragment'):
                API.assembly(legacy(),text)

    def test_native_pool_cannot_be_called_as_procedure(self):
        bad=policy().replace('call boom_class_protection_domain_service','call boom_hidden_class_pool')
        with self.assertRaisesRegex(ValueError,'Data symbol used'):
            API.assembly(legacy(),bad)


if __name__=='__main__':unittest.main()
