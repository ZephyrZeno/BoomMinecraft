"""Pure source-parser equivalence and boundary tests; no compiler or VM."""
import importlib.util
from pathlib import Path
import re
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('assembly_data_symbols',ROOT/'scripts/assembly-data-symbols.py')
S=importlib.util.module_from_spec(spec);spec.loader.exec_module(S)


def reference(text):
    body=re.sub(r'(?m)^EXTERN \w+:[^\n]+\n','',text)
    defined=set(re.findall(r'(?m)^\s*(boom_\w+|provider_\w+)\s+(?:LABEL|QWORD|DWORD|WORD|BYTE)\b',body))
    return dict(defined=defined,referenced=set(re.findall(r'\bboom_\w+\b',body))-defined,
        public=set(re.findall(r'(?m)^PUBLIC (\w+)$',text)),
        declared=set(re.findall(r'(?m)^EXTERN (\w+):',text)))


class AssemblyDataSymbols(unittest.TestCase):
    def test_exact_legacy_sets(self):
        fixtures=[
            'option casemap:none\n.const\nboom_x QWORD OFFSET boom_y\n',
            'PUBLIC boom_x\nboom_x LABEL BYTE\nprovider_a DWORD 1\n',
            'EXTERN boom_x:BYTE\n\n \t\nboom_y QWORD OFFSET boom_x\n',
            'boom_x DWORDX 1\nboom_z BYTE?\n',
            'boom_x: nop\nEXTERN foreign:PROC\n QWORD OFFSET boom_x\n',
            '\tboom_漢字\tWORD 1\n\tprovider_a LABEL QWORD\n',
            'EXTERN boom_x:BYTE\n\n boom_y\n; comment\n DWORD 0\n',
            'PUBLIC boom_x\nboom_x QWORD 0\nEXTERN boom_last:BYTE',
        ]
        for text in fixtures:
            with self.subTest(text=text):
                actual=S.inventory(text)
                self.assertEqual({k:actual[k] for k in ('defined','referenced','public','declared')},reference(text))

    def test_cross_line_definitions_rejected_after_extern_removal(self):
        for text in ['boom_x\n QWORD 0\n','\n boom_x \n\t\n LABEL QWORD\n',
                     'provider_x\nBYTE 0\n','boom_x\nEXTERN boom_e:BYTE\n\n QWORD 0\n']:
            with self.subTest(text=text):
                self.assertTrue(reference(text)['defined'])
                with self.assertRaisesRegex(ValueError,'Cross-line'):
                    S.inventory(text)

    def test_shared_export_import_inventory(self):
        text='option casemap:none\nEXTERN boom_y:BYTE\nboom_x QWORD OFFSET boom_y\nprovider_site DWORD 1\nPUBLIC boom_x\n'
        facts=S.inventory(text)
        before={k:set(facts[k]) for k in ('defined','referenced','public','declared')}
        self.assertEqual(S.required_public(facts,['boom_x','unrelated'],['provider_site']),
                         (['boom_x','provider_site'],['provider_site']))
        self.assertEqual(S.new_imports(facts),[])
        self.assertEqual(before,{k:facts[k] for k in before})
        with self.assertRaisesRegex(ValueError,'not defined'):
            S.required_public(facts,[],['boom_missing'])

    def test_canonical_text_and_no_cross_call_cache(self):
        for value in [b'boom_x DWORD 0\n',None,'boom_x DWORD 0\r\n']:
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError,'Canonical'):
                    S.inventory(value)
        first=S.inventory('boom_x QWORD OFFSET boom_y\n')
        first['defined'].add('mutated')
        second=S.inventory('boom_z WORD 0\n')
        self.assertEqual(second['defined'],{'boom_z'})
        self.assertNotIn('mutated',second['defined'])
        self.assertEqual(S.new_imports(second),[])


if __name__=='__main__':
    unittest.main()
