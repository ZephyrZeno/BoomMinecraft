"""Constructor catalogue/invocation/site source agreement and inverse guards."""
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
API=load('named_ctor_test_API',ROOT/'scripts/named-generated-class-constructors-source.py')
R=load('named_ctor_test_Edit',ROOT/'scripts/normal-lambda-runtime-append-source.py')
F=load('named_ctor_member_fixture',ROOT/'tests/named_generated_class_members_source.py')


class NamedConstructorTests(unittest.TestCase):
    def setUp(self):
        F.NamedMemberTests.setUp(self)
        self.members=F.API.project(self.namespace,self.types,self.names,self.sources)
        self.directory=tempfile.TemporaryDirectory();self.addCleanup(self.directory.cleanup)
    def edit(self,role,text):
        path=Path(self.directory.name)/(role+'.asm');path.write_text(text,encoding='utf8',newline='\n')
        return R.Edit(dict(role=role,assembly=R.artifact(path),object=R.artifact(path)))
    def catalogue(self):
        return self.edit('ctors','option casemap:none\n.const\nboom_provider_constructor_pool DWORD 04E435452h,1,4,1\nprovider_ctor_ranges LABEL BYTE\n'+
            ' DWORD 0,0,1,0\n'*4+'ALIGN 8\nprovider_ctor_rows LABEL BYTE\n DWORD 0,0,1,0\n QWORD 0,0\n DWORD 0,0\n QWORD 0\n DWORD 0,0\n QWORD 0\n DWORD 0,0\n QWORD 0\n.code\nold_ctor PROC\n ret\nold_ctor ENDP\nEND\n')
    def invoke(self):
        return self.edit('invoke','option casemap:none\n.const\nboom_provider_constructor_invoke_pool DWORD 04B56494Eh,1,4,1\nprovider_cinvoke_records LABEL BYTE\n DWORD 0,0,0,1,0,1\n QWORD 0\n.code\nold_invoke PROC\n ret\nold_invoke ENDP\nEND\n')
    def sites(self):
        return self.edit('sites','option casemap:none\n.const\nboom_provider_constructor_selected_sites LABEL QWORD\n QWORD OFFSET provider_cinvoke_site0,0\nALIGN 8\nprovider_cinvoke_site0 DWORD 0564E4943h,1,0,0,0,0\n QWORD 0,0,0,0\n DWORD 0,0\n.code\nold_site PROC\n ret\nold_site ENDP\nEND\n')

    def test_constructor_declaration_and_invocation_share_real_slot(self):
        catalogue=self.catalogue();before,after=API.append_catalogue(catalogue,self.namespace,self.members)
        invoke=self.invoke();API.append_invoke(invoke,self.namespace,self.members,before)
        sites=self.sites();API.append_sites(sites,self.namespace,self.members,before,F.API.R.descriptor_types)
        self.assertEqual((before,after),(1,2))
        self.assertIn(' DWORD 4,0,1,0\n QWORD 0,0',catalogue.text)
        self.assertIn(' DWORD 4,0,11,1,0,1\n QWORD 0',invoke.text)
        self.assertIn('OFFSET boom_layout4,OFFSET boom_class4,OFFSET boom_m11,0',sites.text)
        for edit in [catalogue,invoke,sites]:self.assertTrue(edit.plan()['exact_complete_source_inverse'])

    def test_reference_and_scalar_site_parameter_kinds_are_exact(self):
        ns=copy.deepcopy(self.namespace);members=copy.deepcopy(self.members)
        ns['named_additions'][0]['methods'][0]['descriptor']='(Ljava/lang/Object;JFDZ)V'
        row=members['constructors'][0];row['descriptor']='(Ljava/lang/Object;JFDZ)V';row['parameters']=[0,1,2,3,0]
        edit=self.sites();API.append_sites(edit,ns,members,1,F.API.R.descriptor_types)
        self.assertIn(' DWORD 8,0\n QWORD OFFSET boom_t0',edit.text)
        for kind,tid in [(5,1),(6,2),(7,3),(0,0)]:self.assertIn(f' DWORD {kind},{tid}\n QWORD 0',edit.text)

    def test_missing_or_changed_constructor_identity_is_rejected(self):
        self.members['constructors'][0]['method_uid']+=1
        with self.assertRaises(ValueError):API.append_catalogue(self.catalogue(),self.namespace,self.members)

    def test_retained_catalogue_count_mismatch_rejected(self):
        edit=self.catalogue();edit.text=edit.text.replace('1,4,1','1,4,2')
        with self.assertRaises(ValueError):API.append_catalogue(edit,self.namespace,self.members)
        with self.assertRaises(ValueError):API.append_sites(self.sites(),self.namespace,self.members,2,F.API.R.descriptor_types)


if __name__=='__main__':unittest.main()
