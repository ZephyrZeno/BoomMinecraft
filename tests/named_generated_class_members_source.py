"""Raw declaration, package identity and member-table source append contracts."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
API=load('named_member_tests',ROOT/'scripts/named-generated-class-members-source.py')
F=load('named_member_raw_fixture',ROOT/'tests/named_generated_class_namespace_source.py')


def sources():
    old=dict(ordinal=0,owner=0,slot=0,modifiers=1,name='old',parameters=[],return_type=3,exceptions=[],unavailable=False,
        signature=None,annotations=None,parameter_annotations=None,annotation_default=None,type_annotations=None)
    row,payload=API.M._normal_row(old)
    n='option casemap:none\n.const\nboom_normal_method_pool DWORD 04E4D5448h,1,4,1\nnormal_method_ranges LABEL BYTE\n'+' DWORD 0,0,1,0\n'*4
    n+='ALIGN 8\nnormal_method_rows LABEL BYTE\n'+row+payload+'\n.code\nold_native PROC\n ret\nold_native ENDP\nEND\n'
    rows=[]
    for parent,access,package,length,cid in [(0,33,0,9,0),(0,33,1,1,1),(0,0x601,1,1,2),(0,48,1,1,3)]:
        rows.append(f' DWORD {parent},{access},0,{package},{cid},1,0,0\n QWORD 0\n DWORD {length},1,0,0\n QWORD 0\n')
    offsets=[0]*16;offsets[12]=0
    h='option casemap:none\n.const\nboom_mhn_method_owner_pool DWORD 04D485250h,1,128,4096\n DWORD 11,0,4,0\n QWORD OFFSET boom_normal_method_pool\n'
    h+='boom_mhn_method_pool DWORD 04D48524Dh,1,512,4\n DWORD 4,11\n QWORD OFFSET mhmm_namespace_types\n'
    h+=' DWORD '+','.join(map(str,offsets))+'\n QWORD OFFSET boom_class0,OFFSET boom_t0\n'
    h+='mhmm_classes LABEL BYTE\n'+''.join(rows)+'ALIGN 4\nmhmm_interface_holders LABEL DWORD\nALIGN 8\nmhmm_class_method_ranges LABEL DWORD\n'
    h+=' DWORD 0,0\n'*4+'ALIGN 4\nmhmm_method_facts LABEL BYTE\n BYTE '+','.join('0'for _ in range(11))+'\nALIGN 4\nmhmm_namespace_types LABEL DWORD\n DWORD 0\n.code\nold_resolver PROC\n ret\nold_resolver ENDP\nEND\n'
    c='option casemap:none\n.const\nboom_mhn_call_target_pool DWORD 05443484Dh,1,128,1\n DWORD 11,4,32,144,1,0,0,0\nboom_mhn_call_target_rows LABEL BYTE\n DWORD 0,0,1,1\n QWORD OFFSET boom_m0,0\nEND\n'
    return dict(NMTH=n,MHRM=h,MHCT=c)


class NamedMemberTests(unittest.TestCase):
    def setUp(self):
        F.NamedNamespaceTests.setUp(self)
        self.namespace=F.NamedNamespaceTests.reserve(self)
        self.types={'V':3,'Lp/I;':2}
        self.names=[dict(loader=0,name=name)for name in ['java/lang/Object','p/Base','p/I','p/Hidden']]
        self.sources=sources()
    def project(self):return API.project(self.namespace,self.types,self.names,self.sources)

    def test_visible_members_keep_constructor_and_clinit_separate(self):
        model=self.project()
        self.assertEqual(len(model['members']),3)
        self.assertEqual([r['name']for r in model['NMTH_rows']],['run'])
        self.assertEqual([r['UID']for r in model['MHCT_rows']],[12])
        self.assertEqual([r['method_uid']for r in model['constructors']],[11])
        self.assertEqual(model['effective_nest_host'],4)
        self.assertEqual(model['captured_interface_holders'],[2])
        self.assertEqual(model['package_identity'],dict(loader=0,name='p',id=1,new_package=False))
        self.assertEqual(model['ClassRows64'][0]['ClassRows64'][:8],[1,49,0,1,4,1,0,1])

    def test_complete_source_inverse_and_old_code_retained(self):
        model=self.project();new,proof=API.append_assemblies(model,self.sources)
        for key in new:self.assertTrue(proof[key]['complete_source_inverse_equal'])
        for key in ['NMTH','MHRM']:
            self.assertTrue(new[key].endswith(self.sources[key][self.sources[key].index('\n.code\n'):]))
        after=API.M.inspect_sources(new,1)
        self.assertEqual((after['type_capacity'],after['class_capacity'],after['method_capacity'],after['normal_method_rows']),(5,5,14,2))
        self.assertIn('QWORD OFFSET boom_m12,0',new['MHCT'])
        self.assertNotIn('EXTERN boom_m11',new['MHCT'])

    def test_new_package_allocates_after_all_existing_identities(self):
        row=copy.deepcopy(self.namespace['named_additions'][0]);row['raw_class_name']='q/Generated'
        result=API.package_identity(row,API.class_rows(self.sources['MHRM'],4),self.names)
        self.assertEqual(result,dict(loader=0,name='q',id=2,new_package=True))

    def test_same_spelling_in_other_loader_is_a_different_package(self):
        row=copy.deepcopy(self.namespace['named_additions'][0]);row['class_mirror']['loader']=2
        result=API.package_identity(row,API.class_rows(self.sources['MHRM'],4),self.names)
        self.assertTrue(result['new_package']);self.assertEqual(result['loader'],2)

    def test_signature_type_cannot_be_missing_or_outside_prefix(self):
        self.types.pop('V')
        with self.assertRaises(ValueError):self.project()
        self.types['V']=4
        with self.assertRaises(ValueError):self.project()

    def test_frame_and_original_member_changes_are_rejected(self):
        row=self.namespace['named_additions'][0]['methods'][1];row['frame_flags']=20
        with self.assertRaises(ValueError):self.project()
        row['frame_flags']=0;row['descriptor']='()I'
        with self.assertRaises(ValueError):self.project()

    def test_complete_name_domain_and_interface_closure_required(self):
        self.names.pop()
        with self.assertRaises(ValueError):self.project()
        self.names.append(dict(loader=0,name='p/Hidden'))
        self.namespace['named_additions'][0]['type']['ancestors'].remove(2)
        with self.assertRaises(ValueError):self.project()

    def test_conflicting_current_package_ids_are_rejected(self):
        self.sources['MHRM']=self.sources['MHRM'].replace(' DWORD 0,1537,0,1,2,1,0,0',' DWORD 0,1537,0,2,2,1,0,0')
        with self.assertRaises(ValueError):self.project()


if __name__=='__main__':unittest.main()
